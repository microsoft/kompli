// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//
// kompli
//
// This tool runs as root on Linux endpoints to perform CIS benchmark audit and
// remediation. Its trust boundary, input-hardening posture, and known
// limitations are documented in THREAT_MODEL.md (in this directory). Keep that
// document in sync when the input format or the hardening changes.

#include "Runner.hpp"

#include "BenchmarkDefinition.hpp"
#include "BenchmarkFormatter.hpp"
#include "InputSecurity.hpp"
#include "Plan.hpp"

#include <CliContext.h>
#include <CommonContext.h>
#include <DirTools.h>
#include <DistributionInfo.h>
#include <Engine.h>
#include <Logging.h>
#include <Optional.h>
#include <Telemetry.h>
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <getopt.h>
#include <iostream>
#include <memory>
#include <stdio.h>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <version.h>

using Kompli::Action;
using Kompli::BenchmarkInfo;
using Kompli::CombineAllOf;
using Kompli::DistributionInfo;
using Kompli::Engine;
using Kompli::Error;
using Kompli::Optional;
using Kompli::PayloadFormatter;
using Kompli::Result;
using Kompli::Status;
using Kompli::TelemetryEvent;
using Kompli::TelemetryEventType;
using Kompli::BenchmarkDefinition::BenchmarkDocument;
using Kompli::BenchmarkDefinition::ParseFile;
using Kompli::BenchmarkFormatters::BenchmarkFormatter;
using Kompli::BenchmarkIO::RefuseUnsafeLogFile;
using Kompli::Cli::Context;
using Kompli::Cli::ApplyParameterOverrides;
using Kompli::Cli::CheckUniqueBenchmarkFiles;
using Kompli::Cli::CheckUniqueBenchmarkIdentities;
using Kompli::Cli::Command;
using Kompli::Cli::Format;
using Kompli::Cli::GeneratePlan;
using Kompli::Cli::Options;
using Kompli::Cli::ParseCommandLine;
using Kompli::Cli::ParsePlanFile;
using Kompli::Cli::Plan;
using Kompli::Cli::PrintHelp;
using Kompli::Cli::ToggleMode;
using Kompli::Cli::ValidatePlanForRun;
using Kompli::Cli::WritePlanFile;
using std::string;

#ifdef BUILD_TELEMETRY
static constexpr const char* telemetry_log_dir = "/var/lib/kompli/";
static constexpr const char* telemetry_log_file = "telemetry.events.json";
#endif

namespace Kompli
{
namespace Cli
{
int RunPlan(const Plan& plan, const RunSettings& options, std::ostream& output, const ProgressCallback& checkpoint)
{
    std::vector<string> benchmarkFiles;
    benchmarkFiles.reserve(plan.benchmarks.size());
    for (const auto& benchmark : plan.benchmarks)
    {
        benchmarkFiles.push_back(benchmark.file);
    }
    auto duplicateFileError = CheckUniqueBenchmarkFiles(benchmarkFiles);
    if (duplicateFileError.HasValue())
    {
        std::cerr << "Error: refusing to run plan: " << duplicateFileError.Value().message << std::endl;
        return 1;
    }

    // Reject a plan whose blocks don't all resolve to distinct benchmark
    // identities, before evaluating any rule (fail fast) - two blocks
    // pointing at files that share a (framework, distribution,
    // distributionVersion, benchmarkVersion) tuple are ambiguous, not a
    // case to silently pick one and continue (docs/CLI.md section 8.1).
    // This re-reads each benchmark file up front (a nullptr log handle is
    // fine here, same as ParsePlanFile above); the per-block loop below
    // parses it again once log handle / applicability checks are ready.
    std::vector<BenchmarkDocument> documents;
    documents.reserve(plan.benchmarks.size());
    std::vector<std::pair<string, BenchmarkInfo>> identities;
    identities.reserve(plan.benchmarks.size());
    for (const auto& benchmark : plan.benchmarks)
    {
        auto identityDocResult = ParseFile(benchmark.file, nullptr);
        if (!identityDocResult.HasValue())
        {
            std::cerr << "Error: failed to parse benchmark definition input: " << identityDocResult.Error().message << std::endl;
            return 1;
        }
        identities.emplace_back(benchmark.file, identityDocResult.Value().benchmarkInfo);
        auto duplicateIdentityError = CheckUniqueBenchmarkIdentities(identities);
        if (duplicateIdentityError.HasValue())
        {
            std::cerr << "Error: refusing to run plan: " << duplicateIdentityError.Value().message << std::endl;
            return 1;
        }
        documents.push_back(std::move(identityDocResult.Value()));
    }

    if (options.logFile.HasValue())
    {
        if (options.logFile->empty() || RefuseUnsafeLogFile(options.logFile.Value(), nullptr))
        {
            std::cerr << "Error: refusing to use unsafe log file path." << std::endl;
            return 1;
        }
    }

    std::unique_ptr<OsConfigLog, void (*)(OsConfigLog*)> logHandle(options.logFile.HasValue() ? OpenLog(options.logFile->c_str(), nullptr) : nullptr,
        [](OsConfigLog* h) {
            OsConfigLogHandle tmp = h;
            CloseLog(&tmp);
        });
    if (logHandle)
    {
        SetConsoleLoggingEnabled(false);
    }

    if (options.verbose)
    {
        SetLoggingLevel(LoggingLevel::LoggingLevelInformational);
        OsConfigLogInfo(logHandle.get(), "Verbose logging enabled");
    }

    if (options.debug)
    {
        SetLoggingLevel(LoggingLevel::LoggingLevelDebug);
        OsConfigLogInfo(logHandle.get(), "Debug logging enabled");
    }

    int telemetry_fd = -1;
#ifdef BUILD_TELEMETRY
    if (options.telemetryEnabled)
    {
        std::string telemetry_log_path(telemetry_log_dir);
        if (!Kompli::MkdirRecursive(telemetry_log_path, 0700))
        {
            OsConfigLogError(logHandle.get(), "Failed to create telemetry directory %s: %d", telemetry_log_path.c_str(), errno);
        }
        else
        {
            auto telemetry_file = telemetry_log_path + std::string(telemetry_log_file);
            telemetry_fd = Kompli::OpenTelemetryFile(telemetry_file, logHandle.get());
        }
    }
#endif // BUILD_TELEMETRY

    auto contextResult = Context::Make(logHandle.get(), telemetry_fd);
    if (!contextResult.HasValue())
    {
        OsConfigLogError(logHandle.get(), "Failed to create CLI context: %s", contextResult.Error().message.c_str());
        return 1;
    }
    auto context = std::move(contextResult).Value();
    // The Engine takes ownership of a PayloadFormatter and uses it polymorphically
    // to render each rule's indicators. Pass the JSON one explicitly: the
    // constructor's default is a DebugFormatter, whose text output could not be
    // embedded as the canonical result's indicators array.
    Engine engine(std::move(context), std::unique_ptr<PayloadFormatter>(new Kompli::JsonFormatter()));

    // Determine the OS this tool is running on so rules that target a different
    // distribution/version can be skipped. LoadDistributionInfo prefers the
    // operator-supplied override file and falls back to /etc/os-release. If the
    // OS cannot be identified (e.g. an unmapped distribution ID and no override
    // file), abort rather than silently running rules meant for another system.
    auto distributionInfoError = engine.LoadDistributionInfo();
    if (distributionInfoError)
    {
        OsConfigLogError(logHandle.get(), "Failed to determine system distribution: %s", distributionInfoError.Value().message.c_str());
        OsConfigLogError(logHandle.get(), "To specify the OS identity explicitly, place an override in the '%s' file", DistributionInfo::cDefaultOverrideFilePath);
        return 1;
    }

    // `run` always emits the canonical JSON. The benchmark formatter builds
    // the result envelope; the engine is separately given a JSON payload
    // formatter (at its construction, above) to render each rule's
    // indicators. Presentation is the `render` subcommand's job.
    const auto& distributionInfo = engine.GetDistributionInfo().Value();
    auto validationError = ValidatePlanForRun(plan, documents, distributionInfo);
    if (validationError.HasValue())
    {
        OsConfigLogError(logHandle.get(), "Refusing to run plan: %s", validationError.Value().message.c_str());
        return 1;
    }
    for (std::size_t index = 0; index < plan.benchmarks.size(); ++index)
    {
        if (CompareContentVersion(plan.benchmarks[index].version, documents[index].version) != 0)
        {
            OsConfigLogInfo(logHandle.get(), "Using compatible benchmark definition '%s' version %s (planned at %s)", plan.benchmarks[index].file.c_str(),
                ContentVersionToString(documents[index].version).c_str(), ContentVersionToString(plan.benchmarks[index].version).c_str());
        }
    }

    auto formatterResult = BenchmarkFormatter::Begin(distributionInfo);
    if (!formatterResult.HasValue())
    {
        OsConfigLogError(logHandle.get(), "Failed to begin formatted output: %s", formatterResult.Error().message.c_str());
        return 1;
    }
    auto& benchmarkFormatter = formatterResult.Value();

    auto status = Status::Compliant;
    bool hasError = false;
    // Rules that were evaluated. The Compliant seed is the CombineAllOf
    // identity; when nothing runs it would misreport a benchmark that
    // checked nothing, so a terminal override maps that case to
    // NotApplicable below.
    size_t evaluatedRules = 0;
    // `run` processes every benchmark entry in the plan (a plan can mix rules
    // from multiple files, e.g. from two different frameworks), each
    // independently applicability-checked, accumulating into one combined
    // result. Content-drift protection between plan and run is out of
    // kompli's scope (ADR-0008) - not a byte-hash pin here.
    RuleProgress progress;
    auto publish = [&]() {
        if (!checkpoint)
            return true;
        auto error = checkpoint(progress);
        if (!error.HasValue())
            return true;
        OsConfigLogError(logHandle.get(), "Failed to checkpoint execution: %s", error.Value().message.c_str());
        return false;
    };
    for (size_t b = 0; b < plan.benchmarks.size(); ++b)
    {
        const auto& doc = documents[b];

        for (const auto& entry : doc.resources)
        {
            // The mode is looked up per rule in this benchmark entry, keyed
            // by id - a rule the plan doesn't mention is one the plan author
            // deliberately left out, skip it entirely rather than guessing a
            // mode.
            const auto& rules = plan.benchmarks[b].rules;
            const auto it = rules.find(entry.id);
            if (it == rules.end())
            {
                OsConfigLogDebug(logHandle.get(), "Skipping entry %s: not present in the plan", entry.resourceID.c_str());
                auto skipError = benchmarkFormatter.AddSkippedEntry(entry, {});
                if (skipError)
                {
                    OsConfigLogError(logHandle.get(), "Failed to add skipped entry to JSON formatter: %s", skipError.Value().message.c_str());
                    if (!options.continueOnError)
                    {
                        return 1;
                    }
                    hasError = true;
                }
                ++progress.skippedRules;
                continue;
            }
            progress.currentFile = plan.benchmarks[b].file;
            progress.currentId = entry.id;
            if (!publish())
                return 1;
            const ToggleMode mode = it->second.mode;
            // The plan's pre-filled/overridden parameter values for this rule
            // (docs/CLI.md "Parametrization"), threaded into the procedure below.
            std::string procedure = entry.procedure;
            if (!it->second.parameters.empty())
            {
                auto overrideResult = ApplyParameterOverrides(entry.procedure, it->second.parameters);
                if (!overrideResult.HasValue())
                {
                    OsConfigLogError(logHandle.get(), "Failed to apply plan parameters for %s: %s", entry.resourceID.c_str(),
                        overrideResult.Error().message.c_str());
                    if (!options.continueOnError)
                    {
                        return 1;
                    }
                    hasError = true;
                    continue;
                }
                procedure = std::move(overrideResult.Value());
            }

            // Reserved modes do not evaluate a rule.
            if (mode != ToggleMode::Enforce)
            {
                ++evaluatedRules;
            }

            // Per-rule action for the result JSON (docs/CLI.md section 3): `run`
            // can mix audit/remediate across rules, so this is derived from each
            // rule's own resolved mode rather than a single result-wide value.
            const Action ruleAction = (ToggleMode::Remediate == mode) ? Action::Remediate : Action::Audit;

            auto procedureResult = engine.MmiSet((string("procedure") + entry.ruleName).c_str(), procedure);
            if (!procedureResult.HasValue())
            {
                OsConfigLogError(logHandle.get(), "Failed to set procedure: %s", procedureResult.Error().message.c_str());
                if (!options.continueOnError)
                {
                    return 1;
                }
                hasError = true;
                continue;
            }

            switch (mode)
            {
                case ToggleMode::Audit: {
                    if (entry.hasInitAudit)
                    {
                        // If the producer flagged InitObject support but supplied no
                        // desired value, fall back to an empty JSON object so we
                        // don't deref an empty Optional.
                        const string initPayload = entry.payload.HasValue() ? entry.payload.Value() : string("{}");
                        auto result = engine.MmiSet((string("init") + entry.ruleName).c_str(), initPayload);
                        if (!result.HasValue())
                        {
                            OsConfigLogError(logHandle.get(), "Failed to init audit: %s", result.Error().message.c_str());
                            if (!options.continueOnError)
                            {
                                return 1;
                            }
                            hasError = true;
                            continue;
                        }
                    }

                    auto ruleName = string("audit") + entry.ruleName;
                    auto result = engine.MmiGet(ruleName.c_str());
                    if (!result.HasValue())
                    {
                        OsConfigLogError(logHandle.get(), "Failed to perform audit: %s", result.Error().message.c_str());
                        if (!options.continueOnError)
                        {
                            return 1;
                        }
                        hasError = true;
                        continue;
                    }

                    auto error = benchmarkFormatter.AddEntry(entry, result.Value().status, result.Value().payload, engine.GetParameters(entry.ruleName), ruleAction);
                    if (error)
                    {
                        OsConfigLogError(logHandle.get(), "Failed to add entry to JSON formatter: %s", error.Value().message.c_str());
                        if (!options.continueOnError)
                        {
                            return 1;
                        }
                        hasError = true;
                        continue;
                    }

                    // Aggregate the overall benchmark status the same way the engine
                    // aggregates an allOf (CombineAllOf): NonCompliant dominates,
                    // NotApplicable is sticky, otherwise Compliant.
                    status = CombineAllOf(status, result.Value().status);

                    break;
                }

                case ToggleMode::Remediate: {
                    // Benchmark definitions carry no desired value (modelled here as
                    // an absent payload); fall back to an empty JSON object so
                    // remediation can still run, mirroring the audit-init path above.
                    const string remediatePayload = entry.payload.HasValue() ? entry.payload.Value() : string("{}");
                    auto ruleName = string("remediate") + entry.ruleName;
                    auto result = engine.MmiSet(ruleName.c_str(), remediatePayload);
                    if (!result.HasValue())
                    {
                        OsConfigLogError(logHandle.get(), "Failed to remediate: %s", result.Error().message.c_str());
                        if (!options.continueOnError)
                        {
                            return 1;
                        }
                        hasError = true;
                        continue;
                    }

                    auto error = benchmarkFormatter.AddEntry(entry, result.Value(), "[]", engine.GetParameters(entry.ruleName), ruleAction);
                    if (error)
                    {
                        OsConfigLogError(logHandle.get(), "Failed to add entry to JSON formatter: %s", error.Value().message.c_str());
                        if (!options.continueOnError)
                        {
                            return 1;
                        }
                        hasError = true;
                        continue;
                    }

                    // Same allOf aggregation as the audit path.
                    status = CombineAllOf(status, result.Value());

                    break;
                }

                case ToggleMode::Enforce: {
                    // Reserved: `enforce` is accepted and recorded by `plan` (see
                    // docs/CLI.md) but nothing can execute it yet - active,
                    // kernel-level enforcement is a separate, not-yet-designed
                    // mechanism. Fail the rule rather than silently skipping or
                    // misreporting it as audited/remediated.
                    OsConfigLogError(logHandle.get(), "Rule %s is set to 'enforce', which is not implemented yet; no result was produced for it.",
                        entry.resourceID.c_str());
                    if (!options.continueOnError)
                    {
                        return 1;
                    }
                    hasError = true;
                    break;
                }
            }
            ++progress.finishedRules;
            progress.currentFile.clear();
            progress.currentId.clear();
            if (!publish())
                return 1;
        }
    }

    // A benchmark that evaluated no rules (a plan with an empty rules map for
    // this file) checked nothing; report NotApplicable rather than a
    // misleading Compliant. This is a terminal override, deliberately not
    // folded through CombineAllOf, whose NotApplicable is absorbing and would
    // otherwise poison any non-empty run if used as the seed.
    if (0 == evaluatedRules)
    {
        status = Status::NotApplicable;
    }

    auto result = std::move(benchmarkFormatter).Finish(status);

#ifdef BUILD_TELEMETRY
    if (options.telemetryEnabled)
    {
        auto benchmarkRunCompletedAt = std::chrono::steady_clock::now();
        auto durationUs = std::chrono::duration_cast<std::chrono::microseconds>(benchmarkRunCompletedAt - options.beginAt).count();
        auto event = TelemetryEvent(TelemetryEventType::BenchmarkRun, "ComplianceEngineSession");
        const auto& distributionInfo = engine.GetDistributionInfo();
        if (!distributionInfo.HasValue())
        {
            const auto& error = distributionInfo.Error();
            OsConfigLogError(logHandle.get(), "Failed to add distribution information to telemetry: %s (error code: %d)", error.message.c_str(), error.code);
            event.Add("Distribution", error.message);
        }
        else
        {
            event.Add("OsType", std::to_string(distributionInfo.Value().osType));
            event.Add("architecture", std::to_string(distributionInfo.Value().architecture));
            event.Add("Distribution", std::to_string(distributionInfo.Value().distribution));
            event.Add("DistributionVersion", distributionInfo.Value().version);
        }
        event.Add("ComplianceEngineVersion", KOMPLI_VERSION);
        LogCreatedTelemetryEvent(event, engine.GetTelemetry(), logHandle.get(), durationUs, options.createdAt);
    }
#endif // BUILD_TELEMETRY

    if (!result.HasValue())
    {
        OsConfigLogError(logHandle.get(), "Failed to finish formatted output: %s", result.Error().message.c_str());
        return 1;
    }

    output << result.Value() << "\n";
    return hasError ? 1 : 0;
}
} // namespace Cli
} // namespace Kompli
