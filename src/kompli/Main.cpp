// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//
// kompli
//
// This tool runs as root on Linux endpoints to perform CIS benchmark audit and
// remediation. Its trust boundary, input-hardening posture, and known
// limitations are documented in THREAT_MODEL.md (in this directory). Keep that
// document in sync when the input format or the hardening changes.

#include "BenchmarkDefinition.hpp"
#include "BenchmarkFormatter.hpp"
#include "CliOptions.hpp"
#include "InputSecurity.hpp"
#include "JUnitRenderer.hpp"
#include "Plan.hpp"
#include "Runner.hpp"
#ifdef KOMPLI_DAEMON_CLIENT
int RunDaemonClient(int, char**);
#endif
#include "TextRenderers.hpp"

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
using Kompli::Cli::ApplyParameterOverrides;
using Kompli::Cli::CheckUniqueBenchmarkFiles;
using Kompli::Cli::CheckUniqueBenchmarkIdentities;
using Kompli::Cli::Command;
using Kompli::Cli::Context;
using Kompli::Cli::Format;
using Kompli::Cli::GeneratePlan;
using Kompli::Cli::Options;
using Kompli::Cli::ParseCommandLine;
using Kompli::Cli::ParsePlanFile;
using Kompli::Cli::Plan;
using Kompli::Cli::PrintHelp;
using Kompli::Cli::RenderJUnit;
using Kompli::Cli::RenderText;
using Kompli::Cli::TextStyle;
using Kompli::Cli::ToggleMode;
using Kompli::Cli::ValidatePlanForRun;
using Kompli::Cli::WritePlanFile;
using std::string;

namespace
{
// Upper bound on a canonical result JSON fed to `render`. Generous (results for
// a full benchmark are well under this) but bounds memory for a hostile input.
constexpr std::size_t kMaxResultJsonBytes = static_cast<std::size_t>(256) * 1024 * 1024;

// Reads an entire stream into a string, refusing inputs larger than the cap.
Result<string> ReadAllBounded(std::istream& stream, std::size_t cap)
{
    string content;
    char buffer[64 * 1024];
    while (stream.read(buffer, sizeof(buffer)) || stream.gcount() > 0)
    {
        content.append(buffer, static_cast<std::size_t>(stream.gcount()));
        if (content.size() > cap)
        {
            return Error("Input exceeds the maximum allowed size", EFBIG);
        }
    }
    if (stream.bad())
    {
        return Error("Failed to read input", EIO);
    }
    return content;
}

// Renders a canonical result JSON (read from stdin or a file) into the format
// selected on the `render` subcommand. Runs without root and touches no system
// state, so it needs none of the definition input hardening `run` applies.
int RunRender(const Options& options)
{
    Result<string> jsonResult = Error("uninitialized");
    if (options.input.empty() || options.input == "-")
    {
        jsonResult = ReadAllBounded(std::cin, kMaxResultJsonBytes);
    }
    else
    {
        std::ifstream file(options.input, std::ios::binary);
        if (!file.is_open())
        {
            std::cerr << "Error: failed to open input file '" << options.input << "'." << std::endl;
            return 1;
        }
        jsonResult = ReadAllBounded(file, kMaxResultJsonBytes);
    }
    if (!jsonResult.HasValue())
    {
        std::cerr << "Error: " << jsonResult.Error().message << std::endl;
        return 1;
    }

    const string suiteName = options.suiteName.HasValue() ? options.suiteName.Value() : string("compliance");

    // The parser defaults the format to Junit when none is supplied.
    const Format format = options.format.HasValue() ? options.format.Value() : Format::Junit;
    Result<string> rendered = Error("uninitialized");
    switch (format)
    {
        case Format::Junit:
            rendered = RenderJUnit(jsonResult.Value(), suiteName);
            break;
        case Format::NestedList:
            rendered = RenderText(jsonResult.Value(), TextStyle::NestedList);
            break;
        case Format::CompactList:
            rendered = RenderText(jsonResult.Value(), TextStyle::CompactList);
            break;
        case Format::Debug:
            rendered = RenderText(jsonResult.Value(), TextStyle::Debug);
            break;
    }
    if (!rendered.HasValue())
    {
        std::cerr << "Error: " << rendered.Error().message << std::endl;
        return 1;
    }
    std::cout << rendered.Value();
    return 0;
}

// Generates a plan (see docs/CLI.md) for `options.input` (the benchmark file)
// and writes it to `options.output` or stdout. Runs without root: it only
// reads the benchmark file and hashes it, it evaluates nothing.
int RunPlan(const Options& options)
{
    auto planResult = GeneratePlan(options.inputs, options.toggles, options.paramOverrides, nullptr, options.pin);
    if (!planResult.HasValue())
    {
        std::cerr << "Error: " << planResult.Error().message << std::endl;
        return 1;
    }

    if (options.output.HasValue())
    {
        auto writeError = WritePlanFile(options.output.Value(), planResult.Value());
        if (writeError.HasValue())
        {
            std::cerr << "Error: " << writeError.Value().message << std::endl;
            return 1;
        }
    }
    else
    {
        std::cout << planResult.Value();
    }
    return 0;
}

// Enumerates `options.input`'s rules (id, title) to stdout, one per line,
// in document order (docs/CLI.md section 2). Runs without root: it only
// reads and parses the benchmark file, same posture as `plan`/`render`. The
// per-rule detail view (parameters and defaults) described in docs/CLI.md
// isn't implemented yet - it needs BenchmarkIO::Resource to parse
// parameterMetadata first (tracked as the Parametrization gap).
int RunList(const Options& options)
{
    auto docResult = ParseFile(options.input, nullptr);
    if (!docResult.HasValue())
    {
        std::cerr << "Error: " << docResult.Error().message << std::endl;
        return 1;
    }
    for (const auto& resource : docResult.Value().resources)
    {
        std::cout << resource.id << '\t' << resource.resourceID << '\n';
    }
    return 0;
}
} // anonymous namespace

int main(int argc, char* argv[])
{
    Kompli::Cli::RunSettings settings;
    // Ensure file-creation permissions are at least as restrictive as 0077
    // without overriding a stricter inherited mask.
    ::umask(::umask(0) | S_IRWXG | S_IRWXO);

#ifdef KOMPLI_DAEMON_CLIENT
    if (argc > 1 && std::strcmp(argv[1], "daemon") == 0)
        return RunDaemonClient(argc, argv);
#endif
    const auto optionsResult = ParseCommandLine(argc, argv);
    if (!optionsResult.HasValue())
    {
        std::cerr << "Error: " << optionsResult.Error().message << std::endl;
        PrintHelp(argv[0]);
        return 1;
    }

    const auto& options = optionsResult.Value();
    if (Command::Help == options.command)
    {
        PrintHelp(argv[0]);
        return 0;
    }

    if (Command::Version == options.command)
    {
        std::cout << "kompli\nVersion: " << KOMPLI_VERSION << "\n";
        return 0;
    }

    // `render` is a pure, root-free transformation of a canonical result JSON;
    // it needs neither the engine nor the definition input path, so dispatch it early.
    if (Command::Render == options.command)
    {
        return RunRender(options);
    }

    // `plan` is a pure, root-free transformation of a benchmark-definition file
    // (read + hash only); it needs neither the engine nor a log file, so
    // dispatch it early, same as `render`.
    if (Command::Plan == options.command)
    {
        return RunPlan(options);
    }

    // `list` is likewise a pure, root-free read of a benchmark-definition file.
    if (Command::List == options.command)
    {
        return RunList(options);
    }

    // `run` resolves and validates its plan file before anything else needs a
    // log handle or the engine, so do that first and carry the parsed plan
    // (and the benchmark file path it points at) forward. `run` is the only
    // command reaching this point (help/version/render/plan/list all
    // dispatch and return above), so parsing it is unconditional.
    auto planResult = ParsePlanFile(options.input, nullptr);
    if (!planResult.HasValue())
    {
        std::cerr << "Error: failed to parse plan file: " << planResult.Error().message << std::endl;
        return 1;
    }
    settings.logFile = options.logFile;
    settings.verbose = options.verbose;
    settings.debug = options.debug;
    settings.continueOnError = options.continueOnError;
#ifdef BUILD_TELEMETRY
    settings.telemetryEnabled = options.telemetryEnabled;
#endif
    return Kompli::Cli::RunPlan(planResult.Value(), settings, std::cout);
}
