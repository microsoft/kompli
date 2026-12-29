// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AuditdConfigState.h>
#include <AuditdRules.h>
#include <StringTools.h>
#include <algorithm>
#include <cerrno>
#include <regex>
#include <sstream>

namespace Kompli
{
namespace
{
bool SuppressesSyscalls(const std::string& rule)
{
    static const std::regex suppression(R"(^-[aA]\s*(task,never|never,task)\b)");
    return std::regex_search(rule, suppression);
}
} // namespace

Result<Status> AuditAuditdConfigState(const AuditdConfigStateParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.mode == AuditdConfigMode::Merged)
    {
        const auto check = context.ExecuteCommand("augenrules --check");
        if (!check.HasValue())
        {
            const auto code = check.Error().code;
            if (code == 1 || code == ENOENT || code == 127)
            {
                return indicators.NonCompliant("Cannot confirm current merged audit rules");
            }
            return Error("Failed to check merged audit rules", code);
        }
        if (ToLower(check.Value()).find("no change") == std::string::npos)
        {
            return indicators.NonCompliant("Merged audit rules are not current");
        }
        return indicators.Compliant("Merged audit rules are current");
    }

    const auto rules = ReadPersistentAuditRules(context);
    if (!rules.HasValue() && rules.Error().code != ENOENT)
    {
        return rules.Error();
    }
    if (params.mode == AuditdConfigMode::SyscallNotSuppressed)
    {
        if (rules.HasValue() && std::any_of(rules->begin(), rules->end(), SuppressesSyscalls))
        {
            return indicators.NonCompliant("Persistent audit rules suppress system calls");
        }
        const auto running = context.ExecuteCommand("auditctl -l");
        if (!running.HasValue())
        {
            return indicators.NonCompliant("Cannot read running audit rules");
        }
        std::istringstream lines(running.Value());
        std::string line;
        while (std::getline(lines, line))
        {
            line = TrimWhiteSpaces(StripComment(line));
            if (line.compare(0, 5, "Error") == 0 || line.compare(0, 16, "You must be root") == 0)
            {
                return indicators.NonCompliant("Running audit rule query failed");
            }
            if (SuppressesSyscalls(line))
            {
                return indicators.NonCompliant("Running audit rules suppress system calls");
            }
        }
        return indicators.Compliant("Neither persistent nor running rules suppress system calls");
    }

    const bool immutable = params.mode == AuditdConfigMode::Immutable;
    const std::string directive = immutable ? "-e 2" : "-c";
    const std::regex pattern(immutable ? R"(^-e\s+2\b)" : R"(^-c\b)");
    if (rules.HasValue() && std::any_of(rules->begin(), rules->end(), [&](const std::string& line) { return std::regex_search(line, pattern); }))
    {
        return indicators.Compliant("Persistent audit rules contain " + directive);
    }
    return indicators.NonCompliant("Missing persistent audit directive " + directive);
}
} // namespace Kompli
