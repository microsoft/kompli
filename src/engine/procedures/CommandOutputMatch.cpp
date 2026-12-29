// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CommandOutputMatch.h>
#include <Pattern.h>
#include <ProcedureMap.h> // Used for to_string(enum)
#include <StringTools.h>
#include <cerrno>
#include <set>
#include <sstream>
#include <string>

namespace Kompli
{

static const std::set<std::string> allowedCommands = {"nft list ruleset", "nft list chain", "nft list tables", "ip6tables -L -n",
    "ip6tables -L INPUT -v -n", "ip6tables -L OUTPUT -v -n", "iptables -L -n", "iptables -L INPUT -v -n", "iptables -L OUTPUT -v -n", "uname", "ps -ef",
    "ps -eZ", "sestatus", "journalctl", "arch", "grubby --info=ALL", "pam-config --query --pwhistory", "getenforce", "dmsetup table"};

Result<Status> AuditProcessDomainReport(const ProcessDomainReportParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    static const std::regex name("[A-Za-z0-9_]+");
    if (!std::regex_match(params.domain, name))
    {
        return Error("Invalid process security domain", EINVAL);
    }
    const auto output = context.ExecuteCommand("ps -eZ");
    if (!output.HasValue())
    {
        return indicators.Compliant("Warning: process security labels could not be queried");
    }
    std::istringstream lines(output.Value());
    std::string line;
    size_t count = 0;
    while (std::getline(lines, line))
    {
        std::istringstream fields(line);
        std::string label;
        fields >> label;
        std::istringstream parts(label);
        std::string part;
        while (std::getline(parts, part, ':'))
        {
            if (part == params.domain)
            {
                ++count;
                break;
            }
        }
    }
    return indicators.Compliant((count ? "Warning: " : "") + std::to_string(count) + " processes in domain " + params.domain);
}

Result<Status> AuditCommandOutputMatch(const CommandOutputMatchParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    assert(params.type.HasValue());
    if (params.noneMatches.HasValue() && (params.command != "grubby --info=ALL" || !params.noneMatches.Value()))
    {
        return Error("Absence checks require the boot-entry query and noneMatches=true", EINVAL);
    }
    if (params.command == "passwd -S root" || params.command == "update-crypto-policies --show" || params.command == "firewall-cmd --get-log-denied" ||
        params.noneMatches.HasValue())
    {
        if (params.awk.HasValue() || params.type.Value() != RegexType::Perl || params.pattern.empty())
        {
            return Error("The fixed probe requires a pattern without preprocessing", EINVAL);
        }
        auto pattern = Pattern::Make(params.pattern);
        if (!pattern.HasValue())
        {
            return pattern.Error();
        }
        const auto result = context.ExecuteCommand(params.command);
        if (!result.HasValue())
        {
            return indicators.NonCompliant("Cannot obtain the requested status from " + params.command);
        }
        if (params.noneMatches.HasValue())
        {
            std::istringstream lines(result.Value());
            std::string line;
            while (std::getline(lines, line))
            {
                if (std::regex_search(line, pattern->GetRegex()))
                {
                    return indicators.NonCompliant("A boot entry matches the prohibited pattern");
                }
            }
            return indicators.Compliant("No boot entry matches the prohibited pattern");
        }
        if (!std::regex_search(TrimWhiteSpaces(result.Value()), pattern->GetRegex()))
        {
            return indicators.NonCompliant("Unexpected status from " + params.command);
        }
        return indicators.Compliant("Status matched for " + params.command);
    }
    if (allowedCommands.find(params.command) == allowedCommands.end())
    {
        return Error("Command " + params.command + " is not allowed");
    }

    std::string awkStr;
    if (params.awk.HasValue())
    {
        awkStr = EscapeForShell(params.awk.Value());
    }

    std::string fullCommand = params.command;
    if (!awkStr.empty())
    {
        fullCommand += " | awk -S \"" + awkStr + "\" ";
    }
    fullCommand +=
        " | grep -" + std::to_string(params.type.Value()) + " -- \"" + EscapeForShell(params.pattern) + "\" || (echo -n 'No match found'; exit 1)";
    Result<std::string> commandOutput = context.ExecuteCommand(fullCommand);
    if (!commandOutput.HasValue())
    {
        return indicators.NonCompliant(commandOutput.Error().message);
    }
    else
    {
        return indicators.Compliant("Output of command '" + params.command + "' matches regex '" + params.pattern + "'");
    }
}

} // namespace Kompli
