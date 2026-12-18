// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CommonUtils.h>
#include <Evaluator.h>
#include <FirewalldZoneTargets.h>
#include <StringTools.h>
#include <cerrno>
#include <regex>
#include <sstream>

namespace Kompli
{
namespace
{
std::vector<std::string> ActiveZones(const std::string& output)
{
    std::vector<std::string> zones;
    std::istringstream stream(output);
    std::string line;
    while (std::getline(stream, line))
    {
        if (line.empty() || line[0] == ' ' || line[0] == '\t')
        {
            continue;
        }
        std::istringstream fields(line);
        std::string zone;
        if (fields >> zone)
        {
            zones.push_back(zone);
        }
    }
    return zones;
}

Result<bool> ZoneQuery(ContextInterface& context, const std::string& command)
{
    const auto result = context.ExecuteCommand(command);
    if (result.HasValue() && TrimWhiteSpaces(result.Value()) == "yes")
    {
        return true;
    }
    // A negative firewall-cmd query prints "no" and returns one.
    if (!result.HasValue() && result.Error().code == 1 && TrimWhiteSpaces(result.Error().message) == "no")
    {
        return false;
    }
    return Error("Could not determine permanent ICMP policy", result.HasValue() ? EBADMSG : result.Error().code);
}
} // namespace

Result<Status> AuditFirewalldTimestampProtection(IndicatorsTree& indicators, ContextInterface& context)
{
    const auto active = context.ExecuteCommand("firewall-cmd --get-active-zones");
    if (!active.HasValue())
    {
        return indicators.NonCompliant("Cannot list active firewalld zones");
    }
    const auto zones = ActiveZones(active.Value());
    if (zones.empty())
    {
        return indicators.NonCompliant("No active firewalld zones");
    }
    for (const auto& zone : zones)
    {
        static const std::regex name("[A-Za-z0-9_.-]+");
        if (!std::regex_match(zone, name))
        {
            return Error("Invalid firewalld zone name", EBADMSG);
        }
        const auto command = "firewall-cmd --permanent --zone=\"" + zone + "\" ";
        const auto target = context.ExecuteCommand(command + "--get-target");
        if (!target.HasValue() || TrimWhiteSpaces(target.Value()).empty())
        {
            return Error("Cannot determine target of zone " + zone, target.HasValue() ? ENODATA : target.Error().code);
        }
        const auto policy = TrimWhiteSpaces(target.Value());
        if (policy == "ACCEPT")
        {
            indicators.Compliant("Trusted zone " + zone + " is exempt");
            continue;
        }
        if (policy == "DROP" || policy == "REJECT" || policy == "%%REJECT%%")
        {
            continue;
        }
        const auto inverted = ZoneQuery(context, command + "--query-icmp-block-inversion");
        if (!inverted.HasValue())
        {
            return inverted.Error();
        }
        for (const auto* type : {"timestamp-request", "timestamp-reply"})
        {
            const auto blocked = ZoneQuery(context, command + "--query-icmp-block=" + type);
            if (!blocked.HasValue())
            {
                return blocked.Error();
            }
            if (blocked.Value() == inverted.Value())
            {
                return indicators.NonCompliant("Zone " + zone + " permits " + type);
            }
        }
    }
    return indicators.Compliant("All applicable zones block ICMP timestamps");
}

Result<Status> AuditFirewalldZoneTargets(IndicatorsTree& indicators, ContextInterface& context)
{
    // Step 1: Check if firewalld.service is active
    auto activeResult = context.ExecuteCommand("systemctl is-active firewalld.service");
    if (!activeResult.HasValue())
    {
        return indicators.NonCompliant("firewalld.service is not active on the system. ");
    }

    std::string activeOutput = TrimWhiteSpaces(activeResult.Value());
    if (activeOutput.find("active") != 0)
    {
        return indicators.NonCompliant("firewalld.service is not active on the system. ");
    }

    // Step 2: Get active zones
    auto zonesResult = context.ExecuteCommand("firewall-cmd --get-active-zones");
    if (!zonesResult.HasValue())
    {
        return indicators.NonCompliant("Failed to execute firewall-cmd --get-active-zones: " + zonesResult.Error().message);
    }

    const auto zones = ActiveZones(zonesResult.Value());

    if (zones.empty())
    {
        return indicators.NonCompliant("No active firewalld zones found");
    }

    for (const auto& zone : zones)
    {
        // Zone names come from firewall-cmd output but could theoretically contain shell metacharacters
        auto escapedZone = EscapeForShell(zone);

        // Get interfaces for this zone
        auto ifResult = context.ExecuteCommand("firewall-cmd --zone=\"" + escapedZone + "\" --list-interfaces");
        if (!ifResult.HasValue())
        {
            return indicators.NonCompliant("Failed to get interfaces for zone \"" + zone + "\": " + ifResult.Error().message);
        }

        std::string interfaces = TrimWhiteSpaces(ifResult.Value());

        // Skip zones with only loopback or virtual bridge interfaces
        {
            bool skipZone = !interfaces.empty();
            std::istringstream iss(interfaces);
            std::string iface;
            while (iss >> iface)
            {
                if (iface != "lo" && iface.find("virbr") != 0)
                {
                    skipZone = false;
                    break;
                }
            }
            if (skipZone)
            {
                continue;
            }
        }

        // Get the permanent target
        auto ptargetResult = context.ExecuteCommand("firewall-cmd --permanent --zone=\"" + escapedZone + "\" --get-target");
        if (!ptargetResult.HasValue())
        {
            return indicators.NonCompliant("Failed to get permanent target for zone \"" + zone + "\": " + ptargetResult.Error().message);
        }
        std::string permanentTarget = TrimWhiteSpaces(ptargetResult.Value());

        // Get the runtime target from --list-all output by parsing the "target:" line
        auto listAllResult = context.ExecuteCommand("firewall-cmd --list-all --zone=\"" + escapedZone + "\"");
        if (!listAllResult.HasValue())
        {
            return indicators.NonCompliant("Failed to execute firewall-cmd --list-all for zone \"" + zone + "\": " + listAllResult.Error().message);
        }

        std::string target;
        {
            std::istringstream stream(listAllResult.Value());
            std::string line;
            while (std::getline(stream, line))
            {
                std::string trimmed = TrimWhiteSpaces(line);
                static const std::string prefix = "target:";
                if (trimmed.find(prefix) == 0)
                {
                    target = TrimWhiteSpaces(trimmed.substr(prefix.size()));
                    break;
                }
            }
        }

        // Check conditions matching the SCE script logic
        const auto targetLower = ToLower(target);

        if (target.empty() || targetLower == "accept")
        {
            return indicators.NonCompliant("Active zone: \"" + zone + "\" Target is: \"" + target + "\" for interfaces: \"" + interfaces + "\"");
        }

        const auto permanentTargetLower = ToLower(permanentTarget);

        if (targetLower != permanentTargetLower)
        {
            return indicators.NonCompliant("Active zone: \"" + zone + "\" Target is: \"" + target + "\" is not a permanent firewall rule");
        }

        indicators.Compliant("Active zone: \"" + zone + "\" Target is: \"" + target + "\" for interfaces: \"" + interfaces + "\"");
    }

    return indicators.Compliant("All active firewalld zones have valid targets");
}

} // namespace Kompli
