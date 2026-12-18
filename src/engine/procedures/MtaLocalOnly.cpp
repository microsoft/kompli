// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "NetworkTools.h"

#include <Evaluator.h>
#include <MtaLocalOnly.h>
#include <cerrno>
#include <regex>
#include <sstream>

namespace Kompli
{
Result<Status> AuditMtaLocalOnly(const MtaLocalOnlyParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    const auto version = params.configurationVersion.Value();
    const bool version4Check = (version == MtaConfigurationVersion::Version4);
    auto result = GetOpenPorts(context, version4Check ? OpenPortsQueryMode::EvaluateStdout : OpenPortsQueryMode::RequireSuccess);
    if (!result.HasValue())
    {
        if (version4Check && result.Error().code == ENOENT && result.Error().message == "ss unavailable")
        {
            return indicators.NonCompliant("ss not found; MTA listening sockets could not be determined");
        }
        return result.Error();
    }
    const auto& openPorts = result.Value();
    const std::regex loopback(R"(^(127\.0\.0\.1|\[?::1\]?):(25|465|587)$)");
    for (const auto& port : openPorts)
    {
        if ((port.port != 25) && (port.port != 587) && (port.port != 465))
        {
            continue;
        }
        const bool local = version4Check ? std::regex_match(port.localAddress, loopback) : port.IsLocal();
        if (!local)
        {
            return indicators.NonCompliant("MTA is listening on port " + std::to_string(port.port) + " on non-local interface");
        }
    }
    if (version != MtaConfigurationVersion::None)
    {
        std::string command = "interfaces=$(if command -v postconf >/dev/null 2>&1; then postconf ";
        command += version4Check ? "-h" : "-n";
        command += " inet_interfaces; elif command -v exim >/dev/null 2>&1; then ";
        if (version4Check)
        {
            command +=
                "value=$(exim -bP local_interfaces 2>/dev/null || true); value=${value#*=}; "
                "printf '%s\\n' \"$value\" | sed -E 's/^[[:space:]]*<.[[:space:]]*//'; ";
        }
        else
        {
            command += "exim -bP local_interfaces; ";
        }
        if (version4Check || version == MtaConfigurationVersion::Version3)
        {
            command += "elif command -v sendmail >/dev/null 2>&1; then ";
            if (version4Check)
            {
                command +=
                    "grep -i 'O DaemonPortOptions=' /etc/mail/sendmail.cf | "
                    "grep -oP '(?<=Addr=)[^,+ ]+' | paste -sd, -; ";
            }
            else
            {
                command +=
                    "awk 'tolower($0) ~ /o daemonportoptions=/ && match($0, /Addr=[^,+]+/) "
                    "{ address = substr($0, RSTART + 5, RLENGTH - 5); if (address != \"127.0.0.1\") print address }' "
                    "/etc/mail/sendmail.cf; ";
            }
        }
        command += "fi 2>/dev/null); printf '%s' \"$interfaces\"";
        const auto configuration = context.ExecuteCommand(command);
        if (!configuration.HasValue())
        {
            return configuration.Error();
        }
        const auto& interfaces = configuration.Value();
        const std::regex localInterfaces(version4Check ? R"(^(loopback-only|localhost|::1|\[::1\]|127(\.[0-9]{1,3}){3})$)" :
                                         version == MtaConfigurationVersion::Version1 ? R"(0\.0\.0\.0|::1|loopback-only)" :
                                                                                        R"(0\.0\.0\.0|::1|loopback-only|localhost)",
            std::regex_constants::icase);
        bool localOnly = true;
        bool configurationAbsent = false;
        if (version4Check)
        {
            std::istringstream lines(interfaces);
            std::string firstLine;
            std::getline(lines, firstLine);
            for (auto& character : firstLine)
            {
                if (character == ',' || character == ';')
                {
                    character = ' ';
                }
            }
            // Bash read -ra consumes only the first line; preserve its token grammar, not IP-address validation.
            const std::regex tokenPattern("[^ \\t]+");
            for (auto token = std::sregex_iterator(firstLine.begin(), firstLine.end(), tokenPattern); token != std::sregex_iterator(); ++token)
            {
                if (!std::regex_match(token->str(), localInterfaces))
                {
                    localOnly = false;
                    break;
                }
            }
            configurationAbsent = (firstLine.find_first_not_of(" \t") == std::string::npos);
        }
        else
        {
            const std::regex allInterfaces(R"(\ball\b)", std::regex_constants::icase);
            localOnly = !std::regex_search(interfaces, allInterfaces) && (interfaces.empty() || std::regex_search(interfaces, localInterfaces));
        }
        if (!localOnly)
        {
            return indicators.NonCompliant("MTA is configured to bind to a non-local interface: " + interfaces);
        }
        if (version4Check)
        {
            return indicators.Compliant(configurationAbsent ?
                                            "No non-local MTA sockets; interface configuration absent or undetermined (source audit N/A)" :
                                            "No non-local MTA sockets; all configured interface tokens are loopback");
        }
    }
    return indicators.Compliant("No open MTA ports found on non-local interfaces");
}

} // namespace Kompli
