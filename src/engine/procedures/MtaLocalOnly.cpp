// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "NetworkTools.h"

#include <Evaluator.h>
#include <MtaLocalOnly.h>
#include <StringTools.h>
#include <algorithm>
#include <regex>
#include <sstream>

namespace Kompli
{
namespace
{
bool AllBindingsLocal(std::string bindings)
{
    const auto equals = bindings.find('=');
    if (equals != std::string::npos && TrimWhiteSpaces(bindings.substr(0, equals)) == "local_interfaces")
    {
        bindings = TrimWhiteSpaces(bindings.substr(equals + 1));
        if (bindings.size() >= 2 && bindings.front() == '<')
        {
            bindings.erase(0, 2); // Exim prefixes its list with a separator declaration.
        }
    }
    std::replace(bindings.begin(), bindings.end(), ',', ' ');
    std::replace(bindings.begin(), bindings.end(), ';', ' ');
    std::istringstream values(ToLower(bindings));
    static const std::regex loopbackV4(R"(127[.]\d{1,3}[.]\d{1,3}[.]\d{1,3})");
    std::string token;
    while (values >> token)
    {
        if (token != "localhost" && token != "loopback-only" && token != "::1" && token != "[::1]" && !std::regex_match(token, loopbackV4))
        {
            return false;
        }
    }
    return true;
}

Result<Status> AuditEffectiveMailBindings(IndicatorsTree& indicators, ContextInterface& context)
{
    // Installed utilities can return useful stdout even on failure. Distinguish a missing socket tool from an empty list.
    const auto sockets = context.ExecuteCommand("if command -v ss >/dev/null 2>&1; then ss -H -lntu 2>/dev/null || :; else echo missing; fi");
    if (!sockets.HasValue())
    {
        return Error("Cannot query mail listeners", sockets.Error().code);
    }
    if (TrimWhiteSpaces(sockets.Value()) == "missing")
    {
        return indicators.NonCompliant("Cannot check mail listeners without ss");
    }
    std::istringstream rows(sockets.Value());
    std::string line;
    while (std::getline(rows, line))
    {
        std::istringstream row(line);
        std::string protocol, local;
        if (!ReadSocketColumns(row, protocol, local) || (protocol != "tcp" && protocol != "udp"))
        {
            continue;
        }
        const auto colon = local.rfind(':');
        if (colon == std::string::npos)
        {
            continue;
        }
        const auto port = local.substr(colon + 1);
        const auto address = local.substr(0, colon);
        if ((port == "25" || port == "465" || port == "587") && address != "127.0.0.1" && address != "::1" && address != "[::1]")
        {
            return indicators.NonCompliant("Non-local listener on mail port " + port);
        }
    }

    const auto bindings = context.ExecuteCommand(
        "if command -v postconf >/dev/null; then postconf -h inet_interfaces; "
        "elif command -v exim >/dev/null; then exim -bP local_interfaces; "
        "elif command -v sendmail >/dev/null; then "
        "awk 'tolower($0) ~ /o daemonportoptions=/ { n=split($0, addr, \"Addr=\"); "
        "for (i=2; i<=n; ++i) { sub(/[, +].*/, \"\", addr[i]); print addr[i] } }' /etc/mail/sendmail.cf; "
        "fi 2>/dev/null; :");
    if (!bindings.HasValue())
    {
        return Error("Cannot query mail interface configuration", bindings.Error().code);
    }
    if (!AllBindingsLocal(bindings.Value()))
    {
        return indicators.NonCompliant("Mail configuration includes a non-local interface");
    }
    return indicators.Compliant("No non-local mail listeners or configured bindings found");
}
} // namespace

Result<Status> AuditMtaLocalOnly(const MtaLocalOnlyParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    const auto version = params.configurationVersion.Value();
    if (version == MtaConfigurationVersion::Version4)
    {
        return AuditEffectiveMailBindings(indicators, context);
    }
    auto result = GetOpenPorts(context);
    if (!result.HasValue())
    {
        return result.Error();
    }
    const auto& openPorts = result.Value();
    for (const auto& port : openPorts)
    {
        if (!port.IsLocal() && ((port.port == 25) || (port.port == 587) || (port.port == 465)))
        {
            return indicators.NonCompliant("MTA is listening on port " + std::to_string(port.port) + " on non-local interface");
        }
    }
    if (version != MtaConfigurationVersion::None)
    {
        std::string command =
            "interfaces=$(if command -v postconf >/dev/null 2>&1; then postconf -n inet_interfaces; "
            "elif command -v exim >/dev/null 2>&1; then exim -bP local_interfaces; ";
        if (version == MtaConfigurationVersion::Version3)
        {
            command +=
                "elif command -v sendmail >/dev/null 2>&1; then "
                "awk 'tolower($0) ~ /o daemonportoptions=/ && match($0, /Addr=[^,+]+/) "
                "{ address = substr($0, RSTART + 5, RLENGTH - 5); if (address != \"127.0.0.1\") print address }' "
                "/etc/mail/sendmail.cf; ";
        }
        command += "fi 2>/dev/null); printf '%s' \"$interfaces\"";
        const auto configuration = context.ExecuteCommand(command);
        if (!configuration.HasValue())
        {
            return configuration.Error();
        }
        const auto& interfaces = configuration.Value();
        const std::regex allInterfaces(R"(\ball\b)", std::regex_constants::icase);
        const std::regex localInterfaces(version == MtaConfigurationVersion::Version1 ? R"(0\.0\.0\.0|::1|loopback-only)" : R"(0\.0\.0\.0|::1|loopback-only|localhost)",
            std::regex_constants::icase);
        if (std::regex_search(interfaces, allInterfaces) || (!interfaces.empty() && !std::regex_search(interfaces, localInterfaces)))
        {
            return indicators.NonCompliant("MTA is configured to bind to a non-local interface: " + interfaces);
        }
    }
    return indicators.Compliant("No open MTA ports found on non-local interfaces");
}

} // namespace Kompli
