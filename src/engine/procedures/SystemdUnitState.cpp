// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CommonUtils.h>
#include <StringTools.h>
#include <SystemdUnitState.h>
#include <algorithm>
#include <cerrno>
#include <iostream>
#include <regex>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>

using Kompli::Optional;

namespace Kompli
{
namespace
{
Result<Status> AuditStartExecutable(const SystemdUnitStateParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    static const std::regex service(R"([A-Za-z0-9_][A-Za-z0-9_:.\-@]*\.service)");
    if (!std::regex_match(params.unitName, service) || params.activeState.HasValue() || params.subState.HasValue() || params.loadState.HasValue() ||
        params.unitFileState.HasValue() || params.unit.HasValue())
    {
        return Error("ExecStart requires a service name and no other state predicates", EINVAL);
    }
    const auto result = context.ExecuteCommand("systemctl show -p ExecStart --value " + params.unitName);
    if (!result.HasValue())
    {
        if (result.Error().code == ENOENT || result.Error().code == 127 || result.Error().code == 1)
        {
            return indicators.NonCompliant("Cannot query ExecStart for " + params.unitName);
        }
        return Error("Failed to read ExecStart for " + params.unitName, result.Error().code);
    }
    // systemctl formats each command as "{ path=... ; argv[]=... ; ... }".
    // Arguments are neither executable names nor safe diagnostic text.
    std::istringstream lines(result.Value());
    std::string line;
    while (std::getline(lines, line))
    {
        std::istringstream fields(line);
        std::string opening;
        std::string field;
        if (fields >> opening >> field && opening == "{" && field.compare(0, 5, "path=") == 0 && std::regex_match(field.substr(5), params.execStart->GetRegex()))
        {
            return indicators.Compliant("ExecStart executable matched for " + params.unitName);
        }
    }
    return indicators.NonCompliant("No matching ExecStart executable for " + params.unitName);
}
} // namespace

// Documentation for dbus {ActiveState, SubState, LoadState, UnitFileState} possible values and meaning
// https://www.freedesktop.org/wiki/Software/systemd/dbus/
// man systemd.timer /Unit=
// https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html
// Unit=  # The unit to activate when this timer elapses.
Result<Status> AuditSystemdUnitState(const SystemdUnitStateParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.execStart.HasValue())
    {
        return AuditStartExecutable(params, indicators, context);
    }
    struct systemdQueryParams
    {
        std::string argName;
        Optional<Pattern> pattern;
        bool observed = false;
        std::string observedValue;
        systemdQueryParams(const char* name)
            : argName(name),
              pattern(Optional<Pattern>())
        {
        }
    };
    systemdQueryParams queryParams[] = {"ActiveState", "SubState", "LoadState", "UnitFileState", "Unit"};
    bool argFound = false;
    auto log = context.GetLogHandle();
    std::string systemCtlCmd = "systemctl show ";

    auto setParamValue = [&](systemdQueryParams& param, Pattern pattern) {
        argFound = true;
        OsConfigLogDebug(log, "SystemdUnitState check unit name '%s' arg '%s'", params.unitName.c_str(), param.argName.c_str());
        param.pattern = std::move(pattern);
        systemCtlCmd += "-p " + param.argName + " ";
    };

    if (params.activeState.HasValue())
    {
        setParamValue(queryParams[0], params.activeState.Value());
    }
    if (params.subState.HasValue())
    {
        setParamValue(queryParams[1], params.subState.Value());
    }
    if (params.loadState.HasValue())
    {
        setParamValue(queryParams[2], params.loadState.Value());
    }
    if (params.unitFileState.HasValue())
    {
        setParamValue(queryParams[3], params.unitFileState.Value());
    }
    if (params.unit.HasValue())
    {
        setParamValue(queryParams[4], params.unit.Value());
    }
    systemCtlCmd += "\"" + EscapeForShell(params.unitName) + "\"";

    if (!argFound)
    {
        OsConfigLogError(log, "Error: EnsureSystemdUnit: none of 'activeState subState loadState unitFileState unit' parameters are present");
        return Error("None of 'activeState subState loadState unitFileState unit' parameters are present");
    }

    Result<std::string> systemCtlOutput = context.ExecuteCommand(systemCtlCmd);
    if (!systemCtlOutput.HasValue())
    {
        OsConfigLogError(log, "Failed to execute systemctl command '%s': %s (code: %d)", systemCtlCmd.c_str(), systemCtlOutput.Error().message.c_str(),
            systemCtlOutput.Error().code);
        return Error("Failed to execute systemctl command '" + systemCtlCmd + "': " + systemCtlOutput.Error().message, systemCtlOutput.Error().code);
    }
    std::string line;
    std::istringstream sysctlValues(systemCtlOutput.Value());
    std::string mismatchMessage;

    while (std::getline(sysctlValues, line))
    {
        size_t eqSign = line.find('=');
        if (eqSign == std::string::npos)
        {
            OsConfigLogError(log, "Invalid systemctl output, missing '=' in '%s'", line.c_str());
            return Error("Invalid systemctl output, missing '=' in '" + line + "'");
        }
        auto name = line.substr(0, eqSign);
        auto value = line.substr(eqSign + 1);
        bool matched = false;
        for (auto& param : queryParams)
        {
            if (!param.pattern.HasValue() || (name != param.argName))
            {
                continue;
            }
            // Units without enablement metadata legitimately have an empty UnitFileState.
            if (value.empty() && (name != "UnitFileState"))
            {
                OsConfigLogError(log, "Empty systemctl property '%s' for unit '%s'", name.c_str(), params.unitName.c_str());
                return Error("Empty systemctl property '" + name + "' for unit '" + params.unitName + "'");
            }
            if (param.observed)
            {
                if (value != param.observedValue)
                {
                    OsConfigLogError(log, "Conflicting systemctl property '%s' for unit '%s'", name.c_str(), params.unitName.c_str());
                    return Error("Conflicting systemctl property '" + name + "' for unit '" + params.unitName + "'");
                }
                matched = true;
                break;
            }
            param.observed = true;
            param.observedValue = value;
            if (!std::regex_match(value, param.pattern->GetRegex()))
            {
                // OsConfigLogDebug(log, "Failed to match systemctl unit name '%s' for name '%s' for pattern '%s'  for value '%s' ",
                // params.unitName.c_str(), name.c_str(), param.value.c_str(), value.c_str());
                OsConfigLogDebug(log, "Failed to match systemctl unit name '%s' for name '%s' for pattern '%s'", params.unitName.c_str(), name.c_str(),
                    value.c_str());
                if (mismatchMessage.empty())
                {
                    mismatchMessage = "Failed to match systemctl unit name '" + params.unitName + "' field '" + name + "' value '" + value +
                                      "' with pattern '" + param.pattern->GetPattern() + "'";
                }
            }
            else
            {
                indicators.Compliant("Successfully matched systemctl unit name '" + params.unitName + "' field '" + name + "' value '" + value +
                                     "' with pattern '" + param.pattern->GetPattern() + "'");
            }
            matched = true;
        }
        if (matched == false)
        {
            OsConfigLogError(log, "Unexpected systemctl property '%s' for unit '%s'", name.c_str(), params.unitName.c_str());
            return Error("Unexpected systemctl property '" + name + "' for unit '" + params.unitName + "'");
        }
    }

    for (const auto& param : queryParams)
    {
        if (param.pattern.HasValue() && !param.observed)
        {
            OsConfigLogError(log, "Missing requested systemctl property '%s' for unit '%s'", param.argName.c_str(), params.unitName.c_str());
            return Error("Missing requested systemctl property '" + param.argName + "' for unit '" + params.unitName + "'");
        }
    }

    if (!mismatchMessage.empty())
    {
        return indicators.NonCompliant(mismatchMessage);
    }

    OsConfigLogDebug(log, "Success to match systemctl unit name '%s' for name all params ", params.unitName.c_str());
    return Status::Compliant;
}

} // namespace Kompli
