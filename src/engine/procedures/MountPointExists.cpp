// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <Evaluator.h>
#include <MountPointExists.h>
#include <StringTools.h>
#include <cerrno>
#include <sstream>
#include <string>

namespace Kompli
{

Result<Status> AuditMountPointExists(const MountPointExistsParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    const bool checkType = params.requirePersistent.HasValue();
    if (checkType && (params.mountPoint.empty() || params.mountPoint.front() != '/' || params.mountPoint.find_first_of(" \t\r\n") != std::string::npos))
    {
        return Error("Expected an absolute mount target without whitespace", EINVAL);
    }
    auto findMntOutput = context.ExecuteCommand(checkType ? "findmnt -knr -o TARGET,FSTYPE" : "findmnt -knl");
    if (!findMntOutput.HasValue())
    {
        if (checkType && (findMntOutput.Error().code == ENOENT || findMntOutput.Error().code == 127))
        {
            return indicators.NonCompliant("findmnt is unavailable");
        }
        return Error("Failed to execute findmnt command");
    }

    std::istringstream findMntStream(findMntOutput.Value());
    std::string line;
    while (std::getline(findMntStream, line))
    {
        std::string reportedMountPoint = line.substr(0, line.find(" "));
        if (reportedMountPoint == params.mountPoint)
        {
            if (checkType)
            {
                std::istringstream fields(line);
                std::string type;
                if (!(fields >> reportedMountPoint >> type))
                {
                    return Error("Missing file system type for " + params.mountPoint, EBADMSG);
                }
                type = ToLower(type);
                if (params.requirePersistent.Value() && (type == "tmpfs" || type == "ramfs"))
                {
                    return indicators.NonCompliant(params.mountPoint + " uses volatile storage (" + type + ")");
                }
                return indicators.Compliant(params.mountPoint + " is mounted on " + type);
            }
            return indicators.Compliant("Mount point " + params.mountPoint + " is mounted");
        }
    }

    return indicators.NonCompliant("Mount point " + params.mountPoint + " is not mounted");
}

} // namespace Kompli
