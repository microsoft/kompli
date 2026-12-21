// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <StringTools.h>
#include <SystemdCatConfig.h>

namespace Kompli
{
Result<std::string> SystemdCatConfig(const std::string& filename, ContextInterface& context)
{
    // Security: Escape filename to prevent command injection
    auto escapedFilename = EscapeForShell(filename);
    auto result = context.ExecuteShellCommand("systemd-analyze cat-config \"" + escapedFilename + "\"");
    if (!result.HasValue())
    {
        return result;
    }

    return result.Value();
}
}; // namespace Kompli
