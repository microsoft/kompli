// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <SystemdCatConfig.h>

namespace Kompli
{
Result<std::string> SystemdCatConfig(const std::string& filename, ContextInterface& context)
{
    const auto file = MakeShellEscapedPath(filename);
    if (!file.HasValue())
    {
        return file.Error();
    }
    const auto executable = MakeShellEscapedPath("/usr/bin/systemd-analyze");
    if (!executable.HasValue())
    {
        return executable.Error();
    }
    return context.ExecuteCommand(executable.Value(), {"cat-config", file->Path()});
}
}; // namespace Kompli
