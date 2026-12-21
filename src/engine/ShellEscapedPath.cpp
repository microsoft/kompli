// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "ShellEscapedPath.h"

#include <cerrno>

namespace Kompli
{
Result<ShellEscapedPath> MakeShellEscapedPath(std::string path)
{
    static constexpr char allowed[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./+-";
    if (path.empty() || path.front() == '-' || path.find_first_not_of(allowed) != std::string::npos)
    {
        return Error("Expected a literal shell-safe path without a leading dash", EINVAL);
    }
    return ShellEscapedPath(std::move(path));
}
} // namespace Kompli
