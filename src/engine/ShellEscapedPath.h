// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_SHELLESCAPEDPATH_H
#define KOMPLI_SHELLESCAPEDPATH_H

#include "Result.h"

namespace Kompli
{
class ShellEscapedPath
{
public:
    const std::string& Path() const noexcept
    {
        return mPath;
    }

private:
    explicit ShellEscapedPath(std::string path)
        : mPath(std::move(path))
    {
    }

    friend Result<ShellEscapedPath> MakeShellEscapedPath(std::string path);

    std::string mPath;
};

// Accepts only a single literal path using portable ASCII filename characters
// plus '+'. This is not a filesystem, traversal, or executable trust check.
Result<ShellEscapedPath> MakeShellEscapedPath(std::string path);
} // namespace Kompli

#endif // KOMPLI_SHELLESCAPEDPATH_H
