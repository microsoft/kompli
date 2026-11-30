// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_ATOMIC_FILE_H
#define KOMPLI_ATOMIC_FILE_H

#include "Result.h"

#include <string>
#include <sys/stat.h>
#include <sys/types.h>

namespace Kompli
{
Result<bool> RemoveFileIfUnchanged(const std::string& path, const struct stat& expectedMetadata, const std::string& expectedContents);
Result<bool> CreateFileContentsAtomic(const std::string& path, const std::string& contents, mode_t mode, struct stat* created = nullptr);
Result<bool> ReplaceFileContentsAtomic(const std::string& path, const std::string& contents, struct stat* replaced = nullptr);
Result<bool> ReplaceFileContentsAtomicIfUnchanged(const std::string& path, const std::string& contents, const struct stat& expectedMetadata,
    const std::string& expectedContents);
} // namespace Kompli

#endif // KOMPLI_ATOMIC_FILE_H
