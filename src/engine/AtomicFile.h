// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_ATOMIC_FILE_H
#define KOMPLI_ATOMIC_FILE_H

#include "Result.h"

#include <limits>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>

namespace Kompli
{
struct AtomicFileSnapshot
{
    struct stat metadata;
    std::string contents;
};
Result<AtomicFileSnapshot> ReadAtomicFileSnapshot(const std::string& path, size_t maxBytes = std::numeric_limits<size_t>::max());
Result<bool> RemoveFileIfUnchanged(const std::string& path, const struct stat& expectedMetadata, const std::string& expectedContents);
Result<bool> CreateFileContentsAtomic(const std::string& path, const std::string& contents, mode_t mode, struct stat* created = nullptr);
Result<bool> ReplaceFileContentsAtomic(const std::string& path, const std::string& contents, struct stat* replaced = nullptr);
Result<bool> ReplaceFileContentsAtomicIfUnchanged(const std::string& path, const std::string& contents, const struct stat& expectedMetadata,
    const std::string& expectedContents, struct stat* replaced = nullptr);
} // namespace Kompli

#endif // KOMPLI_ATOMIC_FILE_H
