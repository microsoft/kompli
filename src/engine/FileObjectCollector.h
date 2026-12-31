// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_FILE_OBJECT_COLLECTOR_H
#define KOMPLI_FILE_OBJECT_COLLECTOR_H

#include <Result.h>
#include <VariableResolver.h>
#include <cstddef>
#include <string>

namespace Kompli
{
class ContextInterface;

enum class RootSymlinkPolicy
{
    FollowRegular,
    Reject,
};

struct FileCollectionPolicy
{
    RootSymlinkPolicy rootSymlinks = RootSymlinkPolicy::FollowRegular;
    std::size_t contentBytes = 1024 * 1024;
    std::size_t occurrences = 16384;
    std::size_t captureBytes = 65536;
    std::size_t capturedBytes = 1024 * 1024;
    std::size_t values = 65536;
    std::size_t readRetries = 128;
};

// Read the pinned regular file, with a size bound and a stability check. The caller resolves the path.
Result<std::string> ReadExactFile(const ContextInterface& context, const std::string& path, FileCollectionPolicy policy = {});
Result<VariableResolution::ObjectCollection> CollectNameserverObject(const ContextInterface& context, const std::string& path, FileCollectionPolicy policy = {});
} // namespace Kompli

#endif // KOMPLI_FILE_OBJECT_COLLECTOR_H
