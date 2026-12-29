// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <ContextInterface.h>
#include <MmiResults.h>
#include <functional>
#include <map>

namespace Kompli
{
using MountTypes = std::map<std::string, std::string>;
using LocalFileCheck = std::function<Result<Status>(const std::string&, const struct stat&)>;

Result<MountTypes> ReadMountTypes(ContextInterface& context, bool diskOnly);
const std::string* MountTypeForPath(const MountTypes& mounts, const std::string& path);
Result<Status> CheckLocalFiles(ContextInterface& context, const LocalFileCheck& check);
Result<Status> CheckSingleFilesystem(const std::string& directory, const LocalFileCheck& check);
Result<bool> IsKnownGroup(gid_t gid);
} // namespace Kompli
