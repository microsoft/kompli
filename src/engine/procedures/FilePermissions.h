// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_FILE_PERMISSIONS_H
#define KOMPLI_PROCEDURES_FILE_PERMISSIONS_H

#include <Behavior.h>
#include <Evaluator.h>
#include <Pattern.h>
#include <Separated.h>

namespace Kompli
{

struct FilePermissionsParams
{
    /// Path to the file
    std::string path;

    /// Required owner of the file, single or | separated, first one is used for remediation
    Optional<Separated<Pattern, '|'>> owner;

    /// Required group of the file, single or | separated, first one is used for remediation
    Optional<Separated<Pattern, '|'>> group;

    /// Expected numeric group ID
    Optional<int> groupId;

    /// Required octal permissions of the file
    /// pattern: ^[0-7]{3,4}$
    Optional<mode_t> permissions;

    /// Required octal permissions of the file - mask
    /// pattern: ^[0-7]{3,4}$
    Optional<mode_t> mask;

    /// Behavior when checking file existence
    Optional<Behavior> behavior = Behavior::AtLeastOneExists;
};

Result<Status> AuditFilePermissions(const FilePermissionsParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> RemediateFilePermissions(const FilePermissionsParams& params, IndicatorsTree& indicators, ContextInterface& context);

struct FilePermissionsCollectionParams
{
    /// Directory path
    std::string directory;

    /// Whether to recurse
    Optional<bool> recurse = true;

    Optional<bool> directoriesOnly = false;

    Optional<bool> allFileTypes = false;

    Optional<bool> excludeSymlinks = false;

    Optional<bool> excludeDirectories = false;

    Optional<int> maximumUid;

    Optional<int> maximumGid;

    /// File pattern
    std::string filePattern;

    Optional<bool> filePatternIsRegex = false;

    /// Required owner of the file, single or | separated, first one is used for remediation
    Optional<Separated<Pattern, '|'>> owner;

    /// Required group of the file, single or | separated, first one is used for remediation
    Optional<Separated<Pattern, '|'>> group;

    /// Expected numeric group ID
    Optional<int> groupId;

    /// Required octal permissions of the file
    /// pattern: ^[0-7]{3,4}$
    Optional<mode_t> permissions;

    /// Required octal permissions of the file - mask
    /// pattern: ^[0-7]{3,4}$
    Optional<mode_t> mask;

    /// Behavior when checking file existence
    Optional<Behavior> behavior = Behavior::AtLeastOneExists;

    /// Select audit-only physical file selection or a single directory check
    /// pattern: ^2$
    Optional<std::string> configurationVersion;
};

Result<Status> AuditFilePermissionsCollection(const FilePermissionsCollectionParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> RemediateFilePermissionsCollection(const FilePermissionsCollectionParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
#endif // KOMPLI_PROCEDURES_FILE_PERMISSIONS_H
