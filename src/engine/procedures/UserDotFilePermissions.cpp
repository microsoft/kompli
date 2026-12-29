// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
#include <Evaluator.h>
#include <FilePermissions.h>
#include <FileTreeWalk.h>
#include <ListValidShells.h>
#include <LocalFilesystem.h>
#include <Result.h>
#include <UserDotFilePermissions.h>
#include <UsersIterator.h>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <pwd.h>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace Kompli
{
using std::map;
using std::string;

Result<Status> AuditLocalUserDotFiles(IndicatorsTree& indicators, ContextInterface& context)
{
    const auto shells = ListValidShells(context);
    if (!shells.HasValue())
    {
        return shells.Error();
    }
    auto users = UsersRange::Make(context.GetSpecialFilePath("/etc/passwd"), context.GetLogHandle());
    if (!users.HasValue())
    {
        return users.Error();
    }
    const auto mounts = ReadMountTypes(context, false);
    if (!mounts.HasValue())
    {
        return mounts.Error();
    }
    static const std::set<string> remote{"nfs", "nfs4", "cifs", "smbfs", "smb3", "fuse.sshfs", "afs", "ncpfs", "glusterfs", "ceph"};
    bool checked = false;
    for (const auto& user : users.Value())
    {
        if (!user.pw_shell || !*user.pw_shell || !shells->count(user.pw_shell) || !user.pw_dir || !*user.pw_dir)
        {
            continue;
        }
        const string home(user.pw_dir);
        const auto* type = MountTypeForPath(mounts.Value(), home);
        if (!type)
        {
            return Error("Cannot determine home file system type", ENODATA);
        }
        if (remote.count(*type))
        {
            continue;
        }
        struct stat metadata;
        if (lstat(home.c_str(), &metadata) != 0)
        {
            if (errno == ENOENT)
            {
                continue;
            }
            return Error("Cannot inspect local home", errno);
        }
        if (!S_ISDIR(metadata.st_mode))
        {
            continue;
        }
        checked = true;
        const auto group = IsKnownGroup(user.pw_gid);
        const auto result = CheckSingleFilesystem(home, [&](const string& path, const struct stat& st) -> Result<Status> {
            if (!S_ISREG(st.st_mode) || st.st_dev != metadata.st_dev)
            {
                return Status::Compliant;
            }
            const auto name = path.substr(path.rfind('/') + 1);
            if (name.empty() || name.front() != '.')
            {
                return Status::Compliant;
            }
            if (!group.HasValue())
            {
                return group.Error();
            }
            if (name == ".forward" || name == ".rhosts")
            {
                return indicators.NonCompliant("Disallowed file in local home: " + path);
            }
            const mode_t mask = name == ".netrc" || name == ".bash_history" ? 0177 : 0133;
            if (!group.Value() || user.pw_uid != st.st_uid || user.pw_gid != st.st_gid || (st.st_mode & mask))
            {
                return indicators.NonCompliant("Unexpected ownership or mode for " + path);
            }
            return Status::Compliant;
        });
        if (!result.HasValue() || result.Value() != Status::Compliant)
        {
            return result;
        }
    }
    return indicators.Compliant(checked ? "Local interactive user dot files are restricted" : "No applicable local home");
}

// NOTE: This procedure enumerates real accounts via UsersRange::Make() (hardcoded /etc/passwd)
// and resolves groups and home directories through libc (getgrgid) and the live filesystem, with
// no injection seam. The ".rhosts"/".forward" NonCompliant detection path therefore cannot be
// exercised by a deterministic unit test without first refactoring the account/group/home-directory
// lookups to accept caller-supplied sources.
Result<Status> AuditUserDotFilePermissions(IndicatorsTree& indicators, ContextInterface& context)
{
    const auto validShells = ListValidShells(context);
    if (!validShells.HasValue())
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to get valid shells: %s", validShells.Error().message.c_str());
        return validShells.Error();
    }

    auto status = Status::Compliant;
    auto users = UsersRange::Make(context.GetLogHandle());
    if (!users.HasValue())
    {
        return users.Error();
    }

    for (const auto& pwd : users.Value())
    {
        const auto shell = string(pwd.pw_shell);
        const auto it = validShells->find(shell);
        if (it == validShells->end())
        {
            OsConfigLogDebug(context.GetLogHandle(), "User '%s' has shell '%s' not listed in valid shells", pwd.pw_name, pwd.pw_shell);
            continue;
        }

        const auto* group = getgrgid(pwd.pw_gid);
        if (nullptr == group)
        {
            OsConfigLogError(context.GetLogHandle(), "Failed to get group for user '%s': %s", pwd.pw_name, strerror(errno));
            return Error(string("Failed to get group for user: ") + strerror(errno), errno);
        }

        auto ftwCallback = [pwd, group, &indicators, &context](const string& directory, const std::string& filename, const struct stat& st) -> Result<Status> {
            if (!S_ISREG(st.st_mode))
            {
                OsConfigLogDebug(context.GetLogHandle(), "Skipping non-regular file '%s'", filename.c_str());
                return Status::Compliant;
            }

            if (filename.find(".") != 0)
            {
                OsConfigLogDebug(context.GetLogHandle(), "Skipping entry '%s' as its name doesn't start with '.'", filename.c_str());
                return Status::Compliant;
            }

            if (filename == ".forward" || filename == ".rhosts")
            {
                return indicators.NonCompliant("'" + filename + "' exists in home directory '" + pwd.pw_dir + "'");
            }

            Result<Status> result = Status::Compliant;
            const auto path = directory + "/" + filename;

            // Performs a file permissions check and updates the result in case of error or non-compliance
            auto checkFile = [pwd, group, &path, &indicators, &context, &result](const mode_t mask) {
                auto groupPattern = Pattern::Make(group->gr_name);
                if (!groupPattern.HasValue())
                {
                    result = groupPattern.Error();
                    return;
                }

                auto pwdPattern = Pattern::Make(pwd.pw_name);
                if (!pwdPattern.HasValue())
                {
                    result = pwdPattern.Error();
                    return;
                }

                FilePermissionsParams params;
                params.path = path;
                params.owner = {{std::move(pwdPattern.Value())}};
                params.group = {{std::move(groupPattern.Value())}};
                params.mask = mask;
                indicators.Push("AuditFilePermissions");
                auto subResult = AuditFilePermissions(params, indicators, context);
                if (!subResult.HasValue())
                {
                    OsConfigLogError(context.GetLogHandle(), "Failed to check permissions for file '%s': %s", path.c_str(), subResult.Error().message.c_str());
                    result = subResult.Error();
                    return;
                }
                indicators.Back().status = subResult.Value();
                indicators.Pop();

                if (subResult.Value() == Status::NonCompliant)
                {
                    result = subResult.Value();
                }
            };

            if (result.HasValue() && filename == ".netrc")
            {
                checkFile(0177);
            }

            if (result.HasValue() && filename == ".bash_history")
            {
                checkFile(0177);
            }

            if (result.HasValue())
            {
                checkFile(0133);
            }

            return result;
        };

        auto result = FileTreeWalk(pwd.pw_dir, ftwCallback, BreakOnNonCompliant::True, context);
        if (!result.HasValue() || result.Value() == Status::NonCompliant)
        {
            OsConfigLogDebug(context.GetLogHandle(), "Directory validation for user %s id %d returned NonCompliant, but continuing", pwd.pw_name, pwd.pw_uid);
            status = Status::NonCompliant;
        }
    }

    return status;
}

Result<Status> RemediateUserDotFilePermissions(IndicatorsTree&, ContextInterface&)
{
    // A null remediation handler falls back to audit, potentially claiming
    // success without fixing the file. Keep this explicit disabled handler.
    return Error("UserDotFilePermissions remediation is disabled", ENOTSUP);
}

} // namespace Kompli
