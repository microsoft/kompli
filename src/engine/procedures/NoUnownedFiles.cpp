// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//
// NoUnownedFiles: Fails if any file in the scanned filesystem snapshot has a UID
// that is not present in /etc/passwd (as enumerated by UsersIterator). Stops at
// the first unowned file (early exit) and returns NonCompliant. If all files
// are owned by known UIDs, returns Compliant.

#include <CommonUtils.h>
#include <Evaluator.h>
#include <FilesystemScanner.h>
#include <GroupsIterator.h>
#include <LocalFilesystem.h>
#include <NoUnownedFiles.h>
#include <UsersIterator.h>
#include <fnmatch.h>
#include <pwd.h>
#include <set>
#include <sys/stat.h>

namespace Kompli
{
static constexpr int maxUnowned = 3;

Result<Status> AuditLocalUnownedFiles(IndicatorsTree& indicators, ContextInterface& context)
{
    std::set<uid_t> users;
    std::set<gid_t> groups;
    std::vector<char> buffer(16384);
    const auto result = CheckLocalFiles(context, [&](const std::string& path, const struct stat& info) -> Result<Status> {
        if (users.insert(info.st_uid).second)
        {
            struct passwd user;
            struct passwd* found = nullptr;
            const auto code = getpwuid_r(info.st_uid, &user, buffer.data(), buffer.size(), &found);
            if (code != 0)
            {
                return Error("Cannot look up file owner", code);
            }
            if (!found)
            {
                return indicators.NonCompliant("Unknown owner of " + path);
            }
        }
        if (groups.insert(info.st_gid).second)
        {
            const auto known = IsKnownGroup(info.st_gid);
            if (!known.HasValue())
            {
                return known.Error();
            }
            if (!known.Value())
            {
                return indicators.NonCompliant("Unknown group of " + path);
            }
        }
        return Status::Compliant;
    });
    if (!result.HasValue() || result.Value() != Status::Compliant)
    {
        return result;
    }
    return indicators.Compliant("All local files and directories have known owners and groups");
}

Result<Status> AuditNoUnownedFiles(IndicatorsTree& indicators, ContextInterface& context)
{
    const std::vector<std::string> ommited_paths = {"/run/*", "/proc/*", "*/containerd/*", "*/kubelet/*", "/sys/fs/cgroup/memory/*", "/var/*/private/*"};
    // Build set of known uids and gids
    std::set<uid_t> knownUids;
    auto usersRange = UsersRange::Make(context.GetSpecialFilePath("/etc/passwd"), context.GetLogHandle());
    if (!usersRange.HasValue())
    {
        return usersRange.Error();
    }
    for (const auto& pw : usersRange.Value())
    {
        knownUids.insert(pw.pw_uid);
    }
    std::set<uid_t> knownGids;
    auto groupsRange = GroupsRange::Make(context.GetSpecialFilePath("/etc/group"), context.GetLogHandle());
    if (!groupsRange.HasValue())
    {
        return groupsRange.Error();
    }
    for (const auto& gr : groupsRange.Value())
    {
        knownGids.insert(gr.gr_gid);
    }

    // Get filesystem snapshot
    FilesystemScanner& scanner = context.GetFilesystemScanner();
    auto fsRes = scanner.GetFullFilesystem();
    if (!fsRes)
    {
        return fsRes.Error();
    }
    const auto& entries = fsRes.Value()->entries;

    int unowned = 0;
    for (const auto& kv : entries)
    {
        if (unowned >= maxUnowned)
        {
            break;
        }
        const auto& path = kv.first;
        const auto& st = kv.second.st;
        bool omit = false;
        for (const auto& pattern : ommited_paths)
        {
            if (fnmatch(pattern.c_str(), path.c_str(), 0) == 0)
            {
                OsConfigLogDebug(context.GetLogHandle(), "Skipping path %s matching omit pattern %s", path.c_str(), pattern.c_str());
                omit = true;
                break;
            }
        }
        if (omit)
        {
            continue;
        }
        if (knownUids.find(st.st_uid) == knownUids.end())
        {
            indicators.NonCompliant("Unowned file '" + path + "' with uid " + std::to_string(static_cast<long long>(st.st_uid)));
            unowned++;
        }
        if (knownGids.find(st.st_gid) == knownGids.end())
        {
            indicators.NonCompliant("Unowned file '" + path + "' with gid " + std::to_string(static_cast<long long>(st.st_gid)));
            unowned++;
        }
    }
    if (unowned > 0)
    {
        return indicators.NonCompliant("Unowned files found in the filesystem (up to " + std::to_string(maxUnowned) + " listed)");
    }
    return indicators.Compliant("All files owned by known users");
}

} // namespace Kompli
