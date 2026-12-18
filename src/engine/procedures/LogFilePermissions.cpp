// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <Bindings.h>
#include <Evaluator.h>
#include <FilePermissions.h>
#include <FileTreeWalk.h>
#include <GroupsIterator.h>
#include <ListValidShells.h>
#include <LogFilePermissions.h>
#include <Result.h>
#include <Users.h>
#include <UsersIterator.h>
#include <algorithm>
#include <cerrno>
#include <fnmatch.h>
#include <fts.h>
#include <map>
#include <memory>
#include <pwd.h>
#include <regex>
#include <set>
#include <string>
#include <sys/stat.h>

namespace Kompli
{
namespace
{

// Global map of fnmatch patterns to file permission arguments
// Pattern -> {args}
const std::map<std::string, std::map<std::string, std::string>> g_logfilePatterns = {
    {"lastlog", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"lastlog.*", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"wtmp", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"wtmp.*", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"wtmp-*", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"btmp", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"btmp.*", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"btmp-*", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"README", {{"owner", "root"}, {"group", "root|utmp"}, {"mask", "0113"}}},
    {"cloud-init.log*", {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0133"}}},
    {"localmessages*", {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0133"}}},
    {"waagent.log*", {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0133"}}},
    {"secure{,*.*,.*,-*}", {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0137"}}},
    {"auth.log", {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0137"}}},
    {"syslog", {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0137"}}},
    {"messages", {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0137"}}},
    {"sssd", {{"owner", "root|SSSD"}, {"group", "root|SSSD"}, {"mask", "0117"}}},
    {"SSSD", {{"owner", "root|SSSD"}, {"group", "root|SSSD"}, {"mask", "0117"}}},
    {"gdm", {{"owner", "root"}, {"group", "root|gdm|gdm3"}, {"mask", "0117"}}},
    {"gdm3", {{"owner", "root"}, {"group", "root|gdm|gdm3"}, {"mask", "0117"}}},
    {"*.journal", {{"owner", "root"}, {"group", "root|systemd-journal"}, {"mask", "0137"}}},
    {"*.journal~", {{"owner", "root"}, {"group", "root|systemd-journal"}, {"mask", "0137"}}},
};

// Default arguments for files that don't match any pattern.
const std::map<std::string, std::string> g_defaultLogfileArgs = {{"owner", "root|syslog"}, {"group", "root|adm"}, {"mask", "0137"}};

using DaemonUidSet = std::set<uid_t>;

// Builds the set of uids that belong to root or a daemon/service account (one whose login shell is
// not a valid interactive shell per /etc/shells). Computed once from /etc/passwd so we don't have to
// look up each file's owner while walking the log directory.
Result<DaemonUidSet> BuildDaemonUidSet(ContextInterface& context)
{
    auto validShells = ListValidShells(context);
    if (!validShells.HasValue())
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to list valid shells: %s", validShells.Error().message.c_str());
        return validShells.Error();
    }

    auto users = UsersRange::Make(context.GetSpecialFilePath("/etc/passwd"), context.GetLogHandle());
    if (!users.HasValue())
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to enumerate users: %s", users.Error().message.c_str());
        return users.Error();
    }

    DaemonUidSet daemonUids;
    for (const auto& user : users.Value())
    {
        const std::string name = (user.pw_name != nullptr) ? user.pw_name : std::string();
        const std::string shell = (user.pw_shell != nullptr) ? user.pw_shell : std::string();
        if (name == "root" || validShells.Value().find(shell) == validShells.Value().end())
        {
            daemonUids.insert(user.pw_uid);
        }
    }

    return daemonUids;
}

FilePermissionsParams GetFilePermissionsParams(const std::string& filename, std::map<std::string, std::string> args)
{
    args["path"] = filename;
    auto result = BindingsImpl::ParseArguments<FilePermissionsParams>(args);
    if (!result.HasValue())
    {
        throw std::logic_error("invalid static permissions map");
    }
    return result.Value();
}

FilePermissionsParams GetDefaultFilePermissionArgs(const std::string& fullPath, const struct stat& statInfo, const DaemonUidSet& daemonUids, bool remediate)
{
    if (!remediate && daemonUids.find(statInfo.st_uid) != daemonUids.end())
    {
        return GetFilePermissionsParams(fullPath, {{"mask", "0137"}});
    }

    return GetFilePermissionsParams(fullPath, g_defaultLogfileArgs);
}

FilePermissionsParams GetFilePermissionArgs(const std::string& filename, const std::string& fullPath, const struct stat& statInfo,
    const DaemonUidSet& daemonUids, bool remediate)
{
    const std::string aptPathSuffix = "/apt/" + filename;
    if (fullPath.size() >= aptPathSuffix.size() && fullPath.compare(fullPath.size() - aptPathSuffix.size(), aptPathSuffix.size(), aptPathSuffix) == 0)
    {
        return GetFilePermissionsParams(fullPath, {{"owner", "root"}, {"group", "root|adm"}, {"mask", "0133"}});
    }

    for (const auto& pattern : g_logfilePatterns)
    {
        if (fnmatch(pattern.first.c_str(), filename.c_str(), FNM_CASEFOLD) == 0)
        {
            return GetFilePermissionsParams(fullPath, pattern.second);
        }
    }

    return GetDefaultFilePermissionArgs(fullPath, statInfo, daemonUids, remediate);
}

struct LowAccessOwners
{
    uid_t uidMin;
    std::set<gid_t> emptyGroups;
    std::set<gid_t> interactivePrimaryGroups;
};

Result<LowAccessOwners> GetLowAccessOwners(ContextInterface& context)
{
    auto uidMin = GetUidMin(context);
    if (!uidMin.HasValue())
        return uidMin.Error();
    LowAccessOwners owners{uidMin.Value(), {}, {}};
    auto groups = GroupsRange::Make(context.GetSpecialFilePath("/etc/group"), context.GetLogHandle());
    if (!groups.HasValue())
        return groups.Error();
    for (const auto& group : groups.Value())
        if (!group.gr_mem || !group.gr_mem[0])
            owners.emptyGroups.insert(group.gr_gid);
    auto users = UsersRange::Make(context.GetSpecialFilePath("/etc/passwd"), context.GetLogHandle());
    if (!users.HasValue())
        return users.Error();
    for (const auto& user : users.Value())
        if (user.pw_uid >= owners.uidMin)
            owners.interactivePrimaryGroups.insert(user.pw_gid);
    return owners;
}

const char* LowAccessMask(const std::string& name)
{
    for (auto pattern : {"lastlog", "lastlog.*", "wtmp", "wtmp.*", "wtmp-*", "README"})
        if (fnmatch(pattern, name.c_str(), 0) == 0)
            return "0113";
    for (auto pattern : {"secure", "secure.*", "secure-*", "auth.log", "auth.log.*", "syslog", "syslog.*", "syslog-*", "messages", "messages.*",
             "messages-*", "*.journal", "*.journal~", "kern.log", "kern.log.*", "aide.log", "aide.log.*", "term.log", "term.log.*", "mail.log",
             "mail.log.*", "ufw.log", "ufw.log.*"})
        if (fnmatch(pattern, name.c_str(), 0) == 0)
            return "0137";
    for (auto pattern : {"btmp", "btmp.*", "btmp-*", "SSSD", "sssd", "gdm", "gdm3"})
        if (fnmatch(pattern, name.c_str(), 0) == 0)
            return "0117";
    return "0133";
}

FilePermissionsParams GetLowAccessArgs(const std::string& filename, const std::string& path, const struct stat& metadata, const LowAccessOwners& owners)
{
    std::map<std::string, std::string> args{{"mask", LowAccessMask(filename)}};
    const bool serviceOwner = metadata.st_uid < owners.uidMin && owners.emptyGroups.count(metadata.st_gid);
    if (!serviceOwner)
        args["owner"] = "root|syslog";
    if (!serviceOwner || owners.interactivePrimaryGroups.count(metadata.st_gid))
        args["group"] = "root|adm";
    return GetFilePermissionsParams(path, args);
}

Result<Status> ProcessLogfile(const std::string& path, const std::string& filename, const struct stat& statInfo, const DaemonUidSet& daemonUids,
    const LowAccessOwners* low, IndicatorsTree& indicators, ContextInterface& context, bool remediate)
{
    if (S_ISDIR(statInfo.st_mode))
    {
        return Status::Compliant;
    }

    if (S_ISLNK(statInfo.st_mode))
    {
        OsConfigLogDebug(context.GetLogHandle(), "Skipping symbolic link: %s/%s", path.c_str(), filename.c_str());
        return Status::Compliant;
    }

    if (!S_ISREG(statInfo.st_mode))
    {
        return Status::Compliant;
    }

    const std::string fullPath = path + "/" + filename;
    const auto params = low ? GetLowAccessArgs(filename, fullPath, statInfo, *low) : GetFilePermissionArgs(filename, fullPath, statInfo, daemonUids, remediate);

    OsConfigLogDebug(context.GetLogHandle(), "Processing logfile: %s with pattern-matched permissions", fullPath.c_str());

    indicators.Push("FilePermissionsCheck for " + fullPath);

    Result<Status> result = remediate ? RemediateFilePermissions(params, indicators, context) : AuditFilePermissions(params, indicators, context);
    if (!result.HasValue())
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to %s permissions for logfile '%s': %s", remediate ? "remediate" : "audit", fullPath.c_str(),
            result.Error().message.c_str());
        return result.Error();
    }
    indicators.Back().status = result.Value();
    indicators.Pop();

    if (result.Value() != Status::Compliant)
    {
        OsConfigLogInfo(context.GetLogHandle(), "Logfile %s is non-compliant", fullPath.c_str());
        return Status::NonCompliant;
    }

    return result.Value();
}

FilePermissionsParams LogProfileV4(const std::string& path, const std::string& filename, const struct stat& info, const DaemonUidSet& daemons)
{
    static const std::regex package(R"(^(dnf[0-9]*\.|hawkey\.log|zypper\.log|yum\.log))");
    const auto parent = path.substr(0, path.size() - filename.size());
    const auto matches = [&](std::initializer_list<const char*> patterns) {
        return std::any_of(patterns.begin(), patterns.end(), [&](const char* pattern) { return fnmatch(pattern, filename.c_str(), 0) == 0; });
    };
    if ((parent.size() >= 5 && parent.compare(parent.size() - 5, 5, "/apt/") == 0) ||
        (parent.size() >= 6 && parent.compare(parent.size() - 6, 6, "/zypp/") == 0) || std::regex_search(filename, package))
    {
        return GetFilePermissionsParams(path, {{"owner", "root"}, {"group", "root|adm"}, {"mask", "0133"}});
    }
    if (matches({"lastlog", "lastlog.*", "wtmp", "wtmp.*", "wtmp-*", "btmp", "btmp.*", "btmp-*", "README"}))
    {
        return GetFilePermissionsParams(path, g_logfilePatterns.at("lastlog"));
    }
    if (matches({"cloud-init.log*", "localmessages*", "waagent.log*"}))
    {
        return GetFilePermissionsParams(path, g_logfilePatterns.at("cloud-init.log*"));
    }
    if (matches({"secure", "secure.*", "secure-*", "auth.log", "syslog", "messages"}))
    {
        return GetFilePermissionsParams(path, g_defaultLogfileArgs);
    }
    if (matches({"*.journal", "*.journal~"}))
    {
        return GetFilePermissionsParams(path, g_logfilePatterns.at("*.journal"));
    }
    return GetDefaultFilePermissionArgs(path, info, daemons, false);
}

Result<Status> AuditLinkedLogs(const std::string& directory, IndicatorsTree& indicators, ContextInterface& context)
{
    auto daemons = BuildDaemonUidSet(context);
    if (!daemons.HasValue())
    {
        return daemons.Error();
    }
    char* paths[] = {const_cast<char*>(directory.c_str()), nullptr};
    std::unique_ptr<FTS, int (*)(FTS*)> tree(fts_open(paths, FTS_LOGICAL | FTS_NOCHDIR, nullptr), fts_close);
    if (!tree)
    {
        return Error("Cannot open log directory", errno);
    }
    for (;;)
    {
        errno = 0;
        const auto* entry = fts_read(tree.get());
        if (!entry)
        {
            if (errno != 0)
            {
                return Error("Cannot enumerate log directory", errno);
            }
            return Status::Compliant;
        }
        if (entry->fts_info == FTS_ERR || entry->fts_info == FTS_DNR || entry->fts_info == FTS_NS)
        {
            return Error("Cannot inspect log entry " + std::string(entry->fts_path), entry->fts_errno);
        }
        if (entry->fts_info == FTS_F)
        {
            auto check = LogProfileV4(entry->fts_path, entry->fts_name, *entry->fts_statp, daemons.Value());
            auto result = AuditFilePermissions(check, indicators, context);
            if (!result.HasValue() || result.Value() != Status::Compliant)
            {
                return result;
            }
        }
    }
}

Result<Status> WalkLogfiles(const LogFilePermissionsParams& params, IndicatorsTree& indicators, ContextInterface& context, bool remediate)
{
    if (params.configurationVersion.HasValue())
    {
        if (params.configurationVersion.Value() != "4" || params.lowAccess.Value() || params.path->empty())
        {
            return Error("Invalid log configuration version or profile combination", EINVAL);
        }
        if (remediate)
        {
            return Error("Versioned log checks are audit-only", ENOTSUP);
        }
        return AuditLinkedLogs(params.path.Value(), indicators, context);
    }
    if (params.lowAccess.Value())
    {
        auto owners = GetLowAccessOwners(context);
        if (!owners.HasValue())
            return owners.Error();
        return FileTreeWalk(
            params.path.Value(),
            [&](const std::string& dir, const std::string& file, const struct stat& sb) {
                return ProcessLogfile(dir, file, sb, {}, &owners.Value(), indicators, context, remediate);
            },
            BreakOnNonCompliant::False, context);
    }
    auto daemonUids = BuildDaemonUidSet(context);
    if (!daemonUids.HasValue())
    {
        return daemonUids.Error();
    }

    auto callback = [&](const std::string& dirPath, const std::string& filename, const struct stat& statInfo) -> Result<Status> {
        return ProcessLogfile(dirPath, filename, statInfo, daemonUids.Value(), nullptr, indicators, context, remediate);
    };

    return FileTreeWalk(params.path.Value(), callback, BreakOnNonCompliant::False, context);
}

} // anonymous namespace

Result<Status> AuditLogFilePermissions(const LogFilePermissionsParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    assert(params.path.HasValue());
    OsConfigLogInfo(context.GetLogHandle(), "Auditing logfile access permissions in directory: %s", params.path->c_str());
    auto result = WalkLogfiles(params, indicators, context, false);

    if (!result.HasValue())
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to walk log directory '%s': %s", params.path->c_str(), result.Error().message.c_str());
        return result.Error();
    }

    if (result.Value() == Status::Compliant)
    {
        return indicators.Compliant("All logfiles in " + params.path.Value() + " have correct access permissions");
    }
    else
    {
        return indicators.NonCompliant("One or more logfiles in " + params.path.Value() + " have incorrect access permissions");
    }
}

Result<Status> RemediateLogFilePermissions(const LogFilePermissionsParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    assert(params.path.HasValue());
    OsConfigLogInfo(context.GetLogHandle(), "Remediating logfile access permissions in directory: %s", params.path->c_str());

    auto result = WalkLogfiles(params, indicators, context, true);

    if (!result.HasValue())
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to walk log directory '%s': %s", params.path->c_str(), result.Error().message.c_str());
        return result.Error();
    }

    if (result.Value() == Status::Compliant)
    {
        return indicators.Compliant("Successfully set correct access permissions for all logfiles in " + params.path.Value());
    }
    else
    {
        return indicators.NonCompliant("Failed to set correct access permissions for one or more logfiles in " + params.path.Value());
    }
}

} // namespace Kompli
