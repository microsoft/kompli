// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <LocalFilesystem.h>
#include <StringTools.h>
#include <cerrno>
#include <cstring>
#include <fts.h>
#include <grp.h>
#include <memory>
#include <sstream>

namespace Kompli
{
namespace
{
bool AtOrBelow(const std::string& path, const std::string& root)
{
    return path == root || (path.size() > root.size() && path[root.size()] == '/' && path.compare(0, root.size(), root) == 0);
}

bool ExcludedMount(const std::string& path, const std::string& type)
{
    if (AtOrBelow(path, "/run") || AtOrBelow(path, "/tmp") || AtOrBelow(path, "/var/tmp"))
    {
        return true;
    }
    for (const auto* prefix : {"nfs", "proc", "cifs", "smb", "vfat", "iso9660", "efivarfs", "selinuxfs", "ncpfs"})
    {
        if (type.compare(0, std::strlen(prefix), prefix) == 0)
        {
            return true;
        }
    }
    return false;
}

bool ExcludedPath(const std::string& path)
{
    return AtOrBelow(path, "/sys") || AtOrBelow(path, "/snap") || AtOrBelow(path, "/boot/efi") || path.find("/containers/storage/") != std::string::npos ||
           path.find("/containerd/") != std::string::npos || path.find("/kubelet/") != std::string::npos || path.find("/docker/") != std::string::npos;
}

MountTypes::const_iterator MountForPath(const MountTypes& mounts, std::string path)
{
    while (!path.empty() && path.front() == '/')
    {
        auto it = mounts.find(path);
        if (it != mounts.end() || path == "/")
        {
            return it;
        }
        const auto slash = path.rfind('/');
        path.resize(slash == 0 ? 1 : slash);
    }
    return mounts.end();
}
} // namespace

Result<MountTypes> ReadMountTypes(ContextInterface& context, bool diskOnly)
{
    const auto output = context.ExecuteCommand(diskOnly ? "findmnt -Dkerno FSTYPE,TARGET" : "findmnt -knr -o FSTYPE,TARGET");
    if (!output.HasValue())
    {
        return Error("Cannot query mounted file systems", output.Error().code);
    }
    MountTypes mounts;
    std::istringstream lines(output.Value());
    std::string line;
    while (std::getline(lines, line))
    {
        std::istringstream fields(line);
        std::string type;
        std::string path;
        std::string extra;
        if (!(fields >> type >> path) || path.front() != '/' || fields >> extra)
        {
            return Error("Invalid mounted file system record", EBADMSG);
        }
        for (auto i = path.find("\\x"); i != std::string::npos; i = path.find("\\x", i + 1))
        {
            const auto hex = path.substr(i + 2, 2);
            const auto code = TryStringToUint(hex, 16);
            if (hex.size() != 2 || !code.HasValue() || code.Value() == 0 || code.Value() > 255)
            {
                return Error("Invalid mount target escape", EBADMSG);
            }
            path.replace(i, 4, 1, static_cast<char>(code.Value()));
        }
        mounts[path] = type;
    }
    if (mounts.empty())
    {
        return Error("No mount information available", ENODATA);
    }
    return mounts;
}

const std::string* MountTypeForPath(const MountTypes& mounts, const std::string& path)
{
    const auto mount = MountForPath(mounts, path);
    return mount == mounts.end() ? nullptr : &mount->second;
}

Result<Status> CheckSingleFilesystem(const std::string& directory, const LocalFileCheck& check)
{
    char* paths[] = {const_cast<char*>(directory.c_str()), nullptr};
    std::unique_ptr<FTS, int (*)(FTS*)> tree(fts_open(paths, FTS_PHYSICAL | FTS_XDEV | FTS_NOCHDIR, nullptr), fts_close);
    if (!tree)
    {
        return Error("Cannot open directory " + directory, errno);
    }
    for (;;)
    {
        errno = 0;
        const auto* entry = fts_read(tree.get());
        if (!entry)
        {
            if (errno != 0)
            {
                return Error("Cannot enumerate directory " + directory, errno);
            }
            return Status::Compliant;
        }
        if (entry->fts_info == FTS_DNR || entry->fts_info == FTS_ERR || entry->fts_info == FTS_NS)
        {
            return Error("Cannot inspect entry " + std::string(entry->fts_path), entry->fts_errno);
        }
        if (entry->fts_info == FTS_F || entry->fts_info == FTS_D)
        {
            auto result = check(entry->fts_path, *entry->fts_statp);
            if (!result.HasValue() || result.Value() != Status::Compliant)
            {
                return result;
            }
        }
    }
}

Result<Status> CheckLocalFiles(ContextInterface& context, const LocalFileCheck& check)
{
    auto snapshot = context.GetFilesystemScanner().GetFullFilesystem(true);
    if (!snapshot.HasValue())
    {
        return snapshot.Error();
    }
    if (snapshot.Value()->incomplete || snapshot.Value()->entries.empty())
    {
        return Error("Incomplete filesystem snapshot", EIO);
    }
    auto mounts = ReadMountTypes(context, true);
    if (!mounts.HasValue())
    {
        return mounts.Error();
    }
    for (const auto& entry : snapshot.Value()->entries)
    {
        const auto& metadata = entry.second.st;
        if ((!S_ISREG(metadata.st_mode) && !S_ISDIR(metadata.st_mode)) || ExcludedPath(entry.first))
        {
            continue;
        }
        const auto mount = MountForPath(mounts.Value(), entry.first);
        if (mount == mounts->end() || ExcludedMount(mount->first, mount->second))
        {
            continue;
        }
        const auto result = check(entry.first, metadata);
        if (!result.HasValue() || result.Value() != Status::Compliant)
        {
            return result;
        }
    }
    // The shared scanner records the boundary but does not descend into tmpfs or FUSE.
    for (const auto& mount : mounts.Value())
    {
        if ((mount.second == "tmpfs" || mount.second.compare(0, 4, "fuse") == 0) && !ExcludedMount(mount.first, mount.second) && !ExcludedPath(mount.first))
        {
            const auto result = CheckSingleFilesystem(mount.first, [&](const std::string& path, const struct stat& info) -> Result<Status> {
                if (ExcludedPath(path) || MountTypeForPath(mounts.Value(), path) != &mount.second)
                {
                    return Status::Compliant;
                }
                return check(path, info);
            });
            if (!result.HasValue() || result.Value() != Status::Compliant)
            {
                return result;
            }
        }
    }
    return Status::Compliant;
}

Result<bool> IsKnownGroup(gid_t gid)
{
    struct group group;
    struct group* found = nullptr;
    std::vector<char> buffer(16384);
    const auto code = getgrgid_r(gid, &group, buffer.data(), buffer.size(), &found);
    if (code != 0)
    {
        return Error("Cannot look up group ID " + std::to_string(gid), code);
    }
    return found != nullptr;
}
} // namespace Kompli
