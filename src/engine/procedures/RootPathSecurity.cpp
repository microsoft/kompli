// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CommonUtils.h>
#include <RootPathSecurity.h>
#include <cerrno>
#include <climits>
#include <pwd.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace Kompli
{
namespace
{
bool SafeDirectory(const struct stat& metadata)
{
    return S_ISDIR(metadata.st_mode) && metadata.st_uid == 0 && (metadata.st_mode & 0022) == 0;
}

std::string Parent(const std::string& path)
{
    const auto end = path.rfind('/');
    return end == 0 ? "/" : path.substr(0, end);
}

Result<bool> SafeMissingPath(std::string path)
{
    // Resolve links, including dangling links, before checking the existing ancestors.
    std::string resolved = "/";
    unsigned links = 0;
    struct stat info;
    while (!path.empty())
    {
        const auto end = path.find('/');
        const auto part = path.substr(0, end);
        path = end == std::string::npos ? "" : path.substr(end + 1);
        if (part.empty() || part == ".")
        {
            continue;
        }
        if (part == "..")
        {
            resolved = Parent(resolved);
            continue;
        }
        const auto next = resolved == "/" ? "/" + part : resolved + "/" + part;
        if (lstat(next.c_str(), &info) != 0)
        {
            if (errno != ENOENT)
            {
                return Error("Cannot inspect root login PATH component", errno);
            }
        }
        else if (S_ISLNK(info.st_mode))
        {
            if (++links > 40)
            {
                return Error("Too many links in root login PATH", ELOOP);
            }
            char target[PATH_MAX];
            auto size = readlink(next.c_str(), target, sizeof(target));
            if (size <= 0 || static_cast<size_t>(size) == sizeof(target))
            {
                return Error("Cannot resolve link in root login PATH", size < 0 ? errno : ENAMETOOLONG);
            }
            if (target[0] == '/')
            {
                resolved = "/";
            }
            path = std::string(target, static_cast<size_t>(size)) + "/" + path;
            continue;
        }
        resolved = next;
    }
    for (;; resolved = Parent(resolved))
    {
        if (lstat(resolved.c_str(), &info) == 0)
        {
            if (!SafeDirectory(info))
            {
                return false;
            }
        }
        else if (errno != ENOENT)
        {
            return Error("Cannot inspect root login PATH ancestor", errno);
        }
        if (resolved == "/")
        {
            return true;
        }
    }
}
} // namespace

Result<Status> AuditRootLoginPath(IndicatorsTree& indicators, ContextInterface& context)
{
    const auto result = context.ExecuteCommand(geteuid() == 0 ? "su - root -c 'printenv PATH'" : "sudo -n su - root -c 'printenv PATH'");
    if (!result.HasValue())
    {
        return indicators.NonCompliant("Cannot obtain the root login PATH");
    }
    auto value = result.Value();
    if (!value.empty() && value.back() == '\n')
    {
        value.pop_back();
    }
    if (value.empty() || value.back() == ':' || value.find_first_of("\r\n") != std::string::npos)
    {
        return indicators.NonCompliant("Empty or invalid root login PATH");
    }
    std::istringstream paths(value);
    std::string path;
    while (std::getline(paths, path, ':'))
    {
        if (path.empty() || path == "." || path == "..")
        {
            return indicators.NonCompliant("Empty or current directory in root login PATH");
        }
        struct stat metadata;
        if (stat(path.c_str(), &metadata) == 0)
        {
            if (!SafeDirectory(metadata))
            {
                return indicators.NonCompliant("Unsafe directory in root login PATH: " + path);
            }
            continue;
        }
        if (errno != ENOENT)
        {
            return Error("Cannot inspect root login PATH directory", errno);
        }
        if (path.front() != '/')
        {
            return indicators.NonCompliant("Missing relative directory in root login PATH");
        }
        const auto safe = SafeMissingPath(path);
        if (!safe.HasValue())
        {
            return safe.Error();
        }
        if (!safe.Value())
        {
            return indicators.NonCompliant("Unsafe ancestor of missing root login directory: " + path);
        }
    }
    return indicators.Compliant("Root login PATH directories and required ancestors are protected");
}

Result<Status> AuditRootPathSecurity(IndicatorsTree& indicators, ContextInterface& context)
{
    UNUSED(context);

    // Directory must not be world- or group-writable
    const int maxPerm = 0777 & ~0022;
    // We're using sudo to get the proper root login shell, with the whole environment loaded.
    // -n (non-interactive) prevents sudo from blocking on a password prompt when the caller
    // lacks a cached credential; it fails immediately so kompli reports NonCompliant
    // instead of hanging on a tty.
    auto rootEnv = context.ExecuteCommand("sudo -n -Hiu root env");
    if (!rootEnv.HasValue())
    {
        return indicators.NonCompliant("Failed to run sudo: " + rootEnv.Error().message);
    }

    std::string rootPath;
    std::istringstream envStream(rootEnv.Value());
    std::string line;
    while (std::getline(envStream, line))
    {
        if (line.find("PATH=") == 0)
        {
            rootPath = line.substr(strlen("PATH="));
            break;
        }
    }

    if (rootPath.empty())
    {
        return indicators.NonCompliant("root's PATH is empty");
    }

    if (rootPath[rootPath.length() - 1] == ':')
    {
        return indicators.NonCompliant("Trailing colon in root's PATH");
    }
    std::istringstream pathStream(rootPath);
    std::string path;
    while (std::getline(pathStream, path, ':'))
    {
        if (path.empty())
        {
            return indicators.NonCompliant("Empty path in root's PATH");
        }
        if ("." == path || ".." == path)
        {
            return indicators.NonCompliant("Path in root's PATH is '.' or '..'");
        }

        struct stat statbuf;
        if (stat(path.c_str(), &statbuf) == 0 && S_ISDIR(statbuf.st_mode))
        {
            auto owner = getpwuid(statbuf.st_uid);
            if (!owner || std::string(owner->pw_name) != "root")
            {
                return indicators.NonCompliant("Directory '" + path + "' from root's PATH is not owned by root");
            }

            if ((statbuf.st_mode & 0777) & ~maxPerm)
            {
                std::ostringstream oss;
                oss << "Directory '" << path << "' from root's PATH has too permissive access - " << std::oct << (statbuf.st_mode & 0777)
                    << " should be at most " << std::oct << maxPerm;
                return indicators.NonCompliant(oss.str());
            }
        }
        else
        {
            return indicators.NonCompliant("Path '" + path + "' from root's PATH does not exist or is not a directory");
        }
    }

    return indicators.Compliant("Root's PATH does not contain dangerous entries.");
}
} // namespace Kompli
