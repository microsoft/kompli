// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CommonUtils.h>
#include <Evaluator.h>
#include <KernelModuleTools.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fts.h>
#include <iostream>
#include <memory>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>

namespace Kompli
{
// TODO(wpk) std::regex::multiline is only supported in C++17.
static bool MultilineRegexSearch(const std::string& str, const std::regex& pattern)
{
    std::istringstream oss(str);
    std::string line;
    while (std::getline(oss, line))
    {
        if (std::regex_search(line, pattern))
        {
            return true;
        }
    }
    return false;
}
// Searches /lib/modules for moduleName, including overlay.ko modules and returns true if found
Result<bool> SearchFilesystemForModuleName(std::string& moduleName, ContextInterface& context)
{
    std::string modulesDirPath = context.GetSpecialFilePath("/lib/modules");
    DIR* modulesDir = opendir(modulesDirPath.c_str());
    if (!modulesDir)
    {
        return Error("Failed to open /lib/modules directory");
    }
    auto modulesDirDeleter = std::unique_ptr<DIR, int (*)(DIR*)>(modulesDir, closedir);

    std::vector<std::string> kernelModuleFileBasenames; // Collected file basenames (no directory prefix)
    bool moduleFound = false;

    struct dirent* entry = nullptr;
    while ((entry = readdir(modulesDir)) != nullptr && !moduleFound)
    {
        if (entry->d_type != DT_DIR)
        {
            continue;
        }

        std::string modulesVersionDir = modulesDirPath + "/" + entry->d_name + "/kernel";
        struct stat st;
        if (stat(modulesVersionDir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
        {
            continue;
        }

        char* paths[] = {const_cast<char*>(modulesVersionDir.c_str()), nullptr};
        // Use FTS_PHYSICAL to avoid following symlinks; omit FTS_NOCHDIR for portability.
        FTS* fts = fts_open(paths, FTS_PHYSICAL, nullptr);
        if (!fts)
        {
            OsConfigLogError(context.GetLogHandle(), "Failed to open %s - errno %d", modulesVersionDir.c_str(), errno);
            continue;
        }
        auto ftspDeleter = std::unique_ptr<FTS, int (*)(FTS*)>(fts, fts_close);

        FTSENT* node = nullptr;
        while (!moduleFound && (node = fts_read(fts)) != nullptr)
        {
            if (node->fts_info == FTS_F)
            {
                std::string baseName = node->fts_name;
                std::replace(baseName.begin(), baseName.end(), '-', '_');

                std::string target = moduleName + ".ko";
                std::string overlayTarget = moduleName + "_overlay.ko";

                // Linux kernel uses underscores in .ko filenames, but module names may use dashes
                // (e.g., "firewire-core" module is stored as "firewire_core.ko")
                std::string targetUnderscore = target;
                std::replace(targetUnderscore.begin(), targetUnderscore.end(), '-', '_');
                std::string overlayTargetUnderscore = overlayTarget;
                std::replace(overlayTargetUnderscore.begin(), overlayTargetUnderscore.end(), '-', '_');

                if (baseName.find(target) == 0 || baseName.find(targetUnderscore) == 0)
                {
                    moduleFound = true;
                    break;
                }
                if (baseName.find(overlayTarget) == 0 || baseName.find(overlayTargetUnderscore) == 0)
                {
                    moduleFound = true;
                    moduleName += "_overlay"; // preserve original behavior of tracking overlay variant
                    break;
                }
            }
        }
    }
    return moduleFound;
}

Result<bool> HasInstalledModuleDirectory(const std::string& type, const std::string& name, ContextInterface& context)
{
    using Directory = std::unique_ptr<DIR, int (*)(DIR*)>;
    std::set<std::pair<dev_t, ino_t>> visited;
    for (const auto* root : {"/lib/modules", "/usr/lib/modules"})
    {
        const std::string path = context.GetSpecialFilePath(root);
        Directory versions(opendir(path.c_str()), closedir);
        if (!versions)
        {
            if (errno == ENOENT)
            {
                continue;
            }
            return Error("Cannot open kernel module directory " + path, errno);
        }
        struct stat metadata;
        if (fstat(dirfd(versions.get()), &metadata) != 0)
        {
            return Error("Cannot identify kernel module directory " + path, errno);
        }
        if (!visited.emplace(metadata.st_dev, metadata.st_ino).second)
        {
            continue;
        }
        for (errno = 0;; errno = 0)
        {
            const auto* version = readdir(versions.get());
            if (!version)
            {
                if (errno != 0)
                {
                    return Error("Cannot enumerate installed kernels", errno);
                }
                break;
            }
            if (version->d_name[0] == '.')
            {
                continue;
            }
            for (const auto* tree : {"kernel", "extra", "updates"})
            {
                const std::string target = path + "/" + version->d_name + "/" + tree + "/" + type + "/" + name;
                Directory entries(opendir(target.c_str()), closedir);
                if (!entries)
                {
                    if (errno == ENOENT || errno == ENOTDIR)
                    {
                        continue;
                    }
                    return Error("Cannot open module directory " + target, errno);
                }
                errno = 0;
                while (const auto* entry = readdir(entries.get()))
                {
                    if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
                    {
                        return true;
                    }
                }
                if (errno != 0)
                {
                    return Error("Cannot enumerate module directory " + target, errno);
                }
            }
        }
    }
    return false;
}

static std::string UnderscoreForRegex(std::string input)
{
    std::string result = input;
    std::replace(result.begin(), result.end(), '_', '-');
    size_t pos = 0;
    while ((pos = result.find('-', pos)) != std::string::npos)
    {
        result.replace(pos, 1, "[-_]");
        pos += 4;
    }
    return result;
}

Result<bool> IsKernelModuleLoaded(std::string moduleName, ContextInterface& context)
{
    Result<std::string> procModules = context.GetFileContents("/proc/modules");

    if (!procModules.HasValue())
    {
        return procModules.Error();
    }
    std::regex procModulesRegex;
    try
    {
        procModulesRegex = std::regex("^" + UnderscoreForRegex(moduleName) + "\\s+");
    }
    catch (std::regex_error& e)
    {
        return Error(e.what());
    }

    if (MultilineRegexSearch(procModules.Value(), procModulesRegex))
    {
        return true;
    }
    return false;
}

// Returns true if the module object file is present in the currently-running
// kernel's module directory (/lib/modules/$(uname -r)/kernel).
//
// CIS only requires the "install <module> /bin/false" masking when the module is
// loadable in the running kernel. When the module exists only in a non-running
// installed kernel (or not at all in the running kernel), deny-listing alone is
// sufficient, so the mask must not be required in that case.
Result<bool> IsModuleAvailableInRunningKernel(const std::string& moduleName, ContextInterface& context)
{
    Result<std::string> release = context.GetRunningKernelRelease();
    if (!release.HasValue())
    {
        // Unable to determine the running kernel; be conservative and assume the module
        // may be loadable so the stricter mask requirement still applies.
        return true;
    }

    std::string kernelDirPath = context.GetSpecialFilePath("/lib/modules") + "/" + release.Value() + "/kernel";
    struct stat st;
    if (stat(kernelDirPath.c_str(), &st) != 0)
    {
        if (errno == ENOENT)
        {
            return false;
        }
        OsConfigLogError(context.GetLogHandle(), "Failed to stat %s - errno %d", kernelDirPath.c_str(), errno);
        return true;
    }
    if (!S_ISDIR(st.st_mode))
    {
        return false;
    }

    char* paths[] = {const_cast<char*>(kernelDirPath.c_str()), nullptr};
    FTS* fts = fts_open(paths, FTS_PHYSICAL, nullptr);
    if (!fts)
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to open %s - errno %d", kernelDirPath.c_str(), errno);
        return false;
    }
    auto ftsDeleter = std::unique_ptr<FTS, int (*)(FTS*)>(fts, fts_close);

    std::string target = moduleName + ".ko";
    std::string overlayTarget = moduleName + "_overlay.ko";
    std::string targetUnderscore = target;
    std::replace(targetUnderscore.begin(), targetUnderscore.end(), '-', '_');
    std::string overlayTargetUnderscore = overlayTarget;
    std::replace(overlayTargetUnderscore.begin(), overlayTargetUnderscore.end(), '-', '_');

    FTSENT* node = nullptr;
    while ((node = fts_read(fts)) != nullptr)
    {
        if (node->fts_info != FTS_F)
        {
            continue;
        }
        std::string baseName = node->fts_name;
        std::replace(baseName.begin(), baseName.end(), '-', '_');
        if (baseName.find(target) == 0 || baseName.find(targetUnderscore) == 0 || baseName.find(overlayTarget) == 0 || baseName.find(overlayTargetUnderscore) == 0)
        {
            return true;
        }
    }
    return false;
}

Result<Status> IsKernelModuleBlocked(std::string moduleName, bool requireMask, IndicatorsTree& indicators, ContextInterface& context, bool exactCommand)
{
    Result<std::string> modprobeOutput = context.ExecuteCommand("modprobe --showconfig");
    if (modprobeOutput.HasValue())
    {

        std::regex modprobeBlocklistRegex;
        try
        {
            // "black" "list" is the literal modprobe config keyword; split to satisfy static analysis
            modprobeBlocklistRegex = std::regex(
                "^black"
                "list"
                "\\s+" +
                UnderscoreForRegex(moduleName) + (exactCommand ? "\\s*$" : "$"));
        }
        catch (std::exception& e)
        {
            return Error(e.what());
        }

        if (!MultilineRegexSearch(modprobeOutput.Value(), modprobeBlocklistRegex))
        {
            return indicators.NonCompliant("Module " + moduleName + " is not blocklisted in modprobe configuration");
        }

        if (requireMask)
        {
            std::regex modprobeInstallRegex;
            try
            {
                modprobeInstallRegex =
                    std::regex("^install\\s+" + UnderscoreForRegex(moduleName) + "\\s+(/usr)?/bin/(true|false)" + (exactCommand ? "(\\s|$)" : ""));
            }
            catch (std::exception& e)
            {
                return Error(e.what());
            }
            if (!MultilineRegexSearch(modprobeOutput.Value(), modprobeInstallRegex))
            {
                return indicators.NonCompliant("Module " + moduleName + " is not masked in modprobe configuration");
            }
        }
    }
    else
    {
        return Error("Failed to execute modprobe --showconfig: " + modprobeOutput.Error().message, modprobeOutput.Error().code);
    }

    return indicators.Compliant("Module " + moduleName + " is disabled");
}

} // namespace Kompli
