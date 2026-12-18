// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <DnfSignatureCheck.h>
#include <StringTools.h>
#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <map>
#include <memory>
#include <sstream>
#include <sys/stat.h>

namespace Kompli
{
namespace
{
using Settings = std::map<std::string, std::string>;

bool Enabled(const std::string& value)
{
    const auto lower = ToLower(value);
    return lower == "1" || lower == "true" || lower == "yes" || lower == "on";
}

bool VerificationEnabled(const Settings& settings, const std::string& key, bool modern, bool inherit)
{
    if (modern && key == "gpgcheck" && settings.count("pkg_gpgcheck"))
    {
        return Enabled(settings.at("pkg_gpgcheck"));
    }
    const auto value = settings.find(key);
    return value == settings.end() ? inherit : Enabled(value->second);
}

void ReadAssignment(const std::string& line, Settings& values)
{
    const auto equal = line.find('=');
    if (equal != std::string::npos)
    {
        const auto key = ToLower(TrimWhiteSpaces(line.substr(0, equal)));
        if (key == "gpgcheck" || key == "pkg_gpgcheck" || key == "repo_gpgcheck" || key == "reposdir" || key == "enabled")
        {
            values[key] = TrimWhiteSpaces(line.substr(equal + 1));
        }
    }
}

Settings MainSettings(const std::string& text)
{
    std::istringstream lines(text);
    std::string line;
    Settings values;
    while (std::getline(lines, line))
    {
        line = TrimWhiteSpaces(StripComment(line));
        if ((!line.empty() && line.front() == '[' && ToLower(line) != "[main]") || (line.compare(0, 3, "===") == 0 && !values.empty()))
        {
            break;
        }
        ReadAssignment(line, values);
    }
    return values;
}

bool CheckRepositories(const std::string& text, const std::string& key, bool modern)
{
    Settings current;
    bool section = false;
    bool disabled = false;
    const auto valid = [&]() {
        if (current.count("enabled"))
        {
            const auto value = ToLower(current.at("enabled"));
            if (value == "0" || value == "false" || value == "off" || value == "no")
            {
                return true;
            }
        }
        // A legacy repo file inherits main; a DNF5 report must supply the effective value.
        return !disabled && VerificationEnabled(current, key, modern, !modern);
    };
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line))
    {
        line = TrimWhiteSpaces(StripComment(line));
        if (line.empty() || line.front() == ';')
        {
            continue;
        }
        if ((modern && line.front() == '=' && line.find(" repository configuration:") != std::string::npos) || (!modern && line.front() == '[' && line.back() == ']'))
        {
            if ((section || !current.empty()) && !valid())
            {
                return false;
            }
            section = true;
            disabled = false;
            current.clear();
            continue;
        }
        if (modern && !section)
        {
            return false;
        }
        ReadAssignment(line, current);
        if (!modern && !VerificationEnabled(current, key, false, true))
        {
            disabled = true;
        }
    }
    return (!section && current.empty()) || valid();
}

Result<bool> CheckLegacyRepositories(ContextInterface& context, std::string directories, const std::string& key)
{
    std::replace(directories.begin(), directories.end(), ',', ' ');
    std::istringstream paths(directories);
    std::string directory;
    while (paths >> directory)
    {
        if (directory.front() != '/')
        {
            return Error("Expected absolute DNF repository directory", EBADMSG);
        }
        const auto root = context.GetSpecialFilePath(directory);
        std::unique_ptr<DIR, int (*)(DIR*)> entries(opendir(root.c_str()), closedir);
        if (!entries)
        {
            if (errno == ENOENT)
            {
                continue;
            }
            return Error("Cannot open DNF repository directory", errno);
        }
        for (errno = 0;; errno = 0)
        {
            const auto* entry = readdir(entries.get());
            if (!entry)
            {
                if (errno != 0)
                {
                    return Error("Cannot list DNF repository files", errno);
                }
                break;
            }
            const std::string name = entry->d_name;
            if (name.size() < 5 || name.compare(name.size() - 5, 5, ".repo") != 0)
            {
                continue;
            }
            const auto path = root + "/" + name;
            struct stat metadata;
            if (lstat(path.c_str(), &metadata) != 0)
            {
                return Error("Cannot inspect DNF repository file", errno);
            }
            if (S_ISREG(metadata.st_mode))
            {
                const auto contents = context.GetFileContents(path);
                if (!contents.HasValue())
                {
                    return contents.Error();
                }
                if (!CheckRepositories(contents.Value(), key, false))
                {
                    return false;
                }
            }
        }
    }
    return true;
}
} // namespace

Result<Status> AuditDnfSignatureCheck(const DnfSignatureCheckParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    const auto& key = params.setting;
    if (key != "gpgcheck" && key != "repo_gpgcheck")
    {
        return Error("Unknown DNF signature setting", EINVAL);
    }
    auto report = context.ExecuteCommand("dnf5 --dump-main-config");
    const bool modern = report.HasValue();
    if (!modern)
    {
        if (report.Error().code != 127 && report.Error().code != ENOENT)
        {
            return indicators.NonCompliant("Cannot query the effective DNF5 main configuration");
        }
        report = context.ExecuteCommand("dnf config-manager --dump");
    }
    auto main = report.HasValue() ? MainSettings(report.Value()) : Settings{};
    if (!modern && !main.count(key))
    {
        const auto file = context.GetFileContents("/etc/dnf/dnf.conf");
        if (!file.HasValue())
        {
            if (file.Error().code == ENOENT)
            {
                return indicators.NonCompliant("No DNF configuration for " + key);
            }
            return file.Error();
        }
        const auto fallback = MainSettings(file.Value());
        main.insert(fallback.begin(), fallback.end());
    }
    if (!VerificationEnabled(main, key, modern, false))
    {
        return indicators.NonCompliant("DNF main signature verification is not enabled: " + key);
    }
    if (modern)
    {
        const auto repositories = context.ExecuteCommand("dnf5 --dump-repo-config='*'");
        if (!repositories.HasValue())
        {
            return indicators.NonCompliant("Cannot query effective DNF5 repositories");
        }
        if (!CheckRepositories(repositories.Value(), key, true))
        {
            return indicators.NonCompliant("An enabled DNF5 repository lacks " + key);
        }
    }
    else
    {
        const auto directories = main.count("reposdir") && !main.at("reposdir").empty() ? main.at("reposdir") : "/etc/yum.repos.d /etc/yum/repos.d /etc/distro.repos.d";
        const auto repositories = CheckLegacyRepositories(context, directories, key);
        if (!repositories.HasValue())
        {
            return repositories.Error();
        }
        if (!repositories.Value())
        {
            return indicators.NonCompliant("An enabled DNF repository disables " + key);
        }
    }
    return indicators.Compliant("DNF main and enabled repositories enforce " + key);
}
} // namespace Kompli
