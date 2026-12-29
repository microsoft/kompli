// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AuditdRules.h>
#include <Evaluator.h>
#include <Optional.h>
#include <StringTools.h>
#include <Users.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <fts.h>
#include <iostream>
#include <memory>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace Kompli
{
namespace
{
std::string ReplaceAuidPlaceholder(const std::string& option, uid_t uidMin)
{
    std::regex auidRegex(R"(auid>=[0-9]+\b)");
    std::smatch m;
    std::string replaced = option;
    // Replace all matches of auidRegex with the new value
    size_t offset = 0;
    while (offset < replaced.size())
    {
        std::string sub = std::string(replaced.begin() + offset, replaced.end());
        if (!std::regex_search(sub, m, auidRegex))
        {
            break;
        }
        auto pos = m.position(0) + offset;
        auto len = m.length(0);
        replaced.replace(pos, len, "auid>=" + std::to_string(uidMin));
        offset = pos + std::string("auid>=").length() + std::to_string(uidMin).length();
    }
    return replaced;
}

Result<std::vector<std::string>> GetRulesFromRunningConfig(ContextInterface& context)
{
    std::vector<std::string> rules;
    auto commandResult = context.ExecuteCommand("auditctl -l");
    if (!commandResult.HasValue())
    {
        return Error("auditctl command failed: " + commandResult.Error().message, commandResult.Error().code);
    }

    std::stringstream ss(commandResult.Value());
    std::string line;

    while (std::getline(ss, line))
    {
        if (line == "No rules")
        {
            return rules;
        }
        auto pos = line.find_first_of('#');
        if (pos != std::string::npos)
        {
            line = line.substr(0, pos);
        }
        line = TrimWhiteSpaces(line);
        if (!line.empty())
        {
            rules.push_back(line);
        }
    }
    return rules;
}

Result<std::vector<std::string>> GetRulesFromFilesAtPath(ContextInterface& context, const std::string& directory, bool strict = false)
{
    std::vector<std::string> rules;

    // First check if directory exists
    struct stat statbuf;
    const int statResult = stat(directory.c_str(), &statbuf);
    if (statResult != 0 || !S_ISDIR(statbuf.st_mode))
    {
        const int status = statResult != 0 ? errno : ENOTDIR;
        OsConfigLogWarning(context.GetLogHandle(), "Directory does not exist or is not accessible: %s", directory.c_str());
        return Error("Failed to access audit rules directory: " + directory, status);
    }

    char* paths[] = {const_cast<char*>(directory.c_str()), nullptr};
    FTS* fts = fts_open(paths, FTS_NOCHDIR | FTS_PHYSICAL,
        [](const FTSENT** left, const FTSENT** right) { return strverscmp((*left)->fts_name, (*right)->fts_name); });
    if (fts == nullptr)
    {
        OsConfigLogWarning(context.GetLogHandle(), "Failed to open %s directory", directory.c_str());
        return Error("Failed to open audit rules directory: " + directory, errno);
    }

    std::unique_ptr<FTS, int (*)(FTS*)> traversal(fts, fts_close);
    for (;;)
    {
        errno = 0;
        auto* ent = fts_read(fts);
        if (!ent)
        {
            if (strict && errno != 0)
            {
                return Error("Failed to enumerate audit rules", errno);
            }
            break;
        }
        if (strict && (ent->fts_info == FTS_ERR || ent->fts_info == FTS_NS || ent->fts_info == FTS_DNR))
        {
            return Error("Cannot inspect audit rule file", ent->fts_errno);
        }
        if (ent->fts_info == FTS_D && ent->fts_level > 0)
        {
            fts_set(fts, ent, FTS_SKIP);
            continue;
        }
        if (ent->fts_info == FTS_F)
        {
            std::string filename = ent->fts_name;
            if (filename.size() >= 6 && filename.substr(filename.size() - 6) == ".rules")
            {
                std::ifstream file(ent->fts_path);
                if (!file)
                {
                    if (strict)
                    {
                        return Error("Cannot open audit rule file " + filename, errno);
                    }
                    OsConfigLogWarning(context.GetLogHandle(), "Failed to open audit rule file: %s", ent->fts_path);
                    continue;
                }

                std::string line;
                while (std::getline(file, line))
                {
                    auto pos = line.find_first_of('#');
                    if (pos != std::string::npos)
                    {
                        line = line.substr(0, pos);
                    }
                    line = TrimWhiteSpaces(line);
                    if (line.empty())
                    {
                        continue;
                    }
                    if (line.size() > 2 && line.compare(0, 2, "-A") == 0 && std::isspace(static_cast<unsigned char>(line[2])))
                    {
                        line[1] = 'a';
                        rules.insert(rules.begin(), line);
                    }
                    else
                    {
                        rules.push_back(line);
                    }
                }
                if (strict && file.bad())
                {
                    return Error("Cannot read audit rule file " + filename, EIO);
                }
            }
        }
    }
    return rules;
}

Result<std::string> FindSudoLogfile(ContextInterface& context)
{
    auto sudoersResult = context.ExecuteCommand("grep -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers 2>/dev/null | tail -1");
    if (sudoersResult.HasValue() && !sudoersResult.Value().empty())
    {
        std::regex logfileRegex(R"(logfile[[:space:]]*=[[:space:]]*([^,[[:space:]]+))");
        std::smatch match;
        if (std::regex_search(sudoersResult.Value(), match, logfileRegex))
        {
            std::string logfile = match[1].str();
            if (logfile.front() == '"' && logfile.back() == '"')
            {
                logfile = logfile.substr(1, logfile.length() - 2);
            }
            return logfile;
        }
    }

    auto sudoersDResult = context.ExecuteCommand("grep -h -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers.d/* 2>/dev/null | tail -1");
    if (sudoersDResult.HasValue() && !sudoersDResult.Value().empty())
    {
        std::regex logfileRegex(R"(logfile[[:space:]]*=[[:space:]]*([^,[[:space:]]+))");
        std::smatch match;
        if (std::regex_search(sudoersDResult.Value(), match, logfileRegex))
        {
            std::string logfile = match[1].str();
            if (logfile.length() > 2 && logfile.front() == '"' && logfile.back() == '"')
            {
                logfile = logfile.substr(1, logfile.length() - 2);
            }
            return logfile;
        }
    }

    return Error("Sudo logfile setting not found", ENOENT);
}

bool IsDifferentRuleVariant(const std::string& rule, const std::vector<std::pair<std::regex, std::string>>& requiredRegexes)
{
    const std::vector<std::pair<std::string, std::regex>> variantOptions = {
        {"-F arch=", std::regex(R"(-F[[:space:]]+arch=)")}, {"-F exit=", std::regex(R"(-F[[:space:]]+exit=)")}};
    for (const auto& req : requiredRegexes)
    {
        if (std::regex_search(rule, req.first))
        {
            continue;
        }
        for (const auto& variant : variantOptions)
        {
            if (req.second.find(variant.first) == 0 && std::regex_search(rule, variant.second))
            {
                return true;
            }
        }
    }
    return false;
}

Result<std::string> CoverageLogPath(ContextInterface& context)
{
    const auto readSetting = [&](const std::string& path) -> Result<std::string> {
        const auto file = context.GetFileContents(path);
        if (!file.HasValue())
        {
            return file.Error();
        }
        static const std::regex setting(R"re(^\s*Defaults\s+(?:[^#]*[\s,])?logfile\s*=\s*"?([^"\s,#]+))re", std::regex::icase);
        std::istringstream lines(file.Value());
        std::string line;
        std::string value;
        std::smatch match;
        while (std::getline(lines, line))
        {
            if (std::regex_search(line, match, setting))
            {
                value = match[1];
            }
        }
        return value;
    };
    const auto mainFile = readSetting("/etc/sudoers");
    if (mainFile.HasValue() ? !mainFile->empty() : mainFile.Error().code != ENOENT)
    {
        return mainFile;
    }
    const std::string path = context.GetSpecialFilePath("/etc/sudoers.d");
    std::unique_ptr<DIR, int (*)(DIR*)> directory(opendir(path.c_str()), closedir);
    if (!directory)
    {
        return Error("Cannot open sudo configuration directory", errno);
    }
    std::set<std::string> files;
    errno = 0;
    while (const auto* entry = readdir(directory.get()))
    {
        if (entry->d_name[0] != '.')
        {
            files.emplace(entry->d_name);
        }
    }
    if (errno != 0)
    {
        return Error("Cannot enumerate sudo configuration directory", errno);
    }
    for (auto it = files.rbegin(); it != files.rend(); ++it)
    {
        const auto file = path + "/" + *it;
        struct stat metadata;
        if (lstat(file.c_str(), &metadata) != 0)
        {
            return Error("Cannot inspect sudo configuration file", errno);
        }
        if (S_ISREG(metadata.st_mode))
        {
            const auto value = readSetting(file);
            if (!value.HasValue() || !value->empty())
            {
                return value;
            }
        }
    }
    return Error("Sudo logfile setting not found", ENOENT);
}

Result<uid_t> CoverageUidMin(ContextInterface& context)
{
    for (const auto* path : {"/etc/login.defs", "/usr/etc/login.defs"})
    {
        const auto contents = context.GetFileContents(path);
        if (!contents.HasValue())
        {
            if (contents.Error().code == ENOENT)
            {
                continue;
            }
            return contents.Error();
        }
        std::istringstream lines(contents.Value());
        std::string line;
        while (std::getline(lines, line))
        {
            std::istringstream fields(StripComment(line));
            std::string key;
            std::string value;
            if (fields >> key >> value && key == "UID_MIN")
            {
                const auto uid = TryStringToUint(value);
                if (uid.HasValue() && uid.Value() > 0)
                {
                    return static_cast<uid_t>(uid.Value());
                }
                break;
            }
        }
    }
    OsConfigLogWarning(context.GetLogHandle(), "No UID minimum configured; using 1000");
    return static_cast<uid_t>(1000);
}

bool HasCompatAbi(ContextInterface& context)
{
    const auto cmdline = context.GetFileContents("/proc/cmdline");
    if (cmdline.HasValue())
    {
        bool disabled = false;
        std::istringstream fields(cmdline.Value());
        std::string field;
        while (fields >> field)
        {
            if (field.compare(0, 15, "ia32_emulation=") != 0)
            {
                continue;
            }
            const auto value = field.substr(15);
            if (value == "1" || value == "on" || value == "true" || value == "y")
            {
                return true;
            }
            if (value == "0" || value == "off" || value == "false" || value == "n")
            {
                disabled = true;
            }
        }
        if (disabled)
        {
            return false;
        }
    }
    const auto release = context.GetRunningKernelRelease();
    auto config = release.HasValue() ? context.GetFileContents("/boot/config-" + release.Value()) : Result<std::string>(release.Error());
    if (!config.HasValue())
    {
        config = context.ExecuteCommand("zcat /proc/config.gz");
    }
    if (!config.HasValue() || config->empty())
    {
        // Unknown kernel configuration is not evidence that the ABI is disabled.
        return true;
    }
    std::istringstream lines(config.Value());
    std::string line;
    bool enabled = false;
    while (std::getline(lines, line))
    {
        if (line == "CONFIG_IA32_EMULATION_DEFAULT_DISABLED=y")
        {
            return false;
        }
        enabled = enabled || line == "CONFIG_IA32_EMULATION=y";
    }
    return enabled;
}

bool AbiApplies(const std::string& abi, ContextInterface& context)
{
    const auto machine = context.ExecuteCommand("uname -m");
    if (!machine.HasValue())
    {
        return true;
    }
    const auto arch = TrimWhiteSpaces(machine.Value());
    if (arch == "x86_64" || arch == "amd64")
    {
        return abi == "b64" || HasCompatAbi(context);
    }
    static const std::set<std::string> native64{
        "aarch64", "arm64", "s390x", "ppc64", "ppc64le", "riscv64", "loongarch64", "mips64", "mips64le", "mips64el", "sparc64"};
    static const std::set<std::string> native32{
        "i386", "i486", "i586", "i686", "armv7l", "armv6l", "armhf", "armel", "s390", "ppc", "ppc32", "mips", "mipsel", "mipsle", "sparc"};
    return abi == "b32" ? native64.count(arch) == 0 : native32.count(arch) == 0 && arch.compare(0, 5, "armv5") != 0;
}

struct AuditCandidate
{
    std::string path;
    std::string permissions;
    std::set<std::string> calls;
    std::vector<std::string> options;
};

std::string WithoutFinalSlash(std::string path)
{
    if (path.size() > 1 && path.back() == '/')
    {
        path.pop_back();
    }
    return path;
}

AuditCandidate ParseCandidate(const std::string& line)
{
    AuditCandidate candidate;
    std::istringstream input(line);
    std::string flag;
    std::string value;
    while (input >> flag)
    {
        if (flag.size() < 2 || flag[0] != '-' || std::string("aACFSpwk").find(flag[1]) == std::string::npos)
        {
            continue;
        }
        if (flag.size() > 2)
        {
            value = flag.substr(2);
            flag.resize(2);
        }
        else if (!(input >> value))
        {
            break;
        }
        if (flag == "-S")
        {
            std::istringstream names(value);
            std::string call;
            while (std::getline(names, call, ','))
            {
                candidate.calls.insert(call);
            }
        }
        else if (flag == "-w")
        {
            candidate.path = WithoutFinalSlash(value);
        }
        else if (flag == "-F" && (value.compare(0, 5, "path=") == 0 || value.compare(0, 4, "dir=") == 0))
        {
            candidate.path = WithoutFinalSlash(value.substr(value.find('=') + 1));
        }
        else if (flag == "-p")
        {
            candidate.permissions = value;
        }
        else if (flag == "-F" && value.compare(0, 5, "perm=") == 0)
        {
            candidate.permissions = value.substr(5);
        }
        candidate.options.push_back((flag == "-A" ? "-a" : flag) + " " + value);
    }
    return candidate;
}

bool MatchesOption(const AuditCandidate& rule, const std::regex& pattern)
{
    return std::any_of(rule.options.begin(), rule.options.end(), [&](const std::string& item) { return std::regex_match(item, pattern); });
}

Result<Status> AuditRuleCoverage(const AuditdRulesParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    std::set<std::string> missing;
    std::string target;
    std::string abi;
    std::string permissions;
    Optional<std::regex> exclude;
    std::vector<std::regex> required;
    const auto& search = params.searchItem;
    const bool sudoLog = search == "SUDOLOGFILE";
    if (search.compare(0, 3, "-S ") == 0)
    {
        std::istringstream names(search.substr(3));
        std::string name;
        static const std::regex syscallName("[a-zA-Z_][a-zA-Z_0-9]*");
        while (std::getline(names, name, ','))
        {
            if (!std::regex_match(name, syscallName))
            {
                return Error("Invalid syscall name", EINVAL);
            }
            missing.insert(name);
        }
        if (missing.empty() || search.back() == ',')
        {
            return Error("Empty syscall name", EINVAL);
        }
    }
    else if (!sudoLog)
    {
        for (const std::string prefix : {"-w ", "-F path=", "-F dir="})
        {
            if (search.compare(0, prefix.size(), prefix) == 0)
            {
                target = WithoutFinalSlash(search.substr(prefix.size()));
                break;
            }
        }
        if (target.empty() || target.front() != '/' || target.find_first_of(" \t\r\n") != std::string::npos)
        {
            return Error("Invalid audit watch target", EINVAL);
        }
    }

    if (params.requiredOptions.items.empty())
    {
        return Error("Missing audit options", EINVAL);
    }
    bool needsUidMin = false;
    try
    {
        if (params.excludeOption.HasValue() && !params.excludeOption->empty())
        {
            exclude = std::regex(params.excludeOption.Value());
        }
        for (const auto& option : params.requiredOptions.items)
        {
            if (option.size() < 4 || option.front() != '-' || std::string("aCFp").find(option[1]) == std::string::npos || option[2] != ' ' ||
                option.find_first_of(" \t\r\n", 3) != std::string::npos)
            {
                return Error("Malformed required audit option", EINVAL);
            }
            if (option.compare(0, 8, "-F arch=") == 0)
            {
                if (!abi.empty() || (option != "-F arch=b32" && option != "-F arch=b64"))
                {
                    return Error("Invalid or duplicate audit architecture", EINVAL);
                }
                abi = option.substr(8);
            }
            if (option.compare(0, 3, "-p ") == 0)
            {
                if (!permissions.empty() || option.find_first_not_of("rwxa", 3) != std::string::npos)
                {
                    return Error("Invalid watch permissions", EINVAL);
                }
                permissions = option.substr(3);
            }
            else
            {
                if (option.compare(0, 9, "-F auid>=") == 0)
                {
                    if (needsUidMin || option.size() == 9 || option.find_first_not_of("0123456789", 9) != std::string::npos)
                    {
                        return Error("Invalid audit UID minimum", EINVAL);
                    }
                    needsUidMin = true;
                    continue;
                }
                required.emplace_back(option);
            }
        }
    }
    catch (const std::regex_error& error)
    {
        return Error("Invalid audit option: " + std::string(error.what()), EINVAL);
    }
    if (!missing.empty())
    {
        if (abi.empty())
        {
            return Error("A syscall list requires an audit architecture", EINVAL);
        }
        if (!AbiApplies(abi, context))
        {
            return indicators.Compliant("Audit architecture " + abi + " does not apply");
        }
        // Do not filter out syscalls unless the installed lookup tool passes a control query.
        if (context.ExecuteCommand("ausyscall b64 chmod").HasValue())
        {
            for (auto it = missing.begin(); it != missing.end();)
            {
                const auto lookup = context.ExecuteCommand("ausyscall " + abi + " " + *it);
                if (!lookup.HasValue() && lookup.Error().code == 1)
                {
                    it = missing.erase(it);
                }
                else
                {
                    ++it;
                }
            }
            if (missing.empty())
            {
                return indicators.Compliant("No requested syscalls on " + abi);
            }
        }
    }
    else
    {
        if (sudoLog)
        {
            const auto setting = CoverageLogPath(context);
            if (!setting.HasValue())
            {
                if (setting.Error().code != ENOENT)
                {
                    return setting.Error();
                }
                return indicators.Compliant("No configured sudo log to watch");
            }
            target = WithoutFinalSlash(setting.Value());
            if (target.empty() || target.front() != '/')
            {
                return Error("Expected an absolute sudo log path", EBADMSG);
            }
        }
        struct stat info;
        if (stat(context.GetSpecialFilePath(target).c_str(), &info) != 0)
        {
            if (errno == ENOENT)
            {
                return indicators.Compliant("Audit watch target does not exist: " + target);
            }
            return Error("Cannot inspect audit watch target", errno);
        }
    }

    if (needsUidMin)
    {
        const auto minimum = CoverageUidMin(context);
        if (!minimum.HasValue())
        {
            return minimum.Error();
        }
        required.emplace_back("-F auid>=" + std::to_string(minimum.Value()));
    }
    auto files = ReadPersistentAuditRules(context);
    if (!files.HasValue() && files.Error().code != ENOENT)
    {
        return files.Error();
    }
    auto live = GetRulesFromRunningConfig(context);
    for (const auto* source : {&files, &live})
    {
        if (!source->HasValue())
        {
            continue;
        }
        for (const auto& line : source->Value())
        {
            const auto rule = ParseCandidate(line);
            if ((!target.empty() && rule.path != target) || (exclude.HasValue() && MatchesOption(rule, exclude.Value())) ||
                permissions.find_first_not_of(rule.permissions) != std::string::npos ||
                !std::all_of(required.begin(), required.end(), [&](const std::regex& option) { return MatchesOption(rule, option); }))
            {
                continue;
            }
            if (!target.empty())
            {
                return indicators.Compliant("Audit watch covers " + target);
            }
            for (const auto& call : rule.calls)
            {
                missing.erase(call);
            }
            if (missing.empty())
            {
                return indicators.Compliant("All applicable syscalls covered for " + abi);
            }
        }
    }
    if (!live.HasValue() && live.Error().code != 127 && live.Error().code != ENOENT)
    {
        return live.Error();
    }
    return indicators.NonCompliant(target.empty() ? "Missing syscall coverage for " + *missing.begin() + " on " + abi : "Missing audit watch for " + target);
}

Result<Status> CheckRuleInList(const std::vector<std::string>& rules, const std::string& searchItem, const Optional<std::regex>& excludeRegex,
    const std::vector<std::pair<std::regex, std::string>>& requiredRegexes, ContextInterface& context, IndicatorsTree& indicators)
{
    std::regex searchItemRegex;
    std::regex suppressingActionRegex(R"(-a[[:space:]]+(never,exit|exit,never)([[:space:]]|$))", std::regex_constants::icase | std::regex_constants::extended);
    try
    {
        searchItemRegex = std::regex(searchItem);
    }
    catch (const std::regex_error& e)
    {
        OsConfigLogError(context.GetLogHandle(), "Invalid searchItem regex: %s", e.what());
        return Error("Invalid searchItem regex: " + std::string(e.what()), EINVAL);
    }
    std::vector<std::string> incompleteRules;
    for (const auto& rule : rules)
    {
        std::smatch searchMatch;
        if (!std::regex_search(rule, searchMatch, searchItemRegex))
        {
            continue;
        }
        const auto matchEnd = static_cast<size_t>(searchMatch.position() + searchMatch.length());
        if (searchItem.find("-S ") != std::string::npos && matchEnd < rule.size() && !std::isspace(static_cast<unsigned char>(rule[matchEnd])) &&
            (searchMatch.length() == 0 || !std::isspace(static_cast<unsigned char>(rule[matchEnd - 1]))))
        {
            continue;
        }
        if (excludeRegex.HasValue() && std::regex_search(rule, excludeRegex.Value()))
        {
            continue;
        }
        if (IsDifferentRuleVariant(rule, requiredRegexes))
        {
            continue;
        }
        if (std::regex_search(rule, suppressingActionRegex))
        {
            return indicators.NonCompliant("Rule '" + rule + "' suppresses auditing for '" + searchItem + "'");
        }
        bool optionMissing = false;
        for (const auto& req : requiredRegexes)
        {
            if (!std::regex_search(rule, req.first))
            {
                incompleteRules.push_back("Rule '" + rule + "' matching '" + searchItem + "' is missing required option " + req.second);
                optionMissing = true;
                break;
            }
        }
        if (!optionMissing)
        {
            return indicators.Compliant("Rule '" + rule + "' matching '" + searchItem + "' found  and is properly configured");
        }
    }
    for (const auto& incompleteRule : incompleteRules)
    {
        indicators.NonCompliant(incompleteRule);
    }
    return indicators.NonCompliant("Rule not found " + searchItem);
}
} // namespace

Result<std::vector<std::string>> ReadPersistentAuditRules(ContextInterface& context)
{
    return GetRulesFromFilesAtPath(context, context.GetSpecialFilePath("/etc/audit/rules.d"), true);
}

Result<Status> AuditAuditdRules(const AuditdRulesParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.configurationVersion.HasValue())
    {
        if (params.configurationVersion.Value() != "5")
        {
            return Error("Unsupported audit configuration version", EINVAL);
        }
        return AuditRuleCoverage(params, indicators, context);
    }
    try
    {
        static_cast<void>(std::regex(params.searchItem));
    }
    catch (const std::regex_error& e)
    {
        OsConfigLogError(context.GetLogHandle(), "Invalid searchItem regex: %s", e.what());
        return Error("Invalid searchItem regex: " + std::string(e.what()), EINVAL);
    }
    Optional<std::regex> excludeOption;
    if (params.excludeOption.HasValue() && !params.excludeOption.Value().empty())
    {
        try
        {
            excludeOption = std::regex(params.excludeOption.Value(), std::regex_constants::icase | std::regex_constants::extended);
        }
        catch (const std::regex_error& e)
        {
            return Error("Invalid excludeOptions regex: " + std::string(e.what()), EINVAL);
        }
    }
    const auto loginDefsResult = context.GetFileContents("/etc/login.defs");
    if (!loginDefsResult.HasValue() && loginDefsResult.Error().code != ENOENT)
    {
        OsConfigLogError(context.GetLogHandle(), "Failed to read /etc/login.defs: %s", loginDefsResult.Error().message.c_str());
        return loginDefsResult.Error();
    }
    auto uidMin = GetUidMin(context, loginDefsResult);
    if (!uidMin.HasValue())
    {
        if (E2BIG == uidMin.Error().code || EBADMSG == uidMin.Error().code)
        {
            return uidMin.Error();
        }
        const int defaultUidMin = 1000;
        uidMin = defaultUidMin;
        OsConfigLogWarning(context.GetLogHandle(), "UID_MIN not found in /etc/login.defs, using default ");
    }

    std::vector<std::pair<std::regex, std::string>> requiredOptions;
    for (auto option : params.requiredOptions.items)
    {
        option = TrimWhiteSpaces(option);
        if (!option.empty())
        {
            option = ReplaceAuidPlaceholder(option, uidMin.Value());
            try
            {
                requiredOptions.push_back(std::make_pair(std::regex(option, std::regex_constants::icase | std::regex_constants::extended), option));
            }
            catch (const std::regex_error& e)
            {
                return Error("Invalid requiredOptions regex: " + std::string(e.what()), EINVAL);
            }
        }
    }

    auto runningRulesResult = GetRulesFromRunningConfig(context);
    if (!runningRulesResult.HasValue())
    {
        return indicators.NonCompliant("auditctl missing: " + runningRulesResult.Error().message);
    }
    auto runningRules = runningRulesResult.Value();

    // Determine rules directory (default or test override)
    std::string rulesDirectory = context.GetSpecialFilePath("/etc/audit/rules.d");

    auto filesRulesResult = GetRulesFromFilesAtPath(context, rulesDirectory);
    if (!filesRulesResult.HasValue())
    {
        return indicators.NonCompliant("audit files missing: " + filesRulesResult.Error().message);
    }
    auto filesRules = filesRulesResult.Value();

    if (params.searchItem.find("-S ") == 0)
    {
        std::vector<std::string> syscalls;
        std::stringstream ss(params.searchItem.substr(3));
        std::string syscall;
        while (std::getline(ss, syscall, ','))
        {
            std::string searchItem = "-S ([^[:space:]]+,)*" + syscall + "(,[^[:space:]]+)*([[:space:]]|$)";
            auto runningResult = CheckRuleInList(runningRules, searchItem, excludeOption, requiredOptions, context, indicators);
            if (!runningResult.HasValue() || runningResult.Value() != Status::Compliant)
            {
                return runningResult;
            }
            auto fileResult = CheckRuleInList(filesRules, searchItem, excludeOption, requiredOptions, context, indicators);
            if (!fileResult.HasValue() || fileResult.Value() != Status::Compliant)
            {
                return fileResult;
            }
        }
        return indicators.Compliant("All syscall rules found and properly configured");
    }
    else if (params.searchItem.find("SUDOLOGFILE") == 0)
    {
        auto logfileResult = FindSudoLogfile(context);
        if (!logfileResult.HasValue())
        {
            return indicators.NonCompliant("Can't find sudo logfile setting");
        }
        std::string searchItem = "-w " + logfileResult.Value();
        auto runningResult = CheckRuleInList(runningRules, searchItem, excludeOption, requiredOptions, context, indicators);
        if (!runningResult.HasValue() || runningResult.Value() != Status::Compliant)
        {
            return runningResult;
        }
        auto fileResult = CheckRuleInList(filesRules, searchItem, excludeOption, requiredOptions, context, indicators);
        if (!fileResult.HasValue() || fileResult.Value() != Status::Compliant)
        {
            return fileResult;
        }
        return indicators.Compliant("Sudo logfile rule found and properly configured");
    }
    else if (params.searchItem.find("-e 2") == 0)
    {
        return CheckRuleInList(filesRules, "-e 2", excludeOption, requiredOptions, context, indicators);
    }
    else
    {
        auto runningResult = CheckRuleInList(runningRules, params.searchItem, excludeOption, requiredOptions, context, indicators);
        if (!runningResult.HasValue() || runningResult.Value() != Status::Compliant)
        {
            return runningResult;
        }
        auto fileResult = CheckRuleInList(filesRules, params.searchItem, excludeOption, requiredOptions, context, indicators);
        if (!fileResult.HasValue() || fileResult.Value() != Status::Compliant)
        {
            return fileResult;
        }
        return indicators.Compliant("Rule found: " + params.searchItem + " and is properly configured");
    }
}

} // namespace Kompli
