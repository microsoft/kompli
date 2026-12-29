// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AtomicFile.h>
#include <CommonUtils.h>
#include <Evaluator.h>
#include <PasswordEntriesIterator.h>
#include <ScopeGuard.h>
#include <ShellTimeout.h>
#include <StringTools.h>
#include <array>
#include <dirent.h>
#include <fstream>
#include <glob.h>
#include <iterator>
#include <pwd.h>
#include <regex>
#include <shadow.h>
#include <sstream>
#include <sys/stat.h>
#include <vector>

using std::ifstream;
using std::map;
using std::string;
using std::vector;

namespace Kompli
{
namespace
{
Result<std::regex> CompileRegex(const std::string& pattern, const ContextInterface& context)
{
    try
    {
        return std::regex(pattern, std::regex_constants::ECMAScript);
    }
    catch (const std::regex_error& e)
    {
        OsConfigLogInfo(context.GetLogHandle(), "Regex error: %s", e.what());
        return Error("Regex error: " + string(e.what()), EINVAL);
    }
}

struct MatchResult
{
    bool found = false;
    bool multiple = false;
    bool correct = false;
    bool readonly = false;
    bool exported = false;
};

Result<MatchResult> MultilineMatch(const std::string& filename, const std::regex& valuePattern, const std::regex& readonlyPattern,
    const std::regex& exportPattern, ContextInterface& context)
{
    ifstream input(filename);
    if (!input.is_open())
    {
        return Error("Failed to open file: " + filename, errno);
    }

    int lineNumber = 0;
    MatchResult result;
    string line;
    while (getline(input, line))
    {
        lineNumber++;
        std::smatch match;

        if (std::regex_search(line, match, valuePattern))
        {
            OsConfigLogDebug(context.GetLogHandle(), "Matched line %d: %s", lineNumber, line.c_str());
            assert(match.ready());

            if (result.found)
            {
                result.multiple = true;
                return result;
            }
            result.found = true;

            if (match.size() != 3)
            {
                return Error("Invalid size of regex capture list", EINVAL);
            }

            auto value = TryStringToInt(match[2].str());
            if (!value.HasValue())
            {
                return value.Error();
            }

            if (value.Value() <= 900)
            {
                result.correct = true;
            }
        }

        if (std::regex_search(line, readonlyPattern))
        {
            OsConfigLogDebug(context.GetLogHandle(), "Matched line %d: %s", lineNumber, line.c_str());
            result.readonly = true;
        }

        if (std::regex_search(line, exportPattern))
        {
            OsConfigLogDebug(context.GetLogHandle(), "Matched line %d: %s", lineNumber, line.c_str());
            result.exported = true;
        }
    }

    return result;
}

Result<vector<string>> GetShellConfigLocations(ContextInterface& context)
{
    vector<string> locations = {
        context.GetSpecialFilePath("/etc/bashrc"),
        context.GetSpecialFilePath("/etc/bash.bashrc"),
        context.GetSpecialFilePath("/etc/profile"),
    };

    const auto& profiledPath = context.GetSpecialFilePath("/etc/profile.d/");
    auto* dir = opendir(profiledPath.c_str());
    ScopeGuard guard([dir]() {
        if (dir)
        {
            closedir(dir);
        }
    });
    if (!dir)
    {
        const int status = errno;
        if (ENOENT != status)
        {
            OsConfigLogError(context.GetLogHandle(), "Failed to open directory '%s': %s", profiledPath.c_str(), strerror(status));
            return Error(string("Failed to open directory '") + profiledPath + "': " + strerror(status), status);
        }
        return locations;
    }

    for (dirent* entry = readdir(dir); entry != nullptr; entry = readdir(dir))
    {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
        {
            continue;
        }

        const auto separator = !profiledPath.empty() && profiledPath.back() == '/' ? "" : "/";
        auto filePath = profiledPath + separator + entry->d_name;
        if (filePath.size() >= 3 && filePath.rfind(".sh") == filePath.size() - 3)
        {
            locations.push_back(filePath);
        }
    }
    return locations;
}

Result<string> ReadFile(const string& path)
{
    std::ifstream input(path);
    if (!input.is_open())
    {
        return Error("Failed to open file: " + path, errno);
    }
    return string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

struct TimeoutAssignment
{
    string path;
    string contents;
    size_t start;
    size_t end;
    string replacement;
};

Result<Optional<TimeoutAssignment>> FindTimeoutAssignment(const vector<string>& locations)
{
    static const std::regex auditAssignment(R"(^[ \t]*([^#\n\r]+[ \t]+)?TMOUT=([[:alnum:]]+)\b)");
    static const std::regex safeAssignment(R"(^([ \t]*)(export[ \t]+)?TMOUT=[[:alnum:]]+\b[ \t]*(#.*)?$)");
    static const std::regex readonlyPattern(R"(^[ \t]*([^#\n]+[ \t]+)?readonly[ \t]+TMOUT\b)");
    static const std::regex exportPattern(R"(^([ \t]*|[ \t]*[^#\n]+[ \t]*;[ \t]*)export[ \t]+TMOUT\b)");
    Optional<TimeoutAssignment> found;

    for (const auto& location : locations)
    {
        struct stat metadata;
        if (lstat(location.c_str(), &metadata) != 0)
        {
            if (errno == ENOENT)
            {
                continue;
            }
            return Error("Failed to inspect " + location + ": " + strerror(errno), errno);
        }

        auto contents = ReadFile(location);
        if (!contents.HasValue())
        {
            return contents.Error();
        }

        bool readonlyFound = false;
        bool exportFound = false;
        size_t lineStart = 0;
        while (lineStart <= contents->size())
        {
            const size_t newline = contents->find('\n', lineStart);
            const size_t lineEnd = newline == string::npos ? contents->size() : newline;
            const string line = contents->substr(lineStart, lineEnd - lineStart);
            if (std::regex_search(line, readonlyPattern))
            {
                readonlyFound = true;
            }
            if (std::regex_search(line, exportPattern))
            {
                exportFound = true;
            }
            if (std::regex_search(line, auditAssignment))
            {
                if (found.HasValue())
                {
                    return Error("Cannot safely remediate multiple TMOUT definitions", ENOTSUP);
                }
                if (readonlyFound)
                {
                    return Error("Cannot remediate TMOUT after it has been made readonly in " + location, ENOTSUP);
                }
                std::smatch match;
                if (!std::regex_match(line, match, safeAssignment))
                {
                    return Error("Cannot safely rewrite complex TMOUT definition in " + location, ENOTSUP);
                }
                const string comment = match[3].matched ? " " + match[3].str() : "";
                const string exportPrefix = match[2].matched ? "export " : "";
                found = TimeoutAssignment{location, contents.Value(), lineStart, lineEnd, match[1].str() + exportPrefix + "TMOUT=900" + comment};
            }
            if (newline == string::npos)
            {
                break;
            }
            lineStart = newline + 1;
        }

        if (found.HasValue() && found->path == location)
        {
            if (!readonlyFound)
            {
                found->replacement += "\nreadonly TMOUT";
            }
            if (!exportFound)
            {
                found->replacement += "\nexport TMOUT";
            }
        }
    }
    return found;
}
} // anonymous namespace

Result<Status> AuditShellTimeoutPolicy(const ShellTimeoutPolicyParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.maximumSeconds <= 0)
    {
        return Error("Expected a positive shell timeout limit", EINVAL);
    }
    vector<string> paths{context.GetSpecialFilePath("/etc/profile")};
    for (const auto& pattern : {context.GetSpecialFilePath("/etc/") + "/*bashrc", context.GetSpecialFilePath("/etc/profile.d/") + "/*.sh",
             context.GetSpecialFilePath("/usr/etc/profile.d/") + "/*.sh"})
    {
        glob_t matches{};
        ScopeGuard guard([&matches]() { globfree(&matches); });
        const auto status = glob(pattern.c_str(), GLOB_ERR, nullptr, &matches);
        if (status == GLOB_NOMATCH || (status == GLOB_ABORTED && errno == ENOENT))
        {
            continue;
        }
        if (status != 0)
        {
            return Error("Cannot enumerate shell initialization files", errno);
        }
        for (size_t i = 0; i < matches.gl_pathc; ++i)
        {
            paths.emplace_back(matches.gl_pathv[i]);
        }
    }
    for (const auto* directory : {"/etc/profile.d/", "/usr/etc/profile.d/"})
    {
        paths.push_back(context.GetSpecialFilePath(directory) + "/sh.local");
    }
    static const std::regex assignment(R"(\bTMOUT=([0-9]+)\b)");
    static const std::regex readOnly(R"(\breadonly\s+TMOUT\b)");
    static const std::regex exported(R"(\bexport\s+([^;]*\s+)?TMOUT\b)");
    static const std::regex both(R"(^\s*typeset\s+-xr\s+TMOUT=[0-9]+\b)");
    bool found = false;
    for (const auto& path : paths)
    {
        struct stat metadata;
        if (stat(path.c_str(), &metadata) != 0)
        {
            if (errno == ENOENT)
            {
                continue;
            }
            return Error("Cannot inspect shell initialization file " + path, errno);
        }
        if (!S_ISREG(metadata.st_mode))
        {
            continue;
        }
        const auto file = ReadFile(path);
        if (!file.HasValue())
        {
            return file.Error();
        }
        std::istringstream lines(file.Value());
        string line;
        string last;
        bool immutable = false;
        bool inherited = false;
        while (std::getline(lines, line))
        {
            line = StripComment(line);
            for (std::sregex_iterator it(line.begin(), line.end(), assignment), end; it != end; ++it)
            {
                last = (*it)[1];
            }
            const bool declared = std::regex_search(line, both);
            immutable = immutable || declared || std::regex_search(line, readOnly);
            inherited = inherited || declared || std::regex_search(line, exported);
        }
        if (last.empty())
        {
            continue;
        }
        found = true;
        const auto seconds = TryStringToInt(last);
        if (!seconds.HasValue() || seconds.Value() < 1 || seconds.Value() > params.maximumSeconds || !immutable || !inherited)
        {
            return indicators.NonCompliant("Shell timeout exceeds the policy or lacks export or readonly in " + path);
        }
    }
    return found ? indicators.Compliant("All configured shell timeouts meet the limit and attributes") :
                   indicators.NonCompliant("No numeric shell timeout assignment");
}

Result<Status> AuditShellTimeout(IndicatorsTree& indicators, ContextInterface& context)
{
    static const auto valuePattern = R"(^[ \\t]*([^#\n\r]+[ \\t]+)?TMOUT=([[:alnum:]]+)\b)";
    static const auto readonlyPattern = R"(^[ \\t]*([^#\n]+[ \\t]+)?readonly[ \\t]+TMOUT\b)";
    static const auto exportPattern = R"(^([ \\t]*|[ \\t]*[^#\n]+[ \\t]*;[ \\t]*)export[ \\t]+TMOUT\b)";

    static const auto valueRegex = CompileRegex(valuePattern, context);
    if (!valueRegex.HasValue())
    {
        return valueRegex.Error();
    }

    static const auto readonlyRegex = CompileRegex(readonlyPattern, context);
    if (!readonlyRegex.HasValue())
    {
        return readonlyRegex.Error();
    }

    static const auto exportRegex = CompileRegex(exportPattern, context);
    if (!exportRegex.HasValue())
    {
        return exportRegex.Error();
    }

    auto locations = GetShellConfigLocations(context);
    if (!locations.HasValue())
    {
        return locations.Error();
    }

    bool found = false;
    for (const auto& location : locations.Value())
    {
        struct stat st;
        if (0 != stat(location.c_str(), &st))
        {
            int status = errno;
            if (ENOENT == status)
            {
                continue;
            }

            return Error(string("Failed to stat ") + location + ": " + strerror(status), status);
        }

        auto result = MultilineMatch(location, valueRegex.Value(), readonlyRegex.Value(), exportRegex.Value(), context);
        if (!result.HasValue())
        {
            return result.Error();
        }

        if (result->found)
        {
            if (result->correct)
            {
                indicators.Compliant(string("TMOUT is set to a correct value in ") + location);
            }
            else
            {
                return indicators.NonCompliant(string("TMOUT is set to an incorrect value in ") + location);
            }

            if (result->multiple)
            {
                return indicators.NonCompliant(string("TMOUT is set multiple times in ") + location);
            }

            if (result->readonly)
            {
                indicators.Compliant(string("TMOUT is set readonly in ") + location);
            }
            else
            {
                return indicators.NonCompliant(string("TMOUT is not readonly in ") + location);
            }

            if (result->exported)
            {
                indicators.Compliant(string("TMOUT is exported in ") + location);
            }
            else
            {
                return indicators.NonCompliant(string("TMOUT is not exported in ") + location);
            }

            if (found)
            {
                return indicators.NonCompliant("TMOUT is set in multiple locations");
            }
            found = true;
        }
    }

    if (!found)
    {
        return indicators.NonCompliant("TMOUT is not set");
    }

    return indicators.Compliant("TMOUT variable is properly defined");
}

Result<Status> RemediateShellTimeout(IndicatorsTree& indicators, ContextInterface& context)
{
    auto audit = AuditShellTimeout(indicators, context);
    if (!audit.HasValue() || audit.Value() == Status::Compliant)
    {
        return audit;
    }

    auto locations = GetShellConfigLocations(context);
    if (!locations.HasValue())
    {
        return locations.Error();
    }
    auto assignment = FindTimeoutAssignment(locations.Value());
    if (!assignment.HasValue())
    {
        return assignment.Error();
    }

    TimeoutAssignment change;
    string original;
    if (assignment->HasValue())
    {
        original = assignment->Value().contents;
        change = std::move(assignment->Value());
        change.contents.replace(change.start, change.end - change.start, change.replacement);
    }
    else
    {
        const string profile = context.GetSpecialFilePath("/etc/profile");
        auto contents = ReadFile(profile);
        if (!contents.HasValue())
        {
            return Error("TMOUT is not set and no writable profile is available: " + contents.Error().message, contents.Error().code);
        }
        string updated = contents.Value();
        if (!updated.empty() && updated.back() != '\n')
        {
            updated.push_back('\n');
        }
        updated += "TMOUT=900\nreadonly TMOUT\nexport TMOUT\n";
        original = contents.Value();
        change = TimeoutAssignment{profile, contents.Value(), 0, 0, std::move(updated)};
        change.contents = change.replacement;
    }

    auto replaced = ReplaceFileContentsAtomic(change.path, change.contents);
    if (!replaced.HasValue())
    {
        return replaced.Error();
    }

    auto postAudit = AuditShellTimeout(indicators, context);
    if (postAudit.HasValue() && postAudit.Value() == Status::Compliant)
    {
        return postAudit;
    }

    auto restored = ReplaceFileContentsAtomic(change.path, original);
    if (!restored.HasValue())
    {
        return Error("Shell timeout validation failed; rollback failed: " + restored.Error().message, restored.Error().code);
    }
    return postAudit;
}
} // namespace Kompli
