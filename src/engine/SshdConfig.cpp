// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <FileObjectCollector.h>
#include <SshdConfig.h>
#include <StringTools.h>
#include <cerrno>
#include <glob.h>
#include <sstream>

namespace Kompli
{
namespace
{
struct GlobMatches
{
    glob_t value{};
    GlobMatches() = default;
    GlobMatches(const GlobMatches&) = delete;
    GlobMatches& operator=(const GlobMatches&) = delete;
    ~GlobMatches()
    {
        globfree(&value);
    }
};
} // namespace

Result<bool> ForEachSshdInclude(const std::string& arguments, const ContextInterface& context, const std::function<Result<bool>(const std::string&)>& visit)
{
    if (arguments.empty())
        return Error("SSH Include requires a path", EINVAL);
    std::istringstream words(arguments);
    std::string pattern;
    while (words >> pattern)
    {
        if (pattern.find_first_of("'\"\\") != std::string::npos)
            return Error("Quoted SSH Include paths require review", ENOTSUP);
        if (pattern.front() != '/')
            pattern = "/etc/ssh/" + pattern;
        pattern = context.GetSpecialFilePath(pattern);
        GlobMatches matches;
        // Like sshd, a missing Include directory matches nothing; other read errors abort.
        const auto code = glob(
            pattern.c_str(), 0, [](const char*, int error) { return (error == ENOENT || error == ENOTDIR) ? 0 : 1; }, &matches.value);
        if (code != 0 && code != GLOB_NOMATCH)
            return Error("Cannot enumerate SSH Include: " + pattern, EIO);
        for (size_t i = 0; i < matches.value.gl_pathc; ++i)
        {
            const auto checked = visit(matches.value.gl_pathv[i]);
            if (!checked.HasValue() || !checked.Value())
                return checked;
        }
    }
    return true;
}

Result<bool> CheckSshdEnvironment(const ContextInterface& context)
{
    for (const auto& file : {"/etc/default/ssh", "/etc/sysconfig/sshd"})
    {
        const auto path = context.GetSpecialFilePath(file);
        struct stat metadata;
        if (lstat(path.c_str(), &metadata) != 0)
        {
            if (errno == ENOENT)
                continue;
            return Error("Cannot inspect SSH environment file: " + path, errno);
        }
        const auto contents = ReadExactFile(context, path);
        if (!contents.HasValue())
            return contents.Error();
        std::istringstream lines(contents.Value());
        std::string line;
        while (std::getline(lines, line))
        {
            line = TrimWhiteSpaces(StripComment(line));
            if (line.find("SSHD_OPTS") == std::string::npos && line.find("OPTIONS") == std::string::npos)
                continue;
            const auto equals = line.find('=');
            const auto name = TrimWhiteSpaces(line.substr(0, equals));
            const auto value = equals == std::string::npos ? line : TrimWhiteSpaces(line.substr(equals + 1));
            if ((name != "SSHD_OPTS" && name != "OPTIONS") || (value != "" && value != "\"\"" && value != "''"))
                return Error("Custom SSH startup options require review; no changes made", ENOTSUP);
        }
    }
    return true;
}

Result<std::string> SshdStartArguments(const std::string& startup)
{
    const std::string argvPrefix = "argv[]=";
    const auto marker = startup.find(argvPrefix);
    if (marker == std::string::npos)
        return Error("Missing SSH service startup arguments; no changes made", ENOTSUP);
    const auto start = marker + argvPrefix.size();
    if (startup.find("path=/usr/sbin/sshd ;") == std::string::npos || startup.find(argvPrefix, start) != std::string::npos)
        return Error("Nonstandard SSH service startup requires review; no changes made", ENOTSUP);
    return TrimWhiteSpaces(startup.substr(start, startup.find(';', start) - start));
}
} // namespace Kompli
