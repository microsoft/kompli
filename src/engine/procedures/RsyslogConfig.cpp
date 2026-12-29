// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <RsyslogConfig.h>
#include <ScopeGuard.h>
#include <StringTools.h>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <deque>
#include <glob.h>
#include <map>
#include <memory>
#include <set>
#include <sys/stat.h>
#include <vector>

namespace Kompli
{
namespace
{
using Properties = std::map<std::string, std::string>;

struct Configuration
{
    std::string mode;
    bool receiver = false;
    bool legacyForward = false;
    Properties defaults;
    std::vector<Properties> forwards;
};

Result<unsigned int> Octal(const std::string& value)
{
    if (value.size() < 3 || value.size() > 4 || value.find_first_not_of("01234567") != std::string::npos)
    {
        return Error("Invalid rsyslog file mode", EINVAL);
    }
    return TryStringToUint(value, 8);
}

Optional<Error> Expand(const std::string& target, std::deque<std::string>& queue, bool optional)
{
    if (target.empty() || target.front() != '/')
    {
        return Error("Invalid rsyslog include path", EBADMSG);
    }
    struct stat info;
    const bool directory = stat(target.c_str(), &info) == 0 && S_ISDIR(info.st_mode);
    const auto pattern = directory ? target + "/*" : target;
    glob_t files{};
    ScopeGuard guard([&files]() { globfree(&files); });
    const auto status = glob(pattern.c_str(), GLOB_ERR, nullptr, &files);
    if ((status == GLOB_NOMATCH || (status == GLOB_ABORTED && errno == ENOENT)) && (optional || directory || target.find_first_of("*?[") != std::string::npos))
    {
        return {};
    }
    if (status != 0)
    {
        return Error("Cannot expand rsyslog configuration path " + target, status == GLOB_NOMATCH ? ENOENT : EIO);
    }
    for (size_t i = 0; i < files.gl_pathc; ++i)
    {
        const auto* path = files.gl_pathv[i];
        if (stat(path, &info) != 0)
        {
            return Error("Cannot inspect rsyslog configuration file", errno);
        }
        if (S_ISREG(info.st_mode))
        {
            std::unique_ptr<char, decltype(&free)> canonical(realpath(path, nullptr), &free);
            if (!canonical)
            {
                return Error("Cannot resolve rsyslog configuration file", errno);
            }
            queue.emplace_back(canonical.get());
        }
    }
    return {};
}

bool IsReceiver(const std::string& name)
{
    static const std::set<std::string> modules{"imtcp", "imudp", "imptcp", "imrelp"};
    return modules.count(ToLower(name)) != 0;
}

bool SecureForward(const Properties& action, const Properties& defaults, bool modern)
{
    const auto property = [&](const std::string& name, const std::string& inherited) {
        const auto local = action.find(name);
        if (local != action.end())
        {
            return ToLower(local->second);
        }
        const auto global = defaults.find(inherited);
        return global == defaults.end() ? std::string() : ToLower(global->second);
    };
    const auto driver = property("streamdriver", "defaultnetstreamdriver");
    const auto mode = property("streamdrivermode", "actionsendstreamdrivermode");
    const auto authentication = property("streamdriverauthmode", "actionsendstreamdriverauthmode");
    static const std::set<std::string> allowed{"x509/name", "x509/certvalid", "x509/fingerprint", "anon"};
    return (driver == "gtls" || driver == "ossl") && mode == "1" && (!modern || allowed.count(authentication));
}

// Preserve quoted file names and comments inside values. A physical newline
// ends a legacy directive but not a multi-line RainerScript object.
Result<std::vector<std::string>> Tokenize(const std::string& text)
{
    std::vector<std::string> tokens;
    size_t depth = 0;
    for (size_t i = 0; i < text.size();)
    {
        const auto c = text[i++];
        if (c == '#')
        {
            i = text.find('\n', i);
        }
        else if (std::isspace(static_cast<unsigned char>(c)))
        {
            if (c == '\n' && depth == 0)
            {
                tokens.emplace_back("\n");
            }
        }
        else if (c == '"' || c == '\'')
        {
            std::string value;
            while (i < text.size() && text[i] != c)
            {
                if (text[i] == '\\' && i + 1 < text.size())
                {
                    ++i;
                }
                value += text[i++];
            }
            if (i == text.size())
            {
                return Error("Unterminated quoted value in rsyslog configuration", EBADMSG);
            }
            ++i;
            tokens.push_back(std::move(value));
        }
        else if (c == '=' || c == '(' || c == ')')
        {
            if (c == '(')
            {
                ++depth;
            }
            else if (c == ')' && depth > 0)
            {
                --depth;
            }
            tokens.emplace_back(1, c);
        }
        else
        {
            const auto start = i - 1;
            i = text.find_first_of(" \t\r\n=#()\"'", i);
            tokens.emplace_back(text.substr(start, i - start));
        }
    }
    if (depth)
    {
        return Error("Incomplete rsyslog configuration block", EBADMSG);
    }
    return tokens;
}

Optional<Error> Inspect(const std::string& path, const std::vector<std::string>& tokens, Configuration& result, std::deque<std::string>& queue)
{
    const auto include = [&](std::string target, bool optional) {
        if (!target.empty() && target.front() != '/')
        {
            target = path.substr(0, path.rfind('/') + 1) + target;
        }
        return Expand(target, queue, optional);
    };
    for (size_t i = 0; i < tokens.size(); ++i)
    {
        const auto key = ToLower(tokens[i]);
        if (key.empty() || key == "\n")
        {
            continue;
        }
        if (key == "$inputtcpserverrun" || key == "$udpserverrun" || key == "$inputptcpserverrun" || key == "$inputrelpserverrun")
        {
            result.receiver = true;
        }
        else if (key.front() == '$' && i + 1 < tokens.size() && tokens[i + 1] != "\n")
        {
            const auto& value = tokens[++i];
            if (key == "$includeconfig")
            {
                if (auto error = include(value, false))
                {
                    return error;
                }
            }
            else if (key == "$filecreatemode")
            {
                result.mode = value;
            }
            else if (key == "$modload" && IsReceiver(value))
            {
                result.receiver = true;
            }
            else if (key == "$defaultnetstreamdriver" || key == "$actionsendstreamdrivermode" || key == "$actionsendstreamdriverauthmode")
            {
                result.defaults.emplace(key.substr(1), value);
            }
        }
        else if (i + 1 < tokens.size() && tokens[i + 1] == "(" && (key == "action" || key == "input" || key == "module" || key == "include" || key == "global"))
        {
            Properties values;
            i += 2;
            for (; i < tokens.size() && tokens[i] != ")"; ++i)
            {
                if (i + 2 < tokens.size() && tokens[i + 1] == "=")
                {
                    values[ToLower(tokens[i])] = tokens[i + 2];
                    i += 2;
                }
            }
            if (i == tokens.size())
            {
                return Error("Invalid rsyslog configuration block", EBADMSG);
            }
            if (values.count("filecreatemode"))
            {
                result.mode = values.at("filecreatemode");
            }
            if (key == "include")
            {
                if (auto error = include(values["file"], ToLower(values["mode"]) == "optional"))
                {
                    return error;
                }
            }
            else if (key == "global")
            {
                result.defaults.insert(values.begin(), values.end());
            }
            else if ((key == "module" && IsReceiver(values["load"])) || (key == "input" && IsReceiver(values["type"])))
            {
                result.receiver = true;
            }
            else if (key == "action" && ToLower(values["type"]) == "omfwd")
            {
                result.forwards.push_back(std::move(values));
            }
        }
        else if (key == "filecreatemode" && i + 2 < tokens.size() && tokens[i + 1] == "=")
        {
            result.mode = tokens[i + 2];
            i += 2;
        }
        else if (key.front() == '@' && key.size() > 1)
        {
            result.legacyForward = true;
        }
    }
    return {};
}

Result<Configuration> ReadConfiguration(ContextInterface& context)
{
    Configuration result;
    std::deque<std::string> queue;
    std::set<std::string> seen;
    for (const auto& source : {context.GetSpecialFilePath("/etc/rsyslog.conf"), context.GetSpecialFilePath("/etc/rsyslog.d") + "/*.conf"})
    {
        if (auto error = Expand(source, queue, true))
        {
            return error.Value();
        }
    }
    while (!queue.empty())
    {
        const auto path = queue.front();
        queue.pop_front();
        if (!seen.insert(path).second)
        {
            continue;
        }
        const auto contents = context.GetFileContents(path);
        if (!contents.HasValue())
        {
            return Error("Cannot read rsyslog configuration " + path, contents.Error().code);
        }
        const auto tokens = Tokenize(contents.Value());
        if (!tokens.HasValue())
        {
            return tokens.Error();
        }
        if (auto error = Inspect(path, tokens.Value(), result, queue))
        {
            return error.Value();
        }
    }
    return result;
}
} // namespace

Result<Status> AuditRsyslogConfig(const RsyslogConfigParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if ((params.mode == RsyslogMode::FileMode) != params.mask.HasValue())
    {
        return Error("Only file_mode requires a mask", EINVAL);
    }
    const auto mask = params.mask.HasValue() ? Octal(params.mask.Value()) : Result<unsigned int>(0U);
    if (!mask.HasValue())
    {
        return mask.Error();
    }
    const auto config = ReadConfiguration(context);
    if (!config.HasValue())
    {
        return config.Error();
    }
    if (params.mode == RsyslogMode::FileMode)
    {
        const auto mode = Octal(config->mode);
        if (!mode.HasValue() || (mode.Value() & mask.Value()) != 0)
        {
            return indicators.NonCompliant("No valid rsyslog creation mode meeting the required mask");
        }
        return indicators.Compliant("Rsyslog creation mode is " + config->mode);
    }
    if (params.mode == RsyslogMode::NoReceivers)
    {
        return config->receiver ? indicators.NonCompliant("A network log receiver is configured") :
                                  indicators.Compliant("No network log receivers are configured");
    }
    if (config->legacyForward && !SecureForward({}, config->defaults, false))
    {
        return indicators.NonCompliant("Legacy log forwarding does not require TLS");
    }
    for (const auto& action : config->forwards)
    {
        if (!SecureForward(action, config->defaults, true))
        {
            return indicators.NonCompliant("A log forwarding action lacks a TLS driver, TLS-only mode or valid authentication");
        }
    }
    return indicators.Compliant(config->legacyForward || !config->forwards.empty() ? "All log forwarding requires TLS" : "No log forwarding configured");
}
} // namespace Kompli
