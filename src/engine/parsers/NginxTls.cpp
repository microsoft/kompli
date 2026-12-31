// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "NginxTls.h"

#include <ContextInterface.h>
#include <FileObjectCollector.h>
#include <StringTools.h>
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <dirent.h>
#include <fnmatch.h>
#include <memory>
#include <set>
#include <sys/stat.h>
#include <utility>

namespace Kompli
{
namespace
{
using Words = std::vector<std::string>;
using Servers = std::vector<NginxTlsServer>;

enum : std::size_t
{
    MaxFiles = 512,
    MaxBytes = 4 * 1024 * 1024,
    MaxDepth = 32,
    MaxDirectoryEntries = 8192,
    MaxWordBytes = 4096,
    MaxWords = 1024,
    MaxServers = 512,
    MaxListeners = 128,
    MaxCertificates = 16,
    MaxNames = 128
};

Error Malformed()
{
    return Error("Malformed nginx configuration", EINVAL);
}

Error LimitExceeded()
{
    return Error("Nginx configuration collection limit exceeded", E2BIG);
}

bool IsSpace(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

// A comment or quote starts at a word boundary. A quoted delimiter, escaped
// byte or opening brace in ${name} must not change the configuration scope.
Result<char> NextDirective(const std::string& text, std::size_t& pos, Words& words)
{
    words.clear();
    while (pos < text.size())
    {
        const char first = text[pos++];
        if (IsSpace(first))
        {
            continue;
        }
        if (first == '#')
        {
            pos = std::min(text.find('\n', pos), text.size());
            continue;
        }
        if (first == ';' || first == '{' || first == '}')
        {
            if ((first == '}') != words.empty())
            {
                return Malformed();
            }
            return first;
        }
        if (words.size() >= MaxWords)
        {
            return LimitExceeded();
        }
        const bool quoted = first == '"' || first == '\'';
        if (!quoted)
        {
            --pos;
        }
        std::string word;
        while (pos < text.size())
        {
            char ch = text[pos++];
            if (quoted && ch == first)
            {
                if (pos < text.size() && !IsSpace(text[pos]) && text[pos] != ';' && text[pos] != '{' && text[pos] != ')')
                {
                    return Malformed();
                }
                break;
            }
            if (!quoted && (IsSpace(ch) || ch == ';' || (ch == '{' && (word.empty() || word.back() != '$'))))
            {
                --pos;
                break;
            }
            if (ch == '\\')
            {
                if (pos == text.size())
                {
                    return Malformed();
                }
                ch = text[pos++];
                if (ch == 'n' || ch == 'r' || ch == 't')
                {
                    ch = ch == 'n' ? '\n' : ch == 'r' ? '\r' : '\t';
                }
                else if (ch != '\\' && ch != '\'' && ch != '"')
                {
                    word += '\\';
                }
            }
            word += ch;
            if (word.size() > MaxWordBytes)
            {
                return LimitExceeded();
            }
        }
        words.push_back(std::move(word));
    }
    if (!words.empty())
    {
        return Malformed();
    }
    return '\0';
}

std::string FullName(const std::string& name)
{
    // Relative paths in included snippets still use the main configuration prefix.
    return name.front() == '/' ? name : "/etc/nginx/" + name;
}

Result<Words> Names(const std::string& value)
{
    Words names;
    if (value.empty())
    {
        return names;
    }
    for (std::size_t start = 0;;)
    {
        const auto end = value.find(':', start);
        auto name = TrimWhiteSpaces(value.substr(start, end - start));
        if (name.empty())
        {
            return Malformed();
        }
        const auto lower = ToLower(name);
        if (lower == "auto" || lower == "default" || lower == "defaults")
        {
            return Words{};
        }
        static const std::string alphanumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        static const std::string allowed = alphanumeric + "-_+.";
        if (name.find_first_of(alphanumeric) != 0 || name.find_first_not_of(allowed) != std::string::npos)
        {
            return Error("Unsupported nginx TLS name list syntax", ENOTSUP);
        }
        if (names.size() >= MaxNames)
        {
            return LimitExceeded();
        }
        names.push_back(std::move(name));
        if (end == std::string::npos)
        {
            return names;
        }
        start = end + 1;
    }
}

// TLS is a property of a listening socket, including name-based vhosts that
// omit "ssl" on a second declaration of the same address. Never resolve DNS.
Result<std::string> Listener(const std::string& value)
{
    if (value.empty())
    {
        return Malformed();
    }
    std::string host = "*";
    std::string port = "80";
    const auto colon = value.rfind(':');
    if (value.front() == '[' && value.back() == ']')
    {
        host = value;
    }
    else if (colon != std::string::npos)
    {
        host = value.substr(0, colon);
        port = value.substr(colon + 1);
    }
    else if (value.find_first_not_of("0123456789") == std::string::npos)
    {
        port = value;
    }
    else
    {
        host = value;
    }
    if (host == "*")
    {
        host = "0.0.0.0";
    }
    int family = AF_INET;
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
    {
        host = host.substr(1, host.size() - 2);
        family = AF_INET6;
    }
    unsigned char bytes[sizeof(in6_addr)] = {};
    char address[INET6_ADDRSTRLEN] = {};
    if (inet_pton(family, host.c_str(), bytes) != 1 || !inet_ntop(family, bytes, address, sizeof(address)) || port.find_first_not_of("0123456789") != std::string::npos)
    {
        return Error("Unsupported nginx listener address or port", ENOTSUP);
    }
    const auto number = TryStringToUint(port);
    if (!number || number.Value() == 0 || number.Value() > 65535)
    {
        return Malformed();
    }
    return std::string(address) + ":" + std::to_string(number.Value());
}

struct Settings
{
    std::string ssl;
    std::string rejectHandshake;
    std::string curve;
    Words certificates;
    bool hasCommands = false;
    bool commandCertificate = false;
    bool dhParameters = false;
    bool commandDhParameters = false;
    std::string commandGroups;
    std::string commandSignatures;
};

struct VirtualServer
{
    Settings settings;
    Words listeners;
};

Result<NginxTlsServer> EffectiveSettings(const Settings& local, const Settings& http)
{
    if ((local.rejectHandshake.empty() ? http.rejectHandshake : local.rejectHandshake) == "on")
    {
        return Error("Nginx TLS handshake rejection is configured", ENOTSUP);
    }
    // Nginx inherits ssl_conf_command as a set, not command by command.
    // OpenSSL applies those commands after nginx configures ssl_ecdh_curve.
    const auto& commands = local.hasCommands ? local : http;
    const auto& curve = local.curve.empty() ? http.curve : local.curve;
    auto groups = Names(commands.commandGroups.empty() ? curve : commands.commandGroups);
    if (!groups)
    {
        return groups.Error();
    }
    auto signatures = Names(commands.commandSignatures);
    if (!signatures)
    {
        return signatures.Error();
    }
    NginxTlsServer result{std::move(groups).Value(), std::move(signatures).Value(), {}, local.dhParameters || http.dhParameters || commands.commandDhParameters};
    if (!commands.commandCertificate)
    {
        const auto& certificates = local.certificates.empty() ? http.certificates : local.certificates;
        for (const auto& cert : certificates)
        {
            if (cert.empty() || cert.find_first_of("$:*?[]\\\r\n\t") != std::string::npos)
            {
                result.certificates.clear();
                break;
            }
            result.certificates.push_back(FullName(cert));
        }
    }
    return result;
}

enum class Scope
{
    Main,
    Http,
    Server,
    Other
};

class Parser
{
public:
    explicit Parser(const ContextInterface& context)
        : mContext(context)
    {
    }

    Result<Servers> Read(const std::string& path)
    {
        const auto parsed = ReadFile(path, Scope::Main, 0);
        if (!parsed)
        {
            return parsed.Error();
        }
        if (!mSawHttp && !mSawEvents)
        {
            return Malformed();
        }
        for (auto& server : mServers)
        {
            if (server.listeners.empty())
            {
                server.listeners.push_back("0.0.0.0:80");
            }
            if ((server.settings.ssl.empty() ? mHttp.ssl : server.settings.ssl) == "on")
            {
                mTlsListeners.insert(server.listeners.begin(), server.listeners.end());
            }
        }
        Servers result;
        for (const auto& server : mServers)
        {
            if (std::none_of(server.listeners.begin(), server.listeners.end(), [this](const std::string& key) { return mTlsListeners.count(key); }))
            {
                continue;
            }
            auto settings = EffectiveSettings(server.settings, mHttp);
            if (!settings)
            {
                return settings.Error();
            }
            result.push_back(std::move(settings).Value());
        }
        return result;
    }

private:
    Result<bool> ReadFile(const std::string& path, Scope outer, std::size_t depth)
    {
        if (depth > MaxDepth || ++mFiles > MaxFiles)
        {
            return LimitExceeded();
        }
        const auto text = ReadExactFile(mContext, path);
        if (!text)
        {
            return Error("Cannot read nginx configuration file", text.Error().code);
        }
        mBytes += text->size();
        if (mBytes > MaxBytes)
        {
            return LimitExceeded();
        }
        if (text->find('\0') != std::string::npos)
        {
            return Malformed();
        }
        // Includes share the caller's scope but cannot close the caller's block.
        std::vector<Scope> scopes{outer};
        std::size_t pos = 0;
        Words words;
        while (true)
        {
            const auto end = NextDirective(text.Value(), pos, words);
            if (!end)
            {
                return end.Error();
            }
            if (end.Value() == '\0')
            {
                if (scopes.size() != 1)
                {
                    return Malformed();
                }
                return true;
            }
            if (end.Value() == '}')
            {
                if (scopes.size() == 1)
                {
                    return Malformed();
                }
                scopes.pop_back();
                continue;
            }
            const auto nestedDepth = depth + scopes.size();
            const bool block = end.Value() == '{';
            if (block && nestedDepth > MaxDepth)
            {
                return LimitExceeded();
            }
            const auto parsed = Process(scopes, words, block, nestedDepth);
            if (!parsed)
            {
                return parsed.Error();
            }
        }
    }

    Result<bool> Include(const std::string& name, Scope scope, std::size_t depth)
    {
        if (name.find_first_of("$\\\r\n") != std::string::npos)
        {
            return Error("Unsupported nginx include path", ENOTSUP);
        }
        const auto logical = FullName(name);
        auto path = mContext.GetSpecialFilePath(logical);
        if (path == logical)
        {
            const auto slash = logical.rfind('/');
            path = mContext.GetSpecialFilePath(logical.substr(0, slash)) + logical.substr(slash);
        }
        const auto wildcard = path.find_first_of("*?[");
        if (wildcard == std::string::npos)
        {
            return ReadFile(path, scope, depth);
        }
        const auto slash = path.rfind('/');
        if (wildcard < slash)
        {
            return Error("Nginx include requires a static directory", ENOTSUP);
        }
        // glob(3) would allocate all matches before we could enforce a bound.
        if (++mGlobs > MaxFiles)
        {
            return LimitExceeded();
        }
        const auto directory = path.substr(0, slash + 1);
        const auto pattern = path.substr(slash + 1);
        std::unique_ptr<DIR, int (*)(DIR*)> entries(opendir(directory.c_str()), closedir);
        if (!entries)
        {
            if (errno == ENOENT)
            {
                return true;
            }
            return Error("Cannot open nginx include directory", errno);
        }
        Words matches;
        while (true)
        {
            errno = 0;
            const auto entry = readdir(entries.get());
            if (!entry)
            {
                if (errno != 0)
                {
                    return Error("Cannot enumerate nginx includes", errno);
                }
                break;
            }
            if (++mEntries > MaxDirectoryEntries)
            {
                return LimitExceeded();
            }
            const std::string file = entry->d_name;
            const auto match = fnmatch(pattern.c_str(), file.c_str(), FNM_PERIOD);
            if (match != 0 && match != FNM_NOMATCH)
            {
                return Error("Cannot match nginx include pattern", ENOTSUP);
            }
            if (file != "." && file != ".." && match == 0)
            {
                if (mFiles + matches.size() >= MaxFiles)
                {
                    return LimitExceeded();
                }
                matches.push_back(directory + file);
            }
        }
        entries.reset();
        std::sort(matches.begin(), matches.end());
        for (const auto& match : matches)
        {
            const auto parsed = ReadFile(match, scope, depth);
            if (!parsed)
            {
                return parsed.Error();
            }
        }
        return true;
    }

    Result<bool> Process(std::vector<Scope>& scopes, const Words& words, bool block, std::size_t depth)
    {
        const auto scope = scopes.back();
        if (block)
        {
            scopes.push_back(Scope::Other);
        }
        if (scope == Scope::Other)
        {
            return true;
        }
        const auto& name = words.front();
        if (name == "include")
        {
            if (block || words.size() != 2 || words[1].empty())
            {
                return Malformed();
            }
            return Include(words[1], scope, depth);
        }
        if (name == "http" || name == "events")
        {
            bool& seen = name == "http" ? mSawHttp : mSawEvents;
            if (!block || scope != Scope::Main || words.size() != 1 || seen)
            {
                return Malformed();
            }
            seen = true;
            scopes.back() = name == "http" ? Scope::Http : Scope::Other;
            return true;
        }
        if (name == "server")
        {
            if (!block || scope != Scope::Http || words.size() != 1)
            {
                return Malformed();
            }
            if (mServers.size() >= MaxServers)
            {
                return LimitExceeded();
            }
            mServers.emplace_back();
            scopes.back() = Scope::Server;
            return true;
        }
        if (scope == Scope::Main && block)
        {
            // A mail, stream or third-party block may itself terminate TLS.
            return Error("Unsupported top-level nginx block", ENOTSUP);
        }
        if (name == "ssl_certificate_by_lua" || name == "ssl_certificate_by_lua_file" || name == "ssl_certificate_by_lua_block" ||
            name == "ssl_client_hello_by_lua_block" || name == "ssl_client_hello_by_lua_file")
        {
            return Error("Dynamic nginx TLS hooks are unsupported", ENOTSUP);
        }
        if (name == "listen")
        {
            if (block || scope != Scope::Server || words.size() < 2)
            {
                return Malformed();
            }
            return AddListener(words);
        }
        if (name != "ssl" && name != "ssl_reject_handshake" && name != "ssl_ecdh_curve" && name != "ssl_conf_command" && name != "ssl_certificate" &&
            name != "ssl_certificate_key" && name != "ssl_dhparam")
        {
            return true;
        }
        if (block || scope == Scope::Main || words.size() != (name == "ssl_conf_command" ? 3U : 2U))
        {
            return Malformed();
        }
        if (name == "ssl_certificate_key")
        {
            return true;
        }
        return SetTlsOption(scope == Scope::Http ? mHttp : mServers.back().settings, words);
    }

    Result<bool> AddListener(const Words& words)
    {
        auto key = Listener(words[1]);
        if (!key)
        {
            return key.Error();
        }
        auto& listeners = mServers.back().listeners;
        if (listeners.size() >= MaxListeners)
        {
            return LimitExceeded();
        }
        listeners.push_back(std::move(key).Value());
        static const std::set<std::string> flags{"default", "default_server", "http2", "proxy_protocol", "bind", "deferred", "reuseport"};
        static const std::set<std::string> options{"setfib", "fastopen", "backlog", "rcvbuf", "sndbuf", "accept_filter", "ipv6only", "so_keepalive"};
        for (auto it = words.begin() + 2; it != words.end(); ++it)
        {
            if (*it == "ssl")
            {
                mTlsListeners.insert(listeners.back());
            }
            else if (!flags.count(*it))
            {
                const auto equals = it->find('=');
                if (equals == std::string::npos || !options.count(it->substr(0, equals)))
                {
                    return Error("Unsupported nginx listener option", ENOTSUP);
                }
            }
        }
        return true;
    }

    static Result<bool> SetTlsOption(Settings& settings, const Words& words)
    {
        const auto& name = words.front();
        if (name == "ssl_dhparam")
        {
            settings.dhParameters = true;
        }
        else if (name == "ssl_certificate")
        {
            if (settings.certificates.size() >= MaxCertificates)
            {
                return LimitExceeded();
            }
            settings.certificates.push_back(words[1]);
        }
        else if (name == "ssl_conf_command")
        {
            if (words[1].empty() || words[2].empty())
            {
                return Malformed();
            }
            settings.hasCommands = true;
            const auto command = ToLower(words[1]);
            if (command == "groups" || command == "curves" || command == "ecdhparameters")
            {
                settings.commandGroups = words[2];
            }
            else if (command == "dhparameters")
            {
                settings.commandDhParameters = true;
            }
            else if (command == "signaturealgorithms")
            {
                settings.commandSignatures = words[2];
            }
            else if (command == "certificate")
            {
                settings.commandCertificate = true;
            }
        }
        else
        {
            auto& value = name == "ssl_ecdh_curve" ? settings.curve : name == "ssl" ? settings.ssl : settings.rejectHandshake;
            if (!value.empty() || words[1].empty())
            {
                return Malformed();
            }
            value = name == "ssl_ecdh_curve" ? words[1] : ToLower(words[1]);
            if (name != "ssl_ecdh_curve" && value != "on" && value != "off")
            {
                return Malformed();
            }
        }
        return true;
    }

    const ContextInterface& mContext;
    std::size_t mFiles = 0;
    std::size_t mBytes = 0;
    std::size_t mGlobs = 0;
    std::size_t mEntries = 0;
    bool mSawHttp = false;
    bool mSawEvents = false;
    Settings mHttp;
    std::vector<VirtualServer> mServers;
    std::set<std::string> mTlsListeners;
};
} // namespace

Result<std::vector<NginxTlsServer>> ReadNginxTlsServers(const ContextInterface& context)
{
    const auto config = context.GetSpecialFilePath("/etc/nginx/nginx.conf");
    struct stat metadata = {};
    if (lstat(config.c_str(), &metadata) != 0)
    {
        if (errno != ENOENT)
        {
            return Error("Cannot inspect nginx configuration", errno);
        }
        const auto binary = context.GetSpecialFilePath("/usr/sbin/nginx");
        if (lstat(binary.c_str(), &metadata) == 0)
        {
            return Error("Nginx is installed without its default configuration", ENOTSUP);
        }
        if (errno != ENOENT)
        {
            return Error("Cannot inspect nginx installation", errno);
        }
        return Servers{};
    }
    return Parser(context).Read(config);
}
} // namespace Kompli
