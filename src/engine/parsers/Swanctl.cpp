// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "Swanctl.h"

#include <ContextInterface.h>
#include <FileObjectCollector.h>
#include <StringTools.h>
#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <initializer_list>
#include <map>
#include <memory>
#include <regex>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace Kompli
{
namespace Swanctl
{
namespace
{
constexpr std::size_t MaxBytes = 1024 * 1024;
constexpr std::size_t MaxDepth = 16;
constexpr std::size_t MaxFiles = 128;

struct Section
{
    std::map<std::string, Section> sections;
    std::vector<std::string> references;
    std::map<std::string, std::string> proposals;
    bool hasSettings = false;
};

struct Cursor
{
    const std::string& text;
    std::size_t pos;

    bool More()
    {
        pos = text.find_first_not_of(" \t\r\n", pos);
        while (pos != std::string::npos && text[pos] == '#')
        {
            pos = text.find_first_not_of(" \t\r\n", text.find('\n', pos));
        }
        return pos != std::string::npos;
    }

    bool Consume(char c)
    {
        if (!More() || text[pos] != c)
        {
            return false;
        }
        ++pos;
        return true;
    }

    std::string Name(bool reference = false)
    {
        if (!More())
        {
            return {};
        }
        const auto start = pos;
        pos = std::min(text.size(), text.find_first_of(reference ? "{}=:,\"#% \t\r\n" : "{}=:,.\"#% \t\r\n", pos));
        return pos - start <= 100 ? text.substr(start, pos - start) : std::string{};
    }

    // Values end at a newline, comment or closing brace, but delimiters inside strings are data.
    bool Value(std::string* value)
    {
        const auto start = pos;
        bool quoted = false;
        for (; pos < text.size(); ++pos)
        {
            const char c = text[pos];
            if (c == '\n' || c == '\r' || (!quoted && (c == '#' || c == '}')))
            {
                break;
            }
            if (c == '"')
            {
                quoted = !quoted;
            }
            else if (quoted && c == '\\')
            {
                if (++pos == text.size() || text[pos] == '\n' || text[pos] == '\r')
                {
                    return false;
                }
            }
            else if (!quoted && c == '{')
            {
                return false;
            }
        }
        if (quoted)
        {
            return false;
        }
        // Never copy unrelated values (in particular secrets and identities) into the parsed document.
        if (value)
        {
            *value = TrimWhiteSpaces(text.substr(start, pos - start));
            if (value->size() >= 2 && value->front() == '"' && value->back() == '"')
            {
                *value = value->substr(1, value->size() - 2);
            }
        }
        return true;
    }
};

Result<std::string> ReadConfig(const ContextInterface& context, const std::string& resolved)
{
    FileCollectionPolicy policy;
    policy.rootSymlinks = RootSymlinkPolicy::Reject;
    return ReadExactFile(context, resolved, policy);
}

class Reader
{
public:
    Reader(const ContextInterface& context, const std::string& root)
        : mContext(context),
          mRoot(root)
    {
    }

    Result<bool> Parse(const std::string& text, const std::string& directory, Section& parent, std::size_t depth = 0)
    {
        if (text.size() > mRemaining || text.find('\0') != std::string::npos)
        {
            return false;
        }
        mRemaining -= text.size();
        Cursor input{text, 0};
        std::vector<Section*> stack{&parent};
        while (input.More())
        {
            if (input.Consume('}'))
            {
                if (stack.size() == 1)
                {
                    return false;
                }
                stack.pop_back();
                continue;
            }
            const auto key = input.Name();
            if (key.empty() || ++mStatements > 16384)
            {
                return false;
            }
            Section& section = *stack.back();
            const auto lower = ToLower(key);
            const bool container = lower == "connections" || lower == "children";
            if (key == "include")
            {
                std::string pattern;
                if (input.pos == text.size() || (text[input.pos] != ' ' && text[input.pos] != '\t') || !input.Value(&pattern) || pattern.empty())
                {
                    return false;
                }
                const auto included = Include(pattern, directory, section, depth + stack.size());
                if (!included.HasValue() || !included.Value())
                {
                    return included;
                }
            }
            else if (input.Consume('='))
            {
                const bool proposal = lower == "proposals" || lower == "esp_proposals" || lower == "ah_proposals";
                if (container || (proposal && key != lower) || !input.Value(proposal ? &section.proposals[key] : nullptr))
                {
                    return false;
                }
                section.hasSettings = true;
            }
            else
            {
                if (depth + stack.size() >= MaxDepth || (container && key != lower))
                {
                    return false;
                }
                Section& child = section.sections[key];
                if (input.Consume(':'))
                {
                    do
                    {
                        const auto reference = input.Name(true);
                        if (child.references.size() >= 64 || reference.empty() || reference.front() == '.' || reference.back() == '.' ||
                            reference.find("..") != std::string::npos)
                        {
                            return false;
                        }
                        child.references.push_back(reference);
                    } while (input.Consume(','));
                }
                if (!input.Consume('{'))
                {
                    return false;
                }
                stack.push_back(&child);
            }
        }
        return stack.size() == 1;
    }

private:
    Result<bool> Include(const std::string& pattern, const std::string& directory, Section& parent, std::size_t depth)
    {
        if (depth > MaxDepth || ++mIncludes > MaxFiles || pattern.size() > 512 || pattern.find_first_of(" \t\"\\[]{}") != std::string::npos)
        {
            return false;
        }
        const auto relative = pattern.compare(0, 2, "./") == 0 ? pattern.substr(2) : pattern;
        const auto path = pattern.front() == '/' ? pattern : directory + "/" + relative;
        const auto slash = path.rfind('/');
        const auto folder = path.substr(0, slash);
        const auto leaf = path.substr(slash + 1);
        // Only the installation directory and its immediate subdirectories (typically conf.d).
        if (path.compare(0, mRoot.size() + 1, mRoot + "/") != 0 || path.find("/../") != std::string::npos || path.find("/./") != std::string::npos ||
            path.find("//") != std::string::npos || folder.find('/', mRoot.size() + 1) != std::string::npos ||
            folder.find_first_of("*?") != std::string::npos || leaf.empty() || leaf == "." || leaf == "..")
        {
            return false;
        }

        const bool glob = leaf.find_first_of("*?") != std::string::npos;
        const auto mapped = mContext.GetSpecialFilePath(glob ? folder : path);
        const auto physicalFolder = glob ? mapped : mapped.substr(0, mapped.rfind('/'));
        const int fd = open(physicalFolder.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
        {
            if (errno == ENOENT)
            {
                return glob;
            }
            return Error("Failed to open swanctl include directory", errno);
        }
        std::unique_ptr<DIR, int (*)(DIR*)> entries(fdopendir(fd), closedir);
        if (!entries)
        {
            const int code = errno;
            close(fd);
            return Error("Failed to inspect swanctl include directory", code);
        }
        std::vector<std::string> files;
        if (glob)
        {
            for (;;)
            {
                errno = 0;
                const auto* entry = readdir(entries.get());
                if (!entry)
                {
                    if (errno)
                    {
                        return Error("Failed to enumerate swanctl includes", errno);
                    }
                    break;
                }
                if (++mEntries > 4096)
                {
                    return false;
                }
                if (fnmatch(leaf.c_str(), entry->d_name, FNM_PERIOD) == 0)
                {
                    files.emplace_back(entry->d_name);
                }
            }
            std::sort(files.begin(), files.end());
        }
        else
        {
            files.push_back(mapped.substr(mapped.rfind('/') + 1));
        }
        for (const auto& file : files)
        {
            if (++mFiles > MaxFiles)
            {
                return false;
            }
            // Keep the validated directory pinned while reading each regular, non-symlink leaf.
            const auto data = ReadConfig(mContext, "/proc/self/fd/" + std::to_string(fd) + "/" + file);
            if (!data.HasValue())
            {
                if (data.Error().code == ENOENT && !glob)
                {
                    return false;
                }
                return data.Error();
            }
            const auto parsed = Parse(data.Value(), folder, parent, depth);
            if (!parsed.HasValue() || !parsed.Value())
            {
                return parsed;
            }
        }
        return true;
    }

    const ContextInterface& mContext;
    const std::string& mRoot;
    std::size_t mRemaining = MaxBytes;
    std::size_t mStatements = 0;
    std::size_t mIncludes = 0;
    std::size_t mFiles = 1;
    std::size_t mEntries = 0;
};

// These are syntax classes, not a policy. Unknown transforms must not disappear from a negative comparison.
bool ReadProposal(const std::string& proposal, const std::string& key, std::set<std::string>& groups)
{
    static const std::set<std::string> methods = {"none", "modpnull", "modp768", "modp1024", "modp1536", "modp2048", "modp3072", "modp4096", "modp6144",
        "modp8192", "modp1024s160", "modp2048s224", "modp2048s256", "ecp192", "ecp224", "ecp256", "ecp384", "ecp521", "ecp224bp", "ecp256bp",
        "ecp384bp", "ecp512bp", "curve25519", "curve448", "gost256", "gost512", "mlkem512", "mlkem768", "mlkem1024", "ntru112", "ntru128", "ntru192",
        "ntru256", "newhope128"};
    static const std::regex classic(R"((aes|camellia)(128|192|256)ctr|(aes|camellia|blowfish|serpent|twofish)(128|192|256)?|cast128|3?des|null)");
    static const std::regex combined(R"(aes(128|192|256)(ccm|gcm)(8|12|16|64|96|128)?|camellia(128|192|256)ccm(8|12|16|64|96|128)|chacha20poly1305(compat)?)");
    static const std::regex gmac(R"(aes(128|192|256)gmac)");
    static const std::regex integrity(R"(sha|sha1(_160)?|sha(2_)?(256(_96)?|384|512)|md5(_128)?|aesxcbc|aescmac|camelliaxcbc)");
    static const std::regex prf(R"(prf(sha1|sha256|sha384|sha512|md5|aesxcbc|aescmac|camelliaxcbc))");

    const bool ike = key == "proposals";
    const bool ah = key == "ah_proposals";
    bool hasClassic = false, hasCombined = false, hasIntegrity = false, hasPrf = false, hasPrimary = false;
    std::istringstream parts(proposal);
    std::string token;
    while (std::getline(parts, token, '-'))
    {
        token = TrimWhiteSpaces(token);
        if (token.empty() || token.size() > 32)
        {
            return false;
        }
        const bool additional = token.size() > 4 && token.compare(0, 2, "ke") == 0 && token[2] >= '1' && token[2] <= '7' && token[3] == '_';
        if (additional)
        {
            token.erase(0, 4);
        }
        if (token == "x25519" || token == "x448")
        {
            token = "curve" + token.substr(1);
        }
        if (token == "modpnone")
        {
            token = "none";
        }
        if (methods.count(token))
        {
            if (ike && !additional && token == "none")
            {
                return false;
            }
            hasPrimary = hasPrimary || !additional;
            groups.insert(token);
        }
        else if (additional)
        {
            return false;
        }
        else if (std::regex_match(token, classic))
        {
            hasClassic = true;
        }
        else if (std::regex_match(token, combined) || (!ah && std::regex_match(token, gmac)))
        {
            hasCombined = true;
        }
        else if (std::regex_match(token, integrity) || (ah && std::regex_match(token, gmac)))
        {
            hasIntegrity = true;
        }
        else if (std::regex_match(token, prf))
        {
            hasPrf = true;
        }
        else if (ike || (token != "esn" && token != "noesn"))
        {
            return false;
        }
    }
    if (!hasPrimary && !ike)
    {
        // An explicit ESP/AH proposal without a KE method offers no separate exchange.
        groups.insert("none");
    }
    if (ah)
    {
        return hasIntegrity && !hasClassic && !hasCombined;
    }
    return hasClassic != hasCombined && (!ike || (hasPrimary && (hasIntegrity || (hasCombined && hasPrf))));
}

using Layers = std::vector<const Section*>;
using Records = std::map<std::string, Layers>;

class Resolver
{
public:
    explicit Resolver(const Section& root)
        : mRoot(root)
    {
    }

    bool Collect(Scope scope, std::set<std::string>& groups)
    {
        Records connections;
        if (!mRoot.proposals.empty() || !Enumerate({&mRoot}, "connections", connections))
        {
            return false;
        }
        for (const auto& connection : connections)
        {
            if (scope == Scope::Ike)
            {
                if (!ReadSettings(connection.second, {"proposals"}, groups))
                {
                    return false;
                }
                continue;
            }
            Records children;
            if (!Enumerate(connection.second, "children", children))
            {
                return false;
            }
            for (const auto& child : children)
            {
                if (!ReadSettings(child.second, {"esp_proposals", "ah_proposals"}, groups))
                {
                    return false;
                }
            }
        }
        return true;
    }

private:
    // A section overrides its references in left-to-right order. Resolve absolute references
    // after all includes, following inherited subsections at each component of the path.
    bool Expand(const Section& section, Layers& layers, std::size_t depth = 0)
    {
        if (depth > MaxDepth || ++mVisits > 32768)
        {
            return false;
        }
        layers.push_back(&section);
        for (const auto& reference : section.references)
        {
            Layers current{&mRoot};
            std::istringstream path(reference);
            std::string part;
            while (std::getline(path, part, '.'))
            {
                Layers next;
                for (const auto* layer : current)
                {
                    const auto match = layer->sections.find(part);
                    if (match != layer->sections.end() && !Expand(match->second, next, depth + 1))
                    {
                        return false;
                    }
                }
                if (next.empty())
                {
                    return false;
                }
                current.swap(next);
            }
            layers.insert(layers.end(), current.begin(), current.end());
        }
        return true;
    }

    bool Enumerate(const Layers& parents, const std::string& name, Records& records)
    {
        Layers containers;
        for (const auto* parent : parents)
        {
            if (parent->proposals.count("esp_proposals") || parent->proposals.count("ah_proposals"))
            {
                return false;
            }
            const auto match = parent->sections.find(name);
            if (match != parent->sections.end() && !Expand(match->second, containers))
            {
                return false;
            }
        }
        for (const auto* container : containers)
        {
            if (container->hasSettings)
            {
                return false;
            }
            for (const auto& entry : container->sections)
            {
                if (!Expand(entry.second, records[entry.first]))
                {
                    return false;
                }
            }
        }
        return true;
    }

    bool ReadSettings(const Layers& layers, std::initializer_list<std::string> keys, std::set<std::string>& groups)
    {
        bool found = false;
        for (const auto& key : keys)
        {
            for (const auto* layer : layers)
            {
                const auto match = layer->proposals.find(key);
                if (match == layer->proposals.end())
                {
                    continue;
                }
                const auto& value = match->second;
                if (value.empty() || value.back() == ',' || value.size() > mRemaining)
                {
                    return false;
                }
                mRemaining -= value.size();
                std::istringstream alternatives(value);
                std::string proposal;
                while (std::getline(alternatives, proposal, ','))
                {
                    if (proposal.empty() || proposal.back() == '-' || !ReadProposal(proposal, key, groups))
                    {
                        return false;
                    }
                }
                found = true;
                break;
            }
        }
        return found;
    }

    const Section& mRoot;
    std::size_t mVisits = 0;
    std::size_t mRemaining = MaxBytes;
};
} // namespace

Result<GroupEvidence> ReadGroups(const ContextInterface& context, Scope scope)
{
    // A starter binary or a sample ipsec.conf alone does not define a connection.
    // A legacy connection or include cannot be assessed from swanctl.conf.
    std::string gap;
    for (const auto* path : {"/etc/ipsec.conf", "/etc/strongswan/ipsec.conf"})
    {
        const auto legacy = ReadConfig(context, context.GetSpecialFilePath(path));
        if (!legacy.HasValue())
        {
            if (legacy.Error().code == ENOENT)
                continue;
            if (legacy.Error().code == ELOOP || legacy.Error().code == ENOTDIR)
                return GroupEvidence{{}, "unresolved legacy IPsec configuration path"};
            return legacy.Error();
        }
        if (legacy->find('\0') != std::string::npos)
            return GroupEvidence{{}, "invalid legacy IPsec configuration"};
        std::istringstream lines(legacy.Value());
        std::string line;
        while (std::getline(lines, line))
        {
            std::istringstream words(StripComment(line));
            std::string keyword, name;
            words >> keyword >> name;
            keyword = ToLower(keyword);
            if (keyword == "include" || (keyword == "conn" && name != "%default"))
            {
                gap = "legacy ipsec.conf connection or include; review its proposals separately";
                break;
            }
        }
    }
    std::string root;
    std::string contents;
    for (const std::string directory : {"/etc/swanctl", "/etc/strongswan/swanctl"})
    {
        const auto path = context.GetSpecialFilePath(directory + "/swanctl.conf");
        auto file = ReadConfig(context, path);
        if (!file.HasValue())
        {
            if (file.Error().code == ELOOP || file.Error().code == ENOTDIR)
                return GroupEvidence{{}, "unsupported swanctl configuration path or symlink"};
            struct stat metadata = {};
            if (file.Error().code == ENOENT && lstat(path.c_str(), &metadata) != 0 && errno == ENOENT)
            {
                continue;
            }
            return file.Error();
        }
        if (!root.empty())
        {
            return GroupEvidence{{}, "multiple swanctl.conf locations"};
        }
        root = directory;
        contents = std::move(file.Value());
    }
    if (root.empty())
    {
        struct stat metadata = {};
        if (lstat(context.GetSpecialFilePath("/usr/sbin/swanctl").c_str(), &metadata) == 0)
        {
            return GroupEvidence{{}, "swanctl is installed but no standard configuration was found"};
        }
        if (errno != ENOENT)
        {
            return Error("Cannot inspect swanctl installation", errno);
        }
        return GroupEvidence{{}, gap};
    }
    Section config;
    const auto parsed = Reader(context, root).Parse(contents, root, config);
    if (!parsed.HasValue())
    {
        if (parsed.Error().code == ELOOP || parsed.Error().code == ENOTDIR)
            return GroupEvidence{{}, "unsupported swanctl include path or symlink"};
        return parsed.Error();
    }
    if (!parsed.Value())
    {
        return GroupEvidence{{}, "unsupported syntax, unresolved include or configuration limit exceeded"};
    }
    std::set<std::string> groups;
    if (!Resolver(config).Collect(scope, groups))
    {
        return GroupEvidence{{}, "unresolved inheritance, default or unsupported proposal"};
    }
    return GroupEvidence{{groups.begin(), groups.end()}, gap};
}
} // namespace Swanctl
} // namespace Kompli
