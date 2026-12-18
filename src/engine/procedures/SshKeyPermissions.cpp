// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CommonUtils.h>
#include <Evaluator.h>
#include <FilePermissions.h>
#include <FileTreeWalk.h>
#include <GroupsIterator.h>
#include <SshKeyPermissions.h>
#include <StringTools.h>
#include <cerrno>
#include <regex>
#include <sstream>
#include <sys/stat.h>

namespace Kompli
{
namespace
{
// Helper routine shared by audit and remediation for SSH key permission checks.
// When isRemediation == true it will remediate permissions/ownership, otherwise only audit.
Result<Status> SshKeyPermsHelper(bool isPublic, bool isRemediation, IndicatorsTree& indicators, ContextInterface& context)
{
    (void)context; // log handle not needed currently

    const std::string baseDir = context.GetSpecialFilePath("/etc/ssh");

    // Prepare static args map passed to existing file permission helpers.
    // owner=root, group=root|ssh_keys
    // Public keys: permission mask 0133 (i.e. we remove group/world write/execute and others read?) -> apply as mask (bits to be cleared)
    // Private keys: permissions 0600 (mask 0137 to enforce?) - requirement given: permissions 0137 (interpretation: mask for private keys?)
    // From user instructions: public key uses mask 0133; private key uses permissions 0137.
    // For consistency with existing helpers which treat 'permissions' as bits that MUST be set (perms != (st_mode & perms) -> NonCompliant) and 'mask' as bits that MUST NOT be set (statbuf.st_mode & mask) -> NonCompliant, we:
    //  - pass mask for public keys (bits forbidden)
    //  - pass mask for private keys too if semantics is to forbid bits (private keys should typically be 0600). However user explicitly said 'permissions 0137'. That suggests we want to CLEAR these bits. In helper logic supplying 'permissions' would require those bits to be present which is opposite. Thus we pass it as 'mask'.
    // So: treat provided numbers as masks of forbidden bits.

    auto processFile = [&](const std::string& dir, const std::string& name, const struct stat& sb) -> Result<Status> {
        if (!S_ISREG(sb.st_mode))
        {
            return Status::Compliant; // ignore non-regular
        }
        std::string fullPath = dir + "/" + name;

        auto content = context.GetFileContents(fullPath);
        if (!content.HasValue())
        {
            return Status::Compliant; // ignore unreadable
        }
        std::istringstream iss(content.Value());
        std::string firstLine;
        if (!std::getline(iss, firstLine))
        {
            return Status::Compliant;
        }

        bool isKey = false;
        if (isPublic)
        {
            // Public key line starts with one of these prefixes
            static const char* prefixes[] = {"ssh-dss", "ssh-rsa", "ecdsa-sha2-", "ssh-ed25519"};
            for (auto p : prefixes)
            {
                if (firstLine.rfind(p, 0) == 0)
                {
                    isKey = true;
                    break;
                }
            }
        }
        else
        {
            static const char* privPrefixes[] = {
                "SSH PRIVATE KEY", "-----BEGIN OPENSSH PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----", "-----BEGIN ENCRYPTED PRIVATE KEY"};
            for (auto p : privPrefixes)
            {
                if (firstLine.rfind(p, 0) == 0)
                {
                    isKey = true;
                    break;
                }
            }
        }

        if (!isKey)
        {
            return Status::Compliant;
        }

        FilePermissionsParams params;
        params.path = fullPath;
        static const auto rootPattern = Pattern::Make("root");
        if (!rootPattern.HasValue())
        {
            return rootPattern.Error();
        }
        static const auto sshKeysPattern = Pattern::Make("ssh_keys");
        if (!sshKeysPattern.HasValue())
        {
            return sshKeysPattern.Error();
        }
        params.owner = {{rootPattern.Value()}};
        params.group = {{rootPattern.Value(), sshKeysPattern.Value()}};
        if (isPublic)
        {
            params.mask = 0133; // forbidden bits
        }
        else
        {
            params.mask = 0137; // private key stricter forbidden bits
        }

        Result<Status> result = isRemediation ? RemediateFilePermissions(params, indicators, context) : AuditFilePermissions(params, indicators, context);
        if (!result.HasValue())
        {
            return result.Error();
        }
        return result.Value();
    };

    auto walkResult = FileTreeWalk(baseDir, processFile, BreakOnNonCompliant::True, context);
    if (!walkResult.HasValue())
    {
        return walkResult.Error();
    }
    return walkResult.Value();
}

// A reverse lookup of ID zero can return an alias. Check the first local mapping for root instead.
bool LocalRootHasZeroId(const std::string& records)
{
    std::istringstream input(records);
    std::string line;
    while (std::getline(input, line))
    {
        std::istringstream fields(line);
        std::string name, unused, id;
        if (std::getline(fields, name, ':') && name == "root" && std::getline(fields, unused, ':') && std::getline(fields, id, ':') && !id.empty() &&
            id.find_first_not_of("0123456789") == std::string::npos)
        {
            return id == "0";
        }
    }
    return false;
}
} // anonymous namespace

Result<Status> AuditSshBannerPermissions(IndicatorsTree& indicators, ContextInterface& context)
{
    const auto config = context.ExecuteCommand("sshd -T 2>/dev/null");
    if (!config.HasValue() || TrimWhiteSpaces(config.Value()).empty())
    {
        return indicators.NonCompliant("Cannot determine the effective SSH banner setting");
    }

    std::istringstream options(config.Value());
    std::string line, path;
    while (std::getline(options, line))
    {
        const auto separator = line.find_first_of(" \t");
        if (separator != std::string::npos && ToLower(line.substr(0, separator)) == "banner")
        {
            const auto value = TrimWhiteSpaces(line.substr(separator));
            if (!value.empty())
            {
                path = value;
            }
        }
    }
    if (path.empty() || path.front() != '/')
    {
        return indicators.Compliant("No absolute SSH banner file is configured");
    }

    struct stat metadata;
    if (stat(context.GetSpecialFilePath(path).c_str(), &metadata) != 0)
    {
        if (errno == ENOENT)
        {
            return indicators.Compliant("No SSH banner file to check");
        }
        return indicators.NonCompliant("Cannot inspect SSH banner file permissions");
    }
    if (metadata.st_uid != 0 || metadata.st_gid != 0)
    {
        return indicators.NonCompliant("SSH banner file must have owner and group ID zero");
    }
    if ((metadata.st_mode & 0133) != 0)
    {
        return indicators.NonCompliant("SSH banner file permits execution or non-owner writes");
    }
    for (const auto* database : {"/etc/passwd", "/etc/group"})
    {
        const auto records = context.GetFileContents(database);
        if (!records.HasValue() || !LocalRootHasZeroId(records.Value()))
        {
            return indicators.NonCompliant(std::string("Cannot verify root ID zero in ") + database);
        }
    }
    return indicators.Compliant("SSH banner file ownership and permissions are restricted");
}

Result<Status> AuditSshHostPrivateKeyPermissions(IndicatorsTree& indicators, ContextInterface& context)
{
    // A fixed connection context also handles configurations with Match blocks.
    const auto config = context.ExecuteCommand("sshd -T -C user=root,host=localhost,addr=127.0.0.1");
    if (!config.HasValue())
    {
        return indicators.NonCompliant("Cannot query effective SSH host keys; check the daemon, configuration and runtime directory");
    }
    const auto release = context.GetFileContents("/etc/os-release");
    if (!release.HasValue() && release.Error().code != ENOENT)
    {
        return release.Error();
    }
    Optional<gid_t> shared;
    if (release.HasValue())
    {
        std::istringstream properties(release.Value());
        std::string property;
        static const std::regex family(R"(^ID_LIKE=[^#]*\bfedora\b)");
        while (std::getline(properties, property))
        {
            if (!std::regex_search(property, family))
            {
                continue;
            }
            auto groups = GroupsRange::Make(context.GetSpecialFilePath("/etc/group"), context.GetLogHandle());
            if (!groups.HasValue())
            {
                return groups.Error();
            }
            for (const auto& group : groups.Value())
            {
                if (std::string(group.gr_name) == "ssh_keys")
                {
                    shared = group.gr_gid;
                    break;
                }
            }
            break;
        }
    }
    std::istringstream options(config.Value());
    std::string line;
    size_t checked = 0;
    while (std::getline(options, line))
    {
        std::istringstream fields(line);
        std::string key;
        fields >> key;
        if (ToLower(key) != "hostkey")
        {
            continue;
        }
        std::string path;
        std::getline(fields, path);
        path = TrimWhiteSpaces(path);
        if (path == "none")
        {
            continue;
        }
        if (path.empty() || path.front() != '/' || path.find_first_of("\r\n") != std::string::npos)
        {
            return Error("Invalid SSH host key path", EBADMSG);
        }
        struct stat metadata;
        if (stat(path.c_str(), &metadata) != 0)
        {
            if (errno == ENOENT)
            {
                continue;
            }
            return Error("Cannot inspect SSH host key permissions", errno);
        }
        if (!S_ISREG(metadata.st_mode))
        {
            continue;
        }
        const auto probe = context.ExecuteCommand("ssh-keygen -lf \"" + EscapeForShell(path) + "\" >/dev/null 2>&1");
        if (!probe.HasValue())
        {
            if (probe.Error().code == 1)
            {
                continue;
            }
            return Error("Cannot determine SSH host key eligibility", probe.Error().code);
        }
        ++checked;
        const bool groupAllowed = metadata.st_gid != 0 && shared.HasValue() && shared.Value() == metadata.st_gid;
        if (metadata.st_uid != 0 || (metadata.st_gid != 0 && !groupAllowed) || (metadata.st_mode & (groupAllowed ? 0137 : 0177)) != 0)
        {
            return indicators.NonCompliant("Incorrect owner, group or mode on SSH host key " + path);
        }
    }
    return indicators.Compliant(checked == 0 ? "No eligible SSH host keys" : "Effective SSH host key permissions are restricted");
}

Result<Status> AuditSshKeyPermissions(const SshKeyPermissionsParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    bool isPublic = (params.type == SshKeyType::Public);
    return SshKeyPermsHelper(isPublic, false, indicators, context);
}

Result<Status> RemediateSshKeyPermissions(const SshKeyPermissionsParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    bool isPublic = (params.type == SshKeyType::Public);
    return SshKeyPermsHelper(isPublic, true, indicators, context);
}

} // namespace Kompli
