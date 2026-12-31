// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AlgorithmList.h>
#include <Base64.h>
#include <FileObjectCollector.h>
#include <Separated.h>
#include <SshdAlgorithm.h>
#include <SshdConfig.h>
#include <StringTools.h>
#include <cerrno>
#include <cstdint>
#include <map>
#include <set>
#include <sstream>

namespace Kompli
{
namespace
{
std::string OptionName(const std::string& name)
{
    auto key = ToLower(name);
    if (key == "pubkeyacceptedkeytypes")
        return "pubkeyacceptedalgorithms";
    if (key == "hostbasedacceptedkeytypes")
        return "hostbasedacceptedalgorithms";
    return key;
}

Status CheckList(const AlgorithmList& comparison, const std::string& value, const std::string& source, IndicatorsTree& indicators)
{
    if (value.empty() || value.back() == ',' || value.find_first_of("+-^") == 0)
        return indicators.NonCompliant(source + ": missing or relative algorithm list requires review");
    auto tokens = Separated<std::string, ','>::Parse(value);
    if (!tokens.HasValue())
        return indicators.NonCompliant(source + ": unrecognized algorithm list");
    return comparison.Check(tokens->items, source, indicators);
}

// Check every conditional declaration, without treating user/group patterns as
// literal connection contexts or passing anything from the configuration to a shell.
class ConditionalLists
{
public:
    ConditionalLists(const std::string& option, const AlgorithmList& comparison, IndicatorsTree& indicators, const ContextInterface& context)
        : mOption(option),
          mComparison(comparison),
          mIndicators(indicators),
          mContext(context)
    {
    }

    Result<bool> Check(const std::string& path, bool conditional = false)
    {
        if (++mFiles > 64)
            return Error("Recursive or excessive SSH configuration includes", ENOTSUP);
        const auto contents = ReadExactFile(mContext, path);
        if (!contents.HasValue())
            return contents.Error();
        std::istringstream lines(contents.Value());
        std::string line;
        while (std::getline(lines, line))
        {
            line = TrimWhiteSpaces(StripComment(line));
            if (line.empty())
                continue;
            if (line.back() == '\\' || line.find('\0') != std::string::npos)
                return Error("Unresolved SSH configuration syntax", ENOTSUP);
            const auto end = line.find_first_of(" \t=");
            const auto name = OptionName(line.substr(0, end));
            const auto start = line.find_first_not_of(" \t=", end);
            const auto value = start == std::string::npos ? std::string{} : line.substr(start);
            if (name == "match")
                conditional = true;
            else if (name == "include")
            {
                auto included = ForEachSshdInclude(value, mContext, [&](const std::string& include) { return Check(include, conditional); });
                if (!included.HasValue() || !included.Value())
                    return included;
            }
            else if (conditional && name == mOption)
            {
                if (CheckList(mComparison, value, "SSH Match " + mOption, mIndicators) != Status::Compliant)
                    return false;
            }
        }
        return true;
    }

private:
    const std::string& mOption;
    const AlgorithmList& mComparison;
    IndicatorsTree& mIndicators;
    const ContextInterface& mContext;
    size_t mFiles = 0;
};

Result<Status> CheckSshdInstallation(const ContextInterface& context, IndicatorsTree& indicators)
{
    struct stat st = {};
    if (lstat(context.GetSpecialFilePath("/usr/sbin/sshd").c_str(), &st) != 0)
    {
        if (errno != ENOENT)
            return Error("Cannot inspect the OpenSSH server executable", errno);
        if (lstat(context.GetSpecialFilePath("/etc/ssh/sshd_config").c_str(), &st) == 0)
            return indicators.NonCompliant("SSH configuration exists without the standard server executable");
        if (errno != ENOENT)
            return Error("Cannot inspect the SSH configuration", errno);
        return indicators.NotApplicable("The standard OpenSSH server is not installed");
    }
    const auto environment = CheckSshdEnvironment(context);
    if (!environment.HasValue())
    {
        if (environment.Error().code == ENOTSUP)
            return indicators.NonCompliant(environment.Error().message);
        return environment.Error();
    }
    return Status::Compliant;
}

template <typename Check>
Result<Status> CheckSshdOutput(const ContextInterface& context, IndicatorsTree& indicators, Check check)
{
    const auto output = context.ExecuteCommand("/usr/sbin/sshd -T");
    if (!output.HasValue())
    {
        if (TrimWhiteSpaces(output.Error().message) == "Missing privilege separation directory: /run/sshd")
            return indicators.NonCompliant("SSH configuration cannot be evaluated: /run/sshd is missing");
        return Error("Cannot collect the effective SSH configuration", output.Error().code);
    }
    std::istringstream lines(output.Value());
    return check(lines);
}

bool ReadSshString(const std::string& data, size_t& position, std::string& field)
{
    if (data.size() - position < 4)
        return false;
    uint32_t size = 0;
    for (int i = 0; i < 4; ++i)
        size = (size << 8) | static_cast<unsigned char>(data[position++]);
    if (size > data.size() - position)
        return false;
    field.assign(data, position, size);
    position += size;
    return true;
}

// Require matching text and wire types. For ECDSA the named curve is encoded
// again inside the public key. This checks the record, not the private key.
Result<std::string> PublicKeyType(const std::string& contents)
{
    std::istringstream input(TrimWhiteSpaces(contents));
    std::string type, encoded;
    if (!(input >> type >> encoded) || type.size() > 128 || encoded.size() > 65536 || input.str().find_first_of("\r\n") != std::string::npos)
        return Error("Invalid SSH public key record", EBADMSG);
    const auto padding = encoded.find('=');
    if (padding != std::string::npos && (encoded.size() - padding > 2 || encoded.find_first_not_of('=', padding) != std::string::npos))
        return Error("Invalid SSH public key encoding", EBADMSG);
    const auto wire = Base64Decode(encoded);
    size_t position = 0;
    std::string field;
    if (!wire.HasValue() || !ReadSshString(wire.Value(), position, field) || field != type)
        return Error("Inconsistent SSH public key type", EBADMSG);
    const bool certificate = type.find("-cert-v01@") != std::string::npos;
    if (certificate && !ReadSshString(wire.Value(), position, field))
        return Error("Truncated SSH certificate nonce", EBADMSG);
    const std::string prefix = "ecdsa-sha2-";
    const auto curve = type.find(prefix);
    if (curve != std::string::npos)
    {
        const auto start = curve + prefix.size();
        if (!ReadSshString(wire.Value(), position, field) || field != type.substr(start, type.find_first_of("-@", start) - start))
            return Error("Inconsistent SSH public key curve", EBADMSG);
    }
    if (!ReadSshString(wire.Value(), position, field) || field.empty())
        return Error("Truncated SSH public key", EBADMSG);
    if (type.find("ssh-rsa") == 0 && (!ReadSshString(wire.Value(), position, field) || field.empty()))
        return Error("Truncated SSH RSA public key", EBADMSG);
    return type;
}
} // namespace

Result<Status> AuditSshdAlgorithm(const SshdAlgorithmParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    static const std::set<std::string> supported = {"kexalgorithms", "gssapikeyexchange", "gssapikexalgorithms", "hostkeyalgorithms",
        "pubkeyacceptedalgorithms", "hostbasedacceptedalgorithms", "casignaturealgorithms"};
    if (!supported.count(params.option))
        return Error("Unsupported SSH algorithm option", EINVAL);
    const auto comparison = AlgorithmList::Make(params.operation, params.values);
    if (!comparison.HasValue())
        return comparison.Error();

    auto available = CheckSshdInstallation(context, indicators);
    if (!available.HasValue() || available.Value() != Status::Compliant)
        return available;
    if (params.conditional.Value())
    {
        ConditionalLists lists(params.option, comparison.Value(), indicators, context);
        const auto checked = lists.Check(context.GetSpecialFilePath("/etc/ssh/sshd_config"));
        if (!checked.HasValue())
        {
            if (checked.Error().code == ENOTSUP)
                return indicators.NonCompliant(checked.Error().message);
            return checked.Error();
        }
        if (!checked.Value())
            return Status::NonCompliant;
        return indicators.Compliant("Checked conditional SSH overrides for " + params.option);
    }
    return CheckSshdOutput(context, indicators, [&](std::istringstream& lines) -> Result<Status> {
        std::string line, value;
        while (std::getline(lines, line))
        {
            const auto end = line.find_first_of(" \t");
            if (OptionName(line.substr(0, end)) != params.option)
                continue;
            if (!value.empty() || end == std::string::npos)
                return indicators.NonCompliant("Ambiguous sshd -T evidence for " + params.option);
            value = TrimWhiteSpaces(line.substr(end));
            if (value.empty())
                return indicators.NonCompliant("Empty sshd -T value for " + params.option);
        }
        return CheckList(comparison.Value(), value, "sshd -T " + params.option, indicators);
    });
}

Result<Status> AuditSshHostKeyAlgorithm(const SshHostKeyAlgorithmParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    const auto comparison = AlgorithmList::Make(params.operation, params.values);
    if (!comparison.HasValue())
        return comparison.Error();
    auto available = CheckSshdInstallation(context, indicators);
    if (!available.HasValue() || available.Value() != Status::Compliant)
        return available;
    return CheckSshdOutput(context, indicators, [&](std::istringstream& lines) -> Result<Status> {
        std::vector<std::string> types;
        std::string line;
        while (std::getline(lines, line))
        {
            const auto end = line.find_first_of(" \t");
            const auto option = ToLower(line.substr(0, end));
            if (option != "hostkey" && option != "hostcertificate")
                continue;
            auto path = end == std::string::npos ? std::string{} : TrimWhiteSpaces(line.substr(end));
            if (path == "none")
                continue;
            if (path.empty() || path.front() != '/' || types.size() >= 64)
                return indicators.NonCompliant("Cannot resolve SSH public host key bindings");
            if (option == "hostkey" && (path.size() < 4 || path.compare(path.size() - 4, 4, ".pub") != 0))
            {
                // sshd -T also lists default files that do not exist. Never open a private host key.
                struct stat st = {};
                if (lstat(context.GetSpecialFilePath(path).c_str(), &st) != 0)
                {
                    if (errno == ENOENT)
                        continue;
                    return Error("Cannot inspect SSH host key binding", errno);
                }
                path += ".pub";
            }
            const auto contents = ReadExactFile(context, context.GetSpecialFilePath(path));
            if (!contents.HasValue())
            {
                if (contents.Error().code == ENOENT)
                    return indicators.NonCompliant("Configured SSH host key lacks public evidence");
                return contents.Error();
            }
            const auto type = PublicKeyType(contents.Value());
            if (!type.HasValue())
                return type.Error();
            types.push_back(type.Value());
        }
        return comparison->Check(types, "SSH configured public host keys and certificates", indicators);
    });
}

Result<Status> AuditSshdStartup(const SshdStartupParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.unit != "ssh.service" && params.unit != "sshd.service")
        return Error("Unsupported SSH service", EINVAL);
    auto available = CheckSshdInstallation(context, indicators);
    if (!available.HasValue() || available.Value() != Status::Compliant)
        return available;

    struct stat st = {};
    if (stat(context.GetSpecialFilePath("/run/systemd/system").c_str(), &st) != 0)
    {
        if (errno == ENOENT)
            return indicators.NonCompliant("No systemd manager; SSH startup options require review");
        return Error("Cannot inspect systemd state", errno);
    }
    const auto result =
        context.ExecuteCommand("/usr/bin/systemctl show " + params.unit + " --no-pager --all --property=LoadState,FragmentPath,DropInPaths,ExecStart");
    if (!result.HasValue())
        return Error("Cannot inspect SSH service startup", result.Error().code);

    std::map<std::string, std::string> fields;
    std::istringstream lines(result.Value());
    std::string line;
    while (std::getline(lines, line))
    {
        const auto end = line.find('=');
        if (end == std::string::npos || !fields.emplace(line.substr(0, end), line.substr(end + 1)).second)
            return indicators.NonCompliant("Ambiguous SSH service startup evidence");
    }
    const auto& fragment = fields["FragmentPath"];
    if (fields["LoadState"] != "loaded" || (fragment != "/lib/systemd/system/" + params.unit && fragment != "/usr/lib/systemd/system/" + params.unit) ||
        !fields.count("DropInPaths"))
        return indicators.NonCompliant("SSH service is missing or not using the standard vendor unit");
    std::istringstream dropIns(fields["DropInPaths"]);
    std::string path;
    while (dropIns >> path)
    {
        if (path.find("/usr/lib/systemd/") != 0 && path.find("/lib/systemd/") != 0)
            return indicators.NonCompliant("Local SSH service drop-ins require startup review");
    }
    const auto arguments = SshdStartArguments(fields["ExecStart"]);
    const auto* standard = params.unit == "ssh.service" ? "/usr/sbin/sshd -D $SSHD_OPTS" : "/usr/sbin/sshd -D $OPTIONS";
    if (!arguments.HasValue() || (arguments.Value() != "/usr/sbin/sshd -D" && arguments.Value() != standard))
        return indicators.NonCompliant("Nonstandard SSH service arguments require review");
    return indicators.Compliant(params.unit + " uses standard SSH startup arguments");
}
} // namespace Kompli
