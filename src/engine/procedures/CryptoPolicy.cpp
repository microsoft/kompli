// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AlgorithmList.h>
#include <CryptoPolicy.h>
#include <FileObjectCollector.h>
#include <StringTools.h>
#include <cerrno>
#include <map>
#include <set>
#include <sstream>

namespace Kompli
{
namespace
{
using List = std::vector<std::string>;

Result<Status> CheckExpandedPolicy(const CryptoPolicyParams& params, const AlgorithmList& comparison, IndicatorsTree& indicators, const ContextInterface& context)
{
    if (params.option != "group" && params.option != "sign")
        return Error("Unsupported crypto-policies option", EINVAL);
    const auto contents = ReadExactFile(context, context.GetSpecialFilePath(params.path));
    if (!contents.HasValue())
    {
        if (contents.Error().code == ENOENT)
            return indicators.NonCompliant("Missing expanded crypto-policies state");
        return contents.Error();
    }
    if (contents->find('\0') != std::string::npos)
        return Error("Embedded NUL in crypto-policies state", EINVAL);
    std::istringstream input(contents.Value());
    std::string line;
    bool global = false;
    while (std::getline(input, line))
    {
        line = TrimWhiteSpaces(StripComment(line));
        if (line.empty())
            continue;
        const auto equals = line.find('=');
        if (equals == std::string::npos || line.back() == '\\')
            return indicators.NonCompliant("Unresolved crypto-policies state");
        const auto key = ToLower(TrimWhiteSpaces(line.substr(0, equals)));
        if (key != params.option && key.find(params.option + "@") != 0)
            continue;
        if (key == params.option)
            global = true;
        List tokens;
        std::istringstream words(line.substr(equals + 1));
        std::string token;
        while (words >> token)
            tokens.push_back(token);
        const auto source = "crypto-policies " + params.option + (key == params.option ? " (global)" : " (scoped)");
        if (comparison.Check(tokens, source, indicators) != Status::Compliant)
            return Status::NonCompliant;
    }
    if (!global)
        return indicators.NonCompliant("Missing global crypto-policies " + params.option);
    return Status::Compliant;
}

// Read configuration as data only. Loading application config via OpenSSL can initialize
// providers and other modules. Only follow literal includes and explicit section links.
class OpenSslDefaults
{
public:
    Result<bool> Read(const ContextInterface& context, const std::string& path)
    {
        if (++mFileCount > 16)
            return Error("Recursive or excessive OpenSSL includes", ENOTSUP);
        const auto contents = ReadExactFile(context, context.GetSpecialFilePath(path));
        if (!contents.HasValue())
            return contents.Error();
        if (contents->find('\0') != std::string::npos)
            return Error("Embedded NUL in OpenSSL configuration", EINVAL);
        std::istringstream input(contents.Value());
        std::string line;
        while (std::getline(input, line))
        {
            line = TrimWhiteSpaces(StripComment(line));
            if (line.empty())
                continue;
            if (line.back() == '\\')
                return Error("OpenSSL line continuations require review", ENOTSUP);
            if (line.front() == '[' && line.back() == ']')
            {
                mSection = TrimWhiteSpaces(line.substr(1, line.size() - 2));
                mSections.insert(mSection);
                continue;
            }
            if (line.find(".include") == 0)
            {
                if (line.size() == 8 || line.find_first_of(" \t=", 8) != 8)
                    return Error("Unrecognized OpenSSL directive", ENOTSUP);
                const auto start = line.find_first_not_of(" \t=", 8);
                if (start == std::string::npos || line[start] != '/' || line.find_first_of("'\"\\$ \t", start) != std::string::npos)
                    return Error("Unresolved OpenSSL include", ENOTSUP);
                const auto included = Read(context, line.substr(start));
                if (!included.HasValue())
                {
                    if (included.Error().code == EINVAL)
                        return Error("OpenSSL include is not a supported configuration file", ENOTSUP);
                    return included.Error();
                }
                continue;
            }
            const auto equals = line.find('=');
            if (equals == std::string::npos)
                return Error("Unresolved OpenSSL configuration directive", ENOTSUP);
            auto key = TrimWhiteSpaces(line.substr(0, equals));
            if (key.find("::") != std::string::npos)
                return Error("OpenSSL cross-section assignments require review", ENOTSUP);
            if (key == "openssl_conf" || key == "ssl_conf" || key == "system_default")
            {
                mLinks[{mSection, key}] = TrimWhiteSpaces(line.substr(equals + 1));
                continue;
            }
            // Multiple instances of an SSL_CONF command may carry distinct prefixes.
            const auto dot = key.rfind('.');
            if (dot != std::string::npos)
                key.erase(0, dot + 1);
            key = ToLower(key);
            if (key == "curves" || key == "ecdhparameters")
                key = "groups";
            if (key == "dhparameters")
                mCustomDh.insert(mSection);
            if (key == "groups" || key == "signaturealgorithms")
                mLists[{mSection, key}].push_back(TrimWhiteSpaces(line.substr(equals + 1)));
        }
        return true;
    }

    List Get(const std::string& option) const
    {
        std::string section = "default";
        for (const char* link : {"openssl_conf", "ssl_conf", "system_default"})
        {
            if (!mSections.count(section))
                return {};
            const auto it = mLinks.find({section, link});
            if (it == mLinks.end())
                return option == "DHParameters" ? List{"none"} : List{};
            if (it->second.empty() || it->second.find_first_of("$'\"\\") != std::string::npos)
                return {};
            section = it->second;
        }
        if (!mSections.count(section))
            return {};
        if (option == "DHParameters")
            return {mCustomDh.count(section) ? "custom" : "none"};
        const auto list = mLists.find({section, ToLower(option)});
        if (list == mLists.end() || list->second.size() != 1)
            return {};
        const auto& value = list->second.front();
        if (value.empty() || value.back() == ':')
            return {};
        List tokens;
        std::istringstream items(value);
        std::string token;
        while (std::getline(items, token, ':'))
            tokens.push_back(TrimWhiteSpaces(token));
        return tokens;
    }

private:
    using Key = std::pair<std::string, std::string>;
    std::map<Key, std::string> mLinks;
    std::map<Key, List> mLists;
    std::set<std::string> mSections{"default"};
    std::set<std::string> mCustomDh;
    std::string mSection = "default";
    size_t mFileCount = 0;
};
} // namespace

Result<Status> AuditCryptoPolicy(const CryptoPolicyParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    const auto comparison = AlgorithmList::Make(params.operation, params.values);
    if (!comparison.HasValue())
        return comparison.Error();
    if (params.format == "crypto-policies")
        return CheckExpandedPolicy(params, comparison.Value(), indicators, context);
    if (params.format != "openssl" || (params.option != "Groups" && params.option != "SignatureAlgorithms" && params.option != "DHParameters"))
        return Error("Unsupported crypto policy format or option", EINVAL);
    OpenSslDefaults defaults;
    const auto read = defaults.Read(context, params.path);
    if (!read.HasValue())
    {
        if (read.Error().code == ENOENT || read.Error().code == ENOTSUP)
            return indicators.NonCompliant("OpenSSL system defaults require review: " + read.Error().message);
        return read.Error();
    }
    return comparison->Check(defaults.Get(params.option), "OpenSSL system_default " + params.option, indicators);
}
} // namespace Kompli
