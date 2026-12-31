// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AlgorithmList.h>
#include <FileObjectCollector.h>
#include <TlsAlgorithm.h>
#include <cerrno>
#include <parsers/CertificateAlgorithms.h>
#include <parsers/NginxTls.h>

namespace Kompli
{
namespace
{
template <typename Check>
Result<Status> CheckServers(const ContextInterface& context, IndicatorsTree& indicators, Check check)
{
    const auto servers = ReadNginxTlsServers(context);
    if (!servers.HasValue())
    {
        if (servers.Error().code == ENOTSUP || servers.Error().code == EINVAL)
            return indicators.NonCompliant("Cannot establish nginx TLS configuration: " + servers.Error().message);
        return servers.Error();
    }
    if (servers->empty())
        return indicators.NotApplicable("No nginx HTTP TLS server configured");

    for (size_t index = 0; index < servers->size(); ++index)
    {
        auto result = check(servers.Value()[index], "nginx HTTP TLS server " + std::to_string(index + 1));
        if (!result.HasValue() || result.Value() != Status::Compliant)
            return result;
    }
    return Status::Compliant;
}
} // namespace

Result<Status> AuditNginxTlsOption(const NginxTlsOptionParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.option != "groups" && params.option != "signatureAlgorithms" && params.option != "dhParameters")
        return Error("Unsupported nginx TLS option", EINVAL);
    const auto comparison = AlgorithmList::Make(params.operation, params.values);
    if (!comparison.HasValue())
        return comparison.Error();
    return CheckServers(context, indicators, [&](const NginxTlsServer& server, const std::string& source) -> Result<Status> {
        if (params.option == "dhParameters")
            return comparison->Check({server.customDhParameters ? "custom" : "none"}, source + " DH parameters", indicators);
        const auto& list = params.option == "groups" ? server.groups : server.signatureAlgorithms;
        return comparison->Check(list, source + " " + params.option, indicators);
    });
}

Result<Status> AuditX509Algorithm(const X509AlgorithmParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.field != "subject" && params.field != "issuer" && params.field != "signature")
        return Error("Unsupported X.509 field", EINVAL);
    const auto comparison = AlgorithmList::Make(params.operation, params.values);
    if (!comparison.HasValue())
        return comparison.Error();
    return CheckServers(context, indicators, [&](const NginxTlsServer& server, const std::string& source) -> Result<Status> {
        if (server.certificates.empty())
            return indicators.NonCompliant(source + ": missing or dynamic public certificate binding");
        for (size_t index = 0; index < server.certificates.size(); ++index)
        {
            const auto binding = source + " certificate " + std::to_string(index + 1);
            const auto bytes = ReadExactFile(context, context.GetSpecialFilePath(server.certificates[index]));
            if (!bytes.HasValue())
                return Error(binding + ": cannot read public certificate: " + bytes.Error().message, bytes.Error().code);
            const auto chain = ReadCertificateAlgorithms(bytes.Value());
            if (!chain.HasValue())
            {
                if (chain.Error().code == EBADMSG || chain.Error().code == E2BIG)
                    return indicators.NonCompliant(binding + ": unsupported or incomplete public certificate chain; review separately");
                return Error(binding + ": " + chain.Error().message, chain.Error().code);
            }
            if (chain->empty())
                return indicators.NonCompliant(binding + ": missing certificate evidence");
            for (size_t depth = 0; depth < chain->size(); ++depth)
            {
                const auto& certificate = chain.Value()[depth];
                const auto label = binding + " depth " + std::to_string(depth) + " " + params.field;
                if (params.field == "subject")
                {
                    if (comparison->Check({certificate.subject}, label, indicators) != Status::Compliant)
                        return Status::NonCompliant;
                    break;
                }
                // A server usually omits its trust anchor. A signature may identify a
                // signing family, never an ECDSA curve or the identity of the issuer.
                const bool external = params.field == "issuer" && depth + 1 == chain->size() && certificate.issuer.empty() &&
                                      certificate.signature != "ECDSA" && certificate.signature != "unknown";
                const auto& token = params.field == "signature" || external ? certificate.signature : certificate.issuer;
                const auto sourceLabel = external ? label + " (family from signature, issuer not verified)" : label;
                if (comparison->Check({token}, sourceLabel, indicators) != Status::Compliant)
                    return Status::NonCompliant;
            }
        }
        return Status::Compliant;
    });
}
} // namespace Kompli
