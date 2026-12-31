// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_TLS_ALGORITHM_H
#define KOMPLI_PROCEDURES_TLS_ALGORITHM_H

#include <Evaluator.h>

namespace Kompli
{
struct NginxTlsOptionParams
{
    /// One list per nginx HTTP TLS server, or DH parameter file binding (custom or none)
    /// pattern: ^(groups|signatureAlgorithms|dhParameters)$
    std::string option;

    /// pattern: ^(all_in|any_in|none_in)$
    std::string operation;

    /// Comma-separated algorithm identifiers
    std::string values;
};

struct X509AlgorithmParams
{
    /// Check the leaf key, signing key type (or unambiguous external signature family) or signature family in an nginx chain
    /// pattern: ^(subject|issuer|signature)$
    std::string field;

    /// pattern: ^(all_in|any_in|none_in)$
    std::string operation;

    /// Comma-separated algorithm identifiers
    std::string values;
};

Result<Status> AuditNginxTlsOption(const NginxTlsOptionParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> AuditX509Algorithm(const X509AlgorithmParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli

#endif // KOMPLI_PROCEDURES_TLS_ALGORITHM_H
