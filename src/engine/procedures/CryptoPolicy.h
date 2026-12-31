// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_CRYPTO_POLICY_H
#define KOMPLI_PROCEDURES_CRYPTO_POLICY_H

#include <Evaluator.h>

namespace Kompli
{
struct CryptoPolicyParams
{
    /// Expanded crypto-policies state or OpenSSL configuration
    /// pattern: ^(crypto-policies|openssl)$
    std::string format;

    /// Absolute configuration path
    std::string path;

    /// group or sign in crypto-policies; Groups, SignatureAlgorithms or DHParameters (custom or none) in OpenSSL
    std::string option;

    /// pattern: ^(all_in|any_in|none_in)$
    std::string operation;

    /// Comma-separated algorithm identifiers
    std::string values;
};

Result<Status> AuditCryptoPolicy(const CryptoPolicyParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli

#endif // KOMPLI_PROCEDURES_CRYPTO_POLICY_H
