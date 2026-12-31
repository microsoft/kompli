// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PARSERS_CERTIFICATE_ALGORITHMS_H
#define KOMPLI_PARSERS_CERTIFICATE_ALGORITHMS_H

#include <Result.h>
#include <string>
#include <vector>

namespace Kompli
{
struct CertificateAlgorithms
{
    std::string subject;
    std::string issuer;
    std::string signature;
};

// Read one DER certificate or up to 16 leaf-first PEM certificates in input
// order (1 MiB total). The issuer key is empty unless a supplied certificate
// verifies the signature. This does not establish trust. Unrecognized
// algorithms are reported as "unknown".
Result<std::vector<CertificateAlgorithms>> ReadCertificateAlgorithms(const std::string& bytes);
} // namespace Kompli

#endif // KOMPLI_PARSERS_CERTIFICATE_ALGORITHMS_H
