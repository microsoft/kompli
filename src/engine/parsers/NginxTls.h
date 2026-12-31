// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PARSERS_NGINX_TLS_H
#define KOMPLI_PARSERS_NGINX_TLS_H

#include <Result.h>
#include <string>
#include <vector>

namespace Kompli
{
class ContextInterface;

// Empty fields mean no complete, explicit value could be collected for that server.
struct NginxTlsServer
{
    std::vector<std::string> groups;
    std::vector<std::string> signatureAlgorithms;
    std::vector<std::string> certificates;
    bool customDhParameters;
};

Result<std::vector<NginxTlsServer>> ReadNginxTlsServers(const ContextInterface& context);
} // namespace Kompli

#endif // KOMPLI_PARSERS_NGINX_TLS_H
