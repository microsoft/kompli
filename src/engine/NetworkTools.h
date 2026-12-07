// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef NETWORKTOOLS_H
#define NETWORKTOOLS_H

#include "ContextInterface.h"
#include "Result.h"

#include <arpa/inet.h>
#include <string>
#include <vector>

namespace Kompli
{

class OpenPort
{
public:
    unsigned short family;
    unsigned short type;
    unsigned short port;
    std::string interface;
    // Original ss endpoint for audits whose loopback grammar is stricter than IsLocal().
    std::string localAddress;
    union
    {
        struct in_addr ip4;
        struct in6_addr ip6;
    };
    bool IsLocal() const;
};

enum class OpenPortsQueryMode
{
    RequireSuccess,
    // Missing ss returns ENOENT; otherwise inspect stdout even on nonzero exit.
    // Process details and a parseable IP are not required (unparsed IPs use AF_UNSPEC).
    EvaluateStdout,
};

Result<std::vector<OpenPort>> GetOpenPorts(ContextInterface& context, OpenPortsQueryMode mode = OpenPortsQueryMode::RequireSuccess);

} // namespace Kompli

#endif // NETWORKTOOLS_H
