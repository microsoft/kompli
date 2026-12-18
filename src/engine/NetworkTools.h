// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef NETWORKTOOLS_H
#define NETWORKTOOLS_H

#include "ContextInterface.h"
#include "Result.h"

#include <arpa/inet.h>
#include <iosfwd>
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
    union
    {
        struct in_addr ip4;
        struct in6_addr ip6;
    };
    bool IsLocal() const;
};

bool ReadSocketColumns(std::istream& row, std::string& protocol, std::string& local);
Result<std::vector<OpenPort>> GetOpenPorts(ContextInterface& context);

} // namespace Kompli

#endif // NETWORKTOOLS_H
