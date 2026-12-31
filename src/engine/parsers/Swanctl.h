// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PARSERS_SWANCTL_H
#define KOMPLI_PARSERS_SWANCTL_H

#include <Result.h>
#include <string>
#include <vector>

namespace Kompli
{
class ContextInterface;

namespace Swanctl
{
enum class Scope
{
    Ike,
    Child
};

struct GroupEvidence
{
    std::vector<std::string> groups;
    std::string gap;
};

// Only an empty result with no evidence gap proves absence of the requested scope.
Result<GroupEvidence> ReadGroups(const ContextInterface& context, Scope scope);
} // namespace Swanctl
} // namespace Kompli

#endif // KOMPLI_PARSERS_SWANCTL_H
