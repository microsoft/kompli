// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_SSHD_CONFIG_H
#define KOMPLI_SSHD_CONFIG_H

#include <ContextInterface.h>
#include <functional>

namespace Kompli
{
Result<bool> ForEachSshdInclude(const std::string& arguments, const ContextInterface& context, const std::function<Result<bool>(const std::string&)>& visit);
Result<bool> CheckSshdEnvironment(const ContextInterface& context);
Result<std::string> SshdStartArguments(const std::string& startup);
} // namespace Kompli

#endif // KOMPLI_SSHD_CONFIG_H
