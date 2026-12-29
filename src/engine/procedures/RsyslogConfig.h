// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <Evaluator.h>

namespace Kompli
{
enum class RsyslogMode
{
    /// label: file_mode
    FileMode,
    /// label: no_receivers
    NoReceivers,
    /// label: forward_tls
    ForwardTls,
};

struct RsyslogConfigParams
{
    RsyslogMode mode;

    /// Forbidden permission bits, required only for file_mode
    /// pattern: ^[0-7]{3,4}$
    Optional<std::string> mask;
};

Result<Status> AuditRsyslogConfig(const RsyslogConfigParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
