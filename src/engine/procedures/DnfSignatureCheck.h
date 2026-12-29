// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include <Evaluator.h>

namespace Kompli
{
struct DnfSignatureCheckParams
{
    /// Which signature setting to verify in the main and enabled repository configurations
    /// pattern: ^(gpgcheck|repo_gpgcheck)$
    std::string setting;
};

Result<Status> AuditDnfSignatureCheck(const DnfSignatureCheckParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
