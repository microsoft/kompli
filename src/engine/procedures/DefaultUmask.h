// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_DEFAULT_UMASK_H
#define KOMPLI_PROCEDURES_DEFAULT_UMASK_H

#include <Evaluator.h>

namespace Kompli
{
Result<Status> AuditDefaultUmask(IndicatorsTree& indicators, ContextInterface& context);
Result<Status> RemediateDefaultUmask(IndicatorsTree& indicators, ContextInterface& context);

struct UmaskFloorParams
{
    /// Minimum set of denied permission bits
    /// pattern: ^[0-7]{3,4}$
    std::string floor;
};

Result<Status> AuditRootLoginUmask(const UmaskFloorParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> AuditShellInitUmask(const UmaskFloorParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
#endif // KOMPLI_PROCEDURES_DEFAULT_UMASK_H
