// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_AUTHSELECT_PROFILE_H
#define KOMPLI_PROCEDURES_AUTHSELECT_PROFILE_H

#include <Evaluator.h>

namespace Kompli
{
Result<Status> AuditAuthselectProfile(IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
#endif // KOMPLI_PROCEDURES_AUTHSELECT_PROFILE_H
