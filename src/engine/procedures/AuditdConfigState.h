// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_AUDITD_CONFIG_STATE_H
#define KOMPLI_PROCEDURES_AUDITD_CONFIG_STATE_H

#include <Evaluator.h>

namespace Kompli
{
enum class AuditdConfigMode
{
    /// label: continue_on_error
    ContinueOnError,
    /// label: lock_at_boot
    Immutable,
    /// label: compiled_rules_current
    Merged,
    /// label: allow_task_auditing
    SyscallNotSuppressed,
};

struct AuditdConfigStateParams
{
    AuditdConfigMode mode;
};

Result<Status> AuditAuditdConfigState(const AuditdConfigStateParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
#endif // KOMPLI_PROCEDURES_AUDITD_CONFIG_STATE_H
