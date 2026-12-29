// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_SYSTEMD_UNIT_STATE_H
#define KOMPLI_PROCEDURES_SYSTEMD_UNIT_STATE_H

#include <Evaluator.h>
#include <Pattern.h>

namespace Kompli
{
struct SystemdUnitStateParams
{
    /// Name of the systemd unit
    std::string unitName;

    /// value of systemd ActiveState of unitName to match
    Optional<Pattern> activeState;

    /// value of systemd SubState of unitName to match
    Optional<Pattern> subState;

    /// value of systemd LoadState of unitName to match
    Optional<Pattern> loadState;

    /// value of systemd UnitFileState of unitName to match
    Optional<Pattern> unitFileState;

    /// value of systemd property Unit, used in systemd.timer, name of unit to run when timer elapses
    Optional<Pattern> unit;

    /// Match an effective ExecStart executable path, without returning its arguments
    Optional<Pattern> execStart;
};

Result<Status> AuditSystemdUnitState(const SystemdUnitStateParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli
#endif // KOMPLI_PROCEDURES_SYSTEMD_UNIT_STATE_H
