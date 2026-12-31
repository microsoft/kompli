// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_SSHD_ALGORITHM_H
#define KOMPLI_PROCEDURES_SSHD_ALGORITHM_H

#include <Evaluator.h>

namespace Kompli
{
struct SshdAlgorithmParams
{
    /// One server algorithm list or key-exchange switch, as printed by sshd -T
    /// pattern: ^(kexalgorithms|gssapikeyexchange|gssapikexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|hostbasedacceptedalgorithms|casignaturealgorithms)$
    std::string option;

    /// pattern: ^(all_in|any_in|none_in)$
    std::string operation;

    /// Comma-separated algorithm identifiers
    std::string values;

    /// Check explicit Match overrides instead of the global setting
    Optional<bool> conditional = false;
};

struct SshHostKeyAlgorithmParams
{
    /// pattern: ^(all_in|any_in|none_in)$
    std::string operation;

    /// Comma-separated public key type identifiers
    std::string values;
};

struct SshdStartupParams
{
    /// Standard systemd service whose startup must agree with the default sshd configuration
    /// pattern: ^(ssh|sshd)\.service$
    std::string unit;
};

Result<Status> AuditSshdAlgorithm(const SshdAlgorithmParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> AuditSshHostKeyAlgorithm(const SshHostKeyAlgorithmParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> AuditSshdStartup(const SshdStartupParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli

#endif // KOMPLI_PROCEDURES_SSHD_ALGORITHM_H
