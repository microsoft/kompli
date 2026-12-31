// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_IKE_PROPOSAL_H
#define KOMPLI_PROCEDURES_IKE_PROPOSAL_H

#include <Evaluator.h>

namespace Kompli
{
struct IkeProposalParams
{
    /// Select strongSwan swanctl IKE or child (ESP/AH) proposals.
    /// pattern: ^(ike|child)$
    std::string scope;

    /// Compare all, any or none of the configured key-exchange groups against values.
    /// pattern: ^(all_in|any_in|none_in)$
    std::string operation;

    /// Comma-separated canonical swanctl group names. Use curve25519, curve448 and none for their aliases.
    std::string values;
};

Result<Status> AuditIkeProposal(const IkeProposalParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli

#endif // KOMPLI_PROCEDURES_IKE_PROPOSAL_H
