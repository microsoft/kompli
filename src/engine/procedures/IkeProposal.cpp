// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AlgorithmList.h>
#include <IkeProposal.h>
#include <cerrno>
#include <parsers/Swanctl.h>

namespace Kompli
{
Result<Status> AuditIkeProposal(const IkeProposalParams& params, IndicatorsTree& indicators, ContextInterface& context)
{
    if (params.scope != "ike" && params.scope != "child")
    {
        return Error("IkeProposal scope must be ike or child", EINVAL);
    }
    const auto comparison = AlgorithmList::Make(params.operation, params.values);
    if (!comparison.HasValue())
    {
        return comparison.Error();
    }

    const auto scope = params.scope == "ike" ? Swanctl::Scope::Ike : Swanctl::Scope::Child;
    const auto evidence = Swanctl::ReadGroups(context, scope);
    if (!evidence.HasValue())
    {
        return evidence.Error();
    }
    const std::string source = scope == Swanctl::Scope::Ike ? "strongSwan swanctl IKE" : "strongSwan swanctl child (ESP/AH)";
    const auto status = evidence->groups.empty() ? Status::NotApplicable : comparison->Check(evidence->groups, source + " key-exchange groups", indicators);
    if (!evidence->gap.empty())
    {
        return indicators.NonCompliant(source + " key-exchange evidence incomplete: " + evidence->gap);
    }
    if (status == Status::NotApplicable)
    {
        return indicators.NotApplicable("No " + source + " configurations found");
    }
    return status;
}
} // namespace Kompli
