// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#ifndef KOMPLI_PROCEDURES_REVIEW_EVIDENCE_H
#define KOMPLI_PROCEDURES_REVIEW_EVIDENCE_H

#include <Evaluator.h>
#include <Pattern.h>

namespace Kompli
{
struct ReviewFieldParams
{
    /// Name of the attested field for diagnostics
    std::string name;

    /// Field supplied by the reviewer
    std::string value;

    /// Pattern the entire field must match
    Pattern pattern;
};

struct ReviewExpiryParams
{
    /// Last valid UTC date (YYYY-MM-DD), empty if no review was supplied
    std::string date;
};

Result<Status> AuditReviewField(const ReviewFieldParams& params, IndicatorsTree& indicators, ContextInterface& context);
Result<Status> AuditReviewExpiry(const ReviewExpiryParams& params, IndicatorsTree& indicators, ContextInterface& context);
} // namespace Kompli

#endif // KOMPLI_PROCEDURES_REVIEW_EVIDENCE_H
