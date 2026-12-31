// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <ReviewEvidence.h>
#include <cerrno>
#include <ctime>
#include <regex>

namespace Kompli
{
Result<Status> AuditReviewField(const ReviewFieldParams& params, IndicatorsTree& indicators, ContextInterface&)
{
    if (params.name.empty() || params.pattern.GetPattern().empty())
        return Error("A review field name and pattern are required", EINVAL);
    if (params.value.empty() || !std::regex_match(params.value, params.pattern.GetRegex()))
        return indicators.NonCompliant("Owner review: " + params.name + " is missing or does not meet the requirement");
    return indicators.Compliant("Owner-attested " + params.name + " meets the requirement");
}

Result<Status> AuditReviewExpiry(const ReviewExpiryParams& params, IndicatorsTree& indicators, ContextInterface&)
{
    if (params.date.empty())
        return indicators.NonCompliant("Owner review has no expiry date");

    struct tm expiry = {};
    const auto* end = strptime(params.date.c_str(), "%Y-%m-%d", &expiry);
    char normalized[11] = {};
    // Round-trip to reject dates such as February 30 that strptime accepts.
    if (!end || *end != '\0' || timegm(&expiry) == -1 || !strftime(normalized, sizeof(normalized), "%Y-%m-%d", &expiry) || params.date != normalized)
        return indicators.NonCompliant("Owner review expiry is not a valid YYYY-MM-DD date");

    const auto now = time(nullptr);
    struct tm utc = {};
    char today[11] = {};
    if (now == -1 || !gmtime_r(&now, &utc) || !strftime(today, sizeof(today), "%Y-%m-%d", &utc))
        return Error("Cannot determine the UTC date for review expiry", EIO);
    if (params.date < today)
        return indicators.NonCompliant("Owner review expired on " + params.date);
    return indicators.Compliant("Owner review valid through " + params.date + " UTC");
}
} // namespace Kompli
