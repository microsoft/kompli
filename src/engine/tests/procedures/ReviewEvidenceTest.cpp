// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <MockContext.h>
#include <ReviewEvidence.h>
#include <ctime>

using namespace Kompli;

TEST(ReviewEvidenceTest, ExpiryIsInclusiveAndRejectsMissingInvalidOrPastDates)
{
    MockContext context;
    IndicatorsTree indicators;
    indicators.Push("ReviewExpiry");
    for (const char* value : {"", "2000-01-01", "2099-02-29", "2099-13-01", "2099-01-31x", "2099-1-1"})
    {
        const auto result = AuditReviewExpiry({value}, indicators, context);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(Status::NonCompliant, result.Value()) << value;
    }
    const auto now = time(nullptr);
    struct tm utc = {};
    ASSERT_NE(nullptr, gmtime_r(&now, &utc));
    char today[11] = {};
    ASSERT_EQ(10U, strftime(today, sizeof(today), "%Y-%m-%d", &utc));
    const auto current = AuditReviewExpiry({today}, indicators, context);
    ASSERT_TRUE(current.HasValue());
    EXPECT_EQ(Status::Compliant, current.Value());
}
