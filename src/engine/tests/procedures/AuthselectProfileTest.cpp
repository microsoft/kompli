// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <AuthselectProfile.h>
#include <gtest/gtest.h>

TEST(AuthselectProfileTest, RequiresSelectionAndConsistency)
{
    using Kompli::Result;
    using Kompli::Status;
    using testing::Return;
    MockContext context;
    Kompli::IndicatorsTree indicators;
    indicators.Push("AuthselectProfile");
    EXPECT_CALL(context, ExecuteCommand("authselect current"))
        .WillOnce(Return(Result<std::string>(Kompli::Error(127))))
        .WillOnce(Return(Result<std::string>("Profile ID: \nEnabled features:\n")))
        .WillRepeatedly(Return(Result<std::string>("Profile ID: custom/example\nEnabled features:\n")));
    EXPECT_CALL(context, ExecuteCommand("authselect check"))
        .WillOnce(Return(Result<std::string>(Kompli::Error(1))))
        .WillOnce(Return(Result<std::string>("")));
    for (auto expected : {Status::NonCompliant, Status::NonCompliant, Status::NonCompliant, Status::Compliant})
    {
        const auto result = Kompli::AuditAuthselectProfile(indicators, context);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
}
