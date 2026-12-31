// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <AlgorithmList.h>
#include <gtest/gtest.h>

using namespace Kompli;

TEST(AlgorithmListTest, ComparesWholeIdentifiersAndDoesNotHideFallbacks)
{
    IndicatorsTree indicators;
    indicators.Push("List");
    const auto exclude = AlgorithmList::Make("none_in", "DSA");
    const auto only = AlgorithmList::Make("all_in", "P-384,ML-DSA");
    const auto available = AlgorithmList::Make("any_in", "ML-DSA");
    ASSERT_TRUE(exclude && only && available);
    EXPECT_EQ(Status::Compliant, exclude->Check({"ECDSA", "ML-DSA", "SLH-DSA"}, "sign", indicators));
    EXPECT_EQ(Status::NonCompliant, exclude->Check({"ECDSA", "dsa"}, "sign", indicators));
    EXPECT_EQ(Status::Compliant, only->Check({"ml-dsa", "P-384"}, "sign", indicators));
    EXPECT_EQ(Status::NonCompliant, only->Check({"ML-DSA", "P-256"}, "sign", indicators));
    EXPECT_EQ(Status::Compliant, available->Check({"ML-DSA", "P-256"}, "sign", indicators));
    EXPECT_EQ(Status::NonCompliant, available->Check({"SLH-DSA"}, "sign", indicators));
}

TEST(AlgorithmListTest, RejectsInvalidPoliciesAndIncompleteEvidence)
{
    IndicatorsTree indicators;
    indicators.Push("List");
    for (const char* values : {"", ",DSA", "DSA,", "P-256,,DSA", "DSA.*", "a b"})
        EXPECT_FALSE(AlgorithmList::Make("all_in", values).HasValue());
    EXPECT_FALSE(AlgorithmList::Make("unknown", "DSA").HasValue());
    for (const char* operation : {"none_in", "all_in", "any_in"})
    {
        const auto policy = AlgorithmList::Make(operation, "P-384");
        ASSERT_TRUE(policy.HasValue());
        EXPECT_EQ(Status::NonCompliant, policy->Check({}, "test", indicators));
        EXPECT_EQ(Status::NonCompliant, policy->Check({"P-384", ""}, "test", indicators));
        EXPECT_EQ(Status::NonCompliant, policy->Check({"unknown"}, "test", indicators));
        EXPECT_EQ(Status::NonCompliant, policy->Check({"P-384", "DEFAULT"}, "test", indicators));
    }
}
