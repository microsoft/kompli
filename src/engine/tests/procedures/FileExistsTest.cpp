// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <FileExists.h>
#include <MockContext.h>
#include <fstream>
#include <gtest/gtest.h>
#include <unistd.h>

using Kompli::AuditFileExists;
using Kompli::Error;
using Kompli::FileExistsParams;
using Kompli::IndicatorsTree;
using Kompli::Result;
using Kompli::Status;

class EnsureFileExistsTest : public ::testing::Test
{
protected:
    std::string mFilename;
    MockContext mContext;
    IndicatorsTree mIndicators;

    void SetUp() override
    {
        mIndicators.Push("EnsureFileExistsTest");
        mFilename = mContext.MakeTempfile("");
    }
};

TEST_F(EnsureFileExistsTest, Exists)
{
    std::ofstream file(mFilename);
    FileExistsParams params;
    params.filename = mFilename;
    auto result = AuditFileExists(params, mIndicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(EnsureFileExistsTest, RegularFilePolicyDistinguishesDirectoriesAndLinks)
{
    FileExistsParams params;
    params.filename = mFilename + ".link";
    ASSERT_EQ(0, symlink(mFilename.c_str(), params.filename.c_str()));
    auto check = [&](Status expected) {
        const auto result = AuditFileExists(params, mIndicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    };
    check(Status::Compliant);
    params.fileType = Kompli::FileExistsType::RegularNoFollow;
    check(Status::NonCompliant);
    params.fileType = Kompli::FileExistsType::Regular;
    check(Status::Compliant);
    ASSERT_EQ(0, unlink(mFilename.c_str()));
    check(Status::NonCompliant);
    ASSERT_EQ(0, mkfifo(mFilename.c_str(), 0600));
    check(Status::NonCompliant);
    params.filename = mFilename + "/child";
    const auto error = AuditFileExists(params, mIndicators, mContext);
    ASSERT_FALSE(error.HasValue());
    EXPECT_EQ(ENOTDIR, error.Error().code);
    params.filename = mContext.GetTempdirPath();
    check(Status::NonCompliant);
}

TEST_F(EnsureFileExistsTest, DoesNotExist)
{
    FileExistsParams params;
    params.filename = mFilename;
    auto result = AuditFileExists(params, mIndicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}
