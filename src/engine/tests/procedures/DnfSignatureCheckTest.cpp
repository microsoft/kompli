// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <DnfSignatureCheck.h>
#include <fstream>
#include <gtest/gtest.h>

using Kompli::Error;
using Kompli::Result;
using Kompli::Status;
using testing::Return;

class DnfSignatureCheckTest : public ::testing::Test
{
protected:
    MockContext context;
    Kompli::IndicatorsTree indicators;

    void SetUp() override
    {
        indicators.Push("DnfSignatureCheck");
    }

    void Check(const std::string& key, Status expected)
    {
        const auto result = Kompli::AuditDnfSignatureCheck({key}, indicators, context);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
};

TEST_F(DnfSignatureCheckTest, NewNameWinsInMainAndEveryEnabledRepository)
{
    const std::string modern = "pkg_gpgcheck = True\ngpgcheck = False\nrepo_gpgcheck = True\n";
    const std::string first = "==== \"one\" repository configuration: ====\nenabled = 1\n";
    const std::string second = "==== \"two\" repository configuration: ====\n";
    EXPECT_CALL(context, ExecuteCommand("dnf5 --dump-main-config"))
        .WillOnce(Return(Result<std::string>("gpgcheck = 1\npkg_gpgcheck = 0")))
        .WillRepeatedly(Return(Result<std::string>(modern)));
    EXPECT_CALL(context, ExecuteCommand("dnf5 --dump-repo-config='*'"))
        .WillOnce(Return(Result<std::string>(first + modern + second + "enabled = no\npkg_gpgcheck = 0")))
        .WillOnce(Return(Result<std::string>(first + modern + second + "gpgcheck = 1\npkg_gpgcheck = off")))
        .WillOnce(Return(Result<std::string>(first + modern + second + "repo_gpgcheck = false")))
        .WillOnce(Return(Result<std::string>("")))
        .WillOnce(Return(Result<std::string>(Error(1))));
    Check("gpgcheck", Status::NonCompliant);
    Check("gpgcheck", Status::Compliant);
    Check("gpgcheck", Status::NonCompliant);
    Check("repo_gpgcheck", Status::NonCompliant);
    Check("repo_gpgcheck", Status::Compliant);
    Check("repo_gpgcheck", Status::NonCompliant);
}

TEST_F(DnfSignatureCheckTest, LegacyFallbackHonorsCustomDirectoriesAndPerSectionEnablement)
{
    const auto path = context.GetTempdirPath() + "/settings.repo";
    std::ofstream(path) << "[custom]\n";
    context.SetSpecialFilePath("/example/repos", context.GetTempdirPath());
    EXPECT_CALL(context, ExecuteCommand("dnf5 --dump-main-config")).WillRepeatedly(Return(Result<std::string>(Error(127))));
    EXPECT_CALL(context, ExecuteCommand("dnf config-manager --dump")).WillRepeatedly(Return(Result<std::string>(Error(1))));
    EXPECT_CALL(context, GetFileContents("/etc/dnf/dnf.conf"))
        .WillRepeatedly(Return(Result<std::string>("[main]\ngpgcheck=yes\nreposdir = /example/repos\n")));
    EXPECT_CALL(context, GetFileContents(path))
        .WillOnce(Return(Result<std::string>("[testing]\ngpgcheck=off\nenabled=0\n[other]\nenabled=yes\n")))
        .WillOnce(Return(Result<std::string>("[testing]\nenabled=0\n[other]\ngpgcheck=off\n")))
        .WillOnce(Return(Result<std::string>(Error(EACCES))));
    Check("gpgcheck", Status::Compliant);
    Check("gpgcheck", Status::NonCompliant);
    EXPECT_FALSE(Kompli::AuditDnfSignatureCheck({"gpgcheck"}, indicators, context).HasValue());
    EXPECT_FALSE(Kompli::AuditDnfSignatureCheck({"other"}, indicators, context).HasValue());
}
