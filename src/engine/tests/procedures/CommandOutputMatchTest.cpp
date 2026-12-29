// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <CommandOutputMatch.h>
#include <gtest/gtest.h>
#include <string>
#include <vector>

using Kompli::AuditCommandOutputMatch;
using Kompli::CommandOutputMatchParams;
using Kompli::Error;
using Kompli::IndicatorsTree;
using Kompli::RegexType;
using Kompli::Result;
using Kompli::Status;
using ::testing::Return;

class ExecuteCommandGrepTest : public ::testing::Test
{
protected:
    MockContext mContext;
    IndicatorsTree indicators;

    void SetUp() override
    {
        indicators.Push("ExecuteCommandGrep");
    }
};

TEST_F(ExecuteCommandGrepTest, AuditInvalidCommand)
{
    CommandOutputMatchParams params;
    params.command = "invalid command";
    params.pattern = "test";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    ASSERT_EQ(result.Error().message, "Command invalid command is not allowed");
}

TEST_F(ExecuteCommandGrepTest, AccountStatusUsesOnlyTheExactProbe)
{
    CommandOutputMatchParams params;
    params.command = "passwd -S root";
    params.pattern = R"(^root\s+(L|LK|PS|P)(\s|$))";
    for (const std::string status : {"L", "LK", "PS", "P", "NP", "Locked", "unknown"})
    {
        EXPECT_CALL(mContext, ExecuteCommand("passwd -S root")).WillOnce(Return(Result<std::string>("root " + status + " 10/12/2025\n")));
        const auto result = AuditCommandOutputMatch(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(status == "NP" || status == "Locked" || status == "unknown" ? Status::NonCompliant : Status::Compliant, result.Value());
    }
    EXPECT_CALL(mContext, ExecuteCommand(testing::_)).Times(0);
    params.awk = "ignored";
    EXPECT_FALSE(AuditCommandOutputMatch(params, indicators, mContext).HasValue());
    params.command = "passwd -S other";
    EXPECT_FALSE(AuditCommandOutputMatch(params, indicators, mContext).HasValue());
}

TEST_F(ExecuteCommandGrepTest, AbsenceRequiresSuccessfulInspectionOfEveryBootEntry)
{
    CommandOutputMatchParams params;
    params.command = "grubby --info=ALL";
    params.noneMatches = true;
    params.pattern = "^args=.*test.flag";
    EXPECT_CALL(mContext, ExecuteCommand("grubby --info=ALL"))
        .WillOnce(Return(Result<std::string>("args=quiet\nother=test.flag\n")))
        .WillOnce(Return(Result<std::string>("args=quiet\nargs=debug test.flag=1\n")))
        .WillOnce(Return(Result<std::string>(Error(127))));
    for (auto expected : {Status::Compliant, Status::NonCompliant, Status::NonCompliant})
    {
        auto result = AuditCommandOutputMatch(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
    params.command = "grubby --info=0";
    EXPECT_FALSE(AuditCommandOutputMatch(params, indicators, mContext).HasValue());
}

TEST_F(ExecuteCommandGrepTest, StatusQueriesRejectVariantsAndMissingEvidence)
{
    for (const std::string command : {"firewall-cmd --get-log-denied", "update-crypto-policies --show"})
    {
        CommandOutputMatchParams params;
        params.command = command;
        params.pattern = "^example$";
        EXPECT_CALL(mContext, ExecuteCommand(command))
            .WillOnce(Return(Result<std::string>("example\n")))
            .WillOnce(Return(Result<std::string>("other\n")))
            .WillOnce(Return(Result<std::string>(Error(127))));
        for (auto expected : {Status::Compliant, Status::NonCompliant, Status::NonCompliant})
        {
            const auto result = AuditCommandOutputMatch(params, indicators, mContext);
            ASSERT_TRUE(result.HasValue());
            EXPECT_EQ(expected, result.Value());
        }
        params.command += " --extra";
        EXPECT_FALSE(AuditCommandOutputMatch(params, indicators, mContext).HasValue());
    }
}

TEST_F(ExecuteCommandGrepTest, ProcessDomainObservationsIgnoreCommandTextAndNeverExposeIt)
{
    EXPECT_CALL(mContext, ExecuteCommand("ps -eZ"))
        .WillOnce(Return(Result<std::string>("system_u:role:example_t:s0 12 private-command\n")))
        .WillOnce(Return(Result<std::string>("system_u:role:not_example_t:s0 14 example_t\n")))
        .WillOnce(Return(Result<std::string>(Error(127))));
    for (const auto* expected : {"Warning: 1", "0 processes", "Warning: process"})
    {
        const auto result = Kompli::AuditProcessDomainReport({"example_t"}, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(Status::Compliant, result.Value());
        const auto& message = indicators.Back().indicators.back().message;
        EXPECT_EQ(0U, message.find(expected));
        EXPECT_EQ(std::string::npos, message.find("private-command"));
    }
}

TEST_F(ExecuteCommandGrepTest, AuditCommandFails)
{
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr("iptables -L -n"))).WillOnce(Return(Result<std::string>(Error("Command execution failed", -1))));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.pattern = "test";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(ExecuteCommandGrepTest, AuditCommandMatches)
{
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr("iptables -L -n"))).WillOnce(Return(Result<std::string>("test output")));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.pattern = "test";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditDmsetupTableCommand)
{
    EXPECT_CALL(mContext, ExecuteCommand("dmsetup table | grep -P -- \"crypt\" || (echo -n 'No match found'; exit 1)"))
        .WillOnce(Return(Result<std::string>("crypt output")));

    CommandOutputMatchParams params;
    params.command = "dmsetup table";
    params.pattern = "crypt";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditExtendedRegex)
{
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr("iptables -L -n"))).WillOnce(Return(Result<std::string>("test output")));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.pattern = "test";
    params.type = RegexType::Extended;

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditWithAwkTransformation)
{
    EXPECT_CALL(mContext,
        ExecuteCommand(::testing::HasSubstr("iptables -L -n | awk -S \"{print \\$1}\"  | grep -P -- \"test\" || (echo -n 'No match found'; exit 1)")))
        .WillOnce(Return(Result<std::string>("test output")));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.awk = "{print $1}";
    params.pattern = "test";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditWithAwkAndExtendedRegex)
{
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(
                              "iptables -L -n | awk -S \"{print \\$2}\"  | grep -E -- \"test.*pattern\" || (echo -n 'No match found'; exit 1)")))
        .WillOnce(Return(Result<std::string>("test matched pattern")));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.awk = "{print $2}";
    params.pattern = "test.*pattern";
    params.type = RegexType::Extended;

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditWithAwkSpecialCharactersEscaping)
{
    // Test that special characters in awk command are properly escaped
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(
                              "iptables -L -n | awk -S \"/^Chain/ {print \\$2}\"  | grep -P -- \"INPUT\" || (echo -n 'No match found'; exit 1)")))
        .WillOnce(Return(Result<std::string>("INPUT")));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.awk = "/^Chain/ {print $2}";
    params.pattern = "INPUT";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditWithAwkComplexTransformation)
{
    EXPECT_CALL(mContext,
        ExecuteCommand(::testing::HasSubstr("uname | awk -S \"BEGIN{FS=\\\"\\\\n\\\"} {gsub(/\\\\s+/, \\\"\\\", \\$1); print \\$1}\"  | "
                                            "grep -P -- \"Linux\" || (echo -n 'No match found'; exit 1)")))
        .WillOnce(Return(Result<std::string>("Linux")));

    CommandOutputMatchParams params;
    params.command = "uname";
    params.awk = "BEGIN{FS=\"\\n\"} {gsub(/\\s+/, \"\", $1); print $1}";
    params.pattern = "Linux";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditWithEmptyAwkParameter)
{
    // Test that empty awk parameter is handled correctly (should not add awk to pipeline)
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr("iptables -L -n | grep -P -- \"test\" || (echo -n 'No match found'; exit 1)")))
        .WillOnce(Return(Result<std::string>("test output")));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.awk = "";
    params.pattern = "test";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(ExecuteCommandGrepTest, AuditWithAwkFailsAtGrep)
{
    // Test that when awk transforms output and grep doesn't match, it returns NonCompliant
    EXPECT_CALL(mContext, ExecuteCommand(::testing::HasSubstr(
                              "iptables -L -n | awk -S \"{print \\$3}\"  | grep -P -- \"nonexistent\" || (echo -n 'No match found'; exit 1)")))
        .WillOnce(Return(Result<std::string>(Error("Command execution failed", 1))));

    CommandOutputMatchParams params;
    params.command = "iptables -L -n";
    params.awk = "{print $3}";
    params.pattern = "nonexistent";

    auto result = AuditCommandOutputMatch(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}
