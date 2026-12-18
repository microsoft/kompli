// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <AuditdConfigState.h>
#include <JsonWrapper.h>
#include <cerrno>
#include <fstream>
#include <gtest/gtest.h>

using Kompli::AuditdConfigMode;
using Kompli::Error;
using Kompli::Result;
using Kompli::Status;
using testing::Return;

class AuditdConfigStateTest : public ::testing::Test
{
protected:
    MockContext context;
    Kompli::IndicatorsTree indicators;
    const std::string directory = context.GetTempdirPath();

    void SetUp() override
    {
        context.SetSpecialFilePath("/etc/audit/rules.d", directory);
        indicators.Push("AuditdConfigState");
    }

    void Check(AuditdConfigMode mode, Status expected)
    {
        auto result = Kompli::AuditAuditdConfigState({mode}, indicators, context);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
};

TEST_F(AuditdConfigStateTest, SerializedModeSelectsOnlyTheRequestedDirective)
{
    std::ofstream(directory + "/policy.rules") << "-c\n";
    EXPECT_CALL(context, ExecuteCommand(testing::_)).Times(0);
    Kompli::DebugFormatter formatter;
    Kompli::ParameterMap parameters;
    for (const auto& item : std::vector<std::pair<std::string, Status>>{{"continue_on_error", Status::Compliant}, {"lock_at_boot", Status::NonCompliant}})
    {
        const auto value = Kompli::JsonWrapper::FromString("{\"AuditdConfigState\":{\"mode\":\"" + item.first + "\"}}");
        ASSERT_TRUE(value.HasValue());
        Kompli::Evaluator evaluator("test", json_value_get_object(value->get()), parameters, context);
        const auto result = evaluator.ExecuteAudit(formatter);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(item.second, result->status);
    }
}

TEST_F(AuditdConfigStateTest, PersistentDirectivesIgnoreCommentsAndLiveState)
{
    EXPECT_CALL(context, ExecuteCommand(testing::_)).Times(0);
    std::ofstream(directory + "/unrelated") << "-e 2\n-c\n";
    std::ofstream(directory + "/one.rules") << "# -c\n-e 20\n-cancel\n";
    Check(AuditdConfigMode::ContinueOnError, Status::NonCompliant);
    Check(AuditdConfigMode::Immutable, Status::NonCompliant);
    std::ofstream(directory + "/two.rules") << " -c # continue\n-e\t2\n";
    Check(AuditdConfigMode::ContinueOnError, Status::Compliant);
    Check(AuditdConfigMode::Immutable, Status::Compliant);
}

TEST_F(AuditdConfigStateTest, MergeIsReadOnlyAndRequiresPositiveEvidence)
{
    EXPECT_CALL(context, ExecuteCommand("augenrules --check"))
        .WillOnce(Return(Result<std::string>("augenrules: No change\n")))
        .WillOnce(Return(Result<std::string>("Rules have changed\n")))
        .WillOnce(Return(Result<std::string>(Error(127))))
        .WillOnce(Return(Result<std::string>(Error(EIO))));
    Check(AuditdConfigMode::Merged, Status::Compliant);
    Check(AuditdConfigMode::Merged, Status::NonCompliant);
    Check(AuditdConfigMode::Merged, Status::NonCompliant);
    const auto error = Kompli::AuditAuditdConfigState({AuditdConfigMode::Merged}, indicators, context);
    ASSERT_FALSE(error.HasValue());
    EXPECT_EQ(EIO, error.Error().code);
}

TEST_F(AuditdConfigStateTest, TaskFiltersAndFailedLiveQueriesCannotPass)
{
    const auto mode = AuditdConfigMode::SyscallNotSuppressed;
    for (auto rule : {"-a task,never", "-Anever,task", "-atask,never", " -A never,task -F uid=12"})
    {
        std::ofstream(directory + "/tasks.rules") << rule << '\n';
        Check(mode, Status::NonCompliant);
    }
    std::ofstream(directory + "/tasks.rules") << "# -a never,task\n-a never,exit\n";
    EXPECT_CALL(context, ExecuteCommand("auditctl -l"))
        .WillOnce(Return(Result<std::string>("-a never,task\n")))
        .WillOnce(Return(Result<std::string>("Error: not permitted\n")))
        .WillOnce(Return(Result<std::string>(Error(1))))
        .WillOnce(Return(Result<std::string>("No rules\n")));
    Check(mode, Status::NonCompliant);
    Check(mode, Status::NonCompliant);
    Check(mode, Status::NonCompliant);
    Check(mode, Status::Compliant);
}
