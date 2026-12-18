// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <AideSchedule.h>
#include <cerrno>
#include <gtest/gtest.h>

using Kompli::Error;
using Kompli::Result;
using Kompli::Status;
using testing::Return;

class AideScheduleTest : public ::testing::Test
{
protected:
    MockContext context;
    Kompli::IndicatorsTree indicators;

    void SetUp() override
    {
        indicators.Push("AideSchedule");
        for (const auto* path : {"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"})
        {
            context.SetSpecialFilePath(path, context.GetTempdirPath() + "/absent");
        }
    }

    void Check(Status expected)
    {
        const auto result = Kompli::AuditAideSchedule(indicators, context);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
};

TEST_F(AideScheduleTest, OnlyActualCronCommandsCount)
{
    EXPECT_CALL(context, ExecuteCommand("crontab -u root -l"))
        .WillOnce(Return(Result<std::string>("15 * * * * /usr/sbin/aide --check\n")))
        .WillRepeatedly(Return(Result<std::string>("# @daily aide --check\n@hourly echo aide --update\n")));
    EXPECT_CALL(context, GetFileContents("/etc/crontab"))
        .WillOnce(Return(Result<std::string>("@daily root /opt/tools/aide --update\n")))
        .WillOnce(Return(Result<std::string>("10 3 * * * root aide --check-only\n")));
    EXPECT_CALL(context, ExecuteCommand("systemctl list-unit-files --type=timer --no-legend")).WillOnce(Return(Result<std::string>("")));
    Check(Status::Compliant);
    Check(Status::Compliant);
    Check(Status::NonCompliant);
}

TEST_F(AideScheduleTest, MissingSchedulersDoNotProveAJobExists)
{
    EXPECT_CALL(context, ExecuteCommand("crontab -u root -l")).WillOnce(Return(Result<std::string>(Error(127))));
    EXPECT_CALL(context, GetFileContents("/etc/crontab")).WillOnce(Return(Result<std::string>(Error(ENOENT))));
    EXPECT_CALL(context, ExecuteCommand("systemctl list-unit-files --type=timer --no-legend")).WillOnce(Return(Result<std::string>(Error(127))));
    Check(Status::NonCompliant);
}

TEST_F(AideScheduleTest, TimerRequiresEnabledOrActiveStateAndTheActualService)
{
    EXPECT_CALL(context, ExecuteCommand("crontab -u root -l")).WillRepeatedly(Return(Result<std::string>(Error(1))));
    EXPECT_CALL(context, GetFileContents("/etc/crontab")).WillRepeatedly(Return(Result<std::string>(Error(ENOENT))));
    EXPECT_CALL(context, ExecuteCommand("systemctl list-unit-files --type=timer --no-legend"))
        .WillRepeatedly(Return(Result<std::string>("example.timer enabled\n")));
    EXPECT_CALL(context, ExecuteCommand("systemctl show -p UnitFileState -p ActiveState -p Unit example.timer"))
        .WillOnce(Return(Result<std::string>("UnitFileState=disabled\nActiveState=inactive\n")))
        .WillOnce(Return(Result<std::string>("ActiveState=active\nUnit=job.service\n")))
        .WillOnce(Return(Result<std::string>("UnitFileState=enabled\nUnit=job.service\n")))
        .WillOnce(Return(Result<std::string>("ActiveState=active\nUnit=other.service extra\n")));
    EXPECT_CALL(context, ExecuteCommand("systemctl show -p ExecStart --value job.service"))
        .WillOnce(Return(Result<std::string>("{ path=/bin/echo ; argv[]=/bin/echo aide --check ; }\n")))
        .WillOnce(Return(Result<std::string>("{ path=/usr/sbin/aide ; argv[]=/usr/sbin/aide --update ; }\n")));
    Check(Status::NonCompliant);
    Check(Status::NonCompliant);
    Check(Status::Compliant);
    EXPECT_FALSE(Kompli::AuditAideSchedule(indicators, context).HasValue());
}
