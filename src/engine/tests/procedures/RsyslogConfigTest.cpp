// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <RsyslogConfig.h>
#include <cerrno>
#include <fstream>
#include <gtest/gtest.h>
#include <sstream>
#include <unistd.h>

using Kompli::Error;
using Kompli::Result;
using Kompli::RsyslogConfigParams;
using Kompli::RsyslogMode;
using Kompli::Status;

class RsyslogConfigTest : public ::testing::Test
{
protected:
    MockContext context;
    Kompli::IndicatorsTree indicators;
    const std::string main = context.GetTempdirPath() + "/main";
    const std::string directory = context.GetTempdirPath() + "/parts";

    void SetUp() override
    {
        indicators.Push("RsyslogConfig");
        context.SetSpecialFilePath("/etc/rsyslog.conf", main);
        context.SetSpecialFilePath("/etc/rsyslog.d", directory);
        ASSERT_EQ(0, mkdir(directory.c_str(), 0700));
        ON_CALL(context, GetFileContents(testing::_)).WillByDefault([](const std::string& path) -> Result<std::string> {
            std::ifstream file(path);
            if (!file)
            {
                return Error(errno);
            }
            std::ostringstream contents;
            contents << file.rdbuf();
            return contents.str();
        });
    }

    void Check(RsyslogMode mode, Status expected)
    {
        RsyslogConfigParams params;
        params.mode = mode;
        if (mode == RsyslogMode::FileMode)
        {
            params.mask = "0037";
        }
        const auto result = Kompli::AuditRsyslogConfig(params, indicators, context);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
};

TEST_F(RsyslogConfigTest, CreationModeFollowsOrderedIncludesAndVisitsCanonicalFilesOnce)
{
    Check(RsyslogMode::FileMode, Status::NonCompliant);
    std::ofstream(main) << "$FileCreateMode 0600\n$IncludeConfig extra/*.inc\n";
    std::ofstream(directory + "/10-first.conf") << "$FileCreateMode 0644\n";
    std::ofstream(directory + "/90-last.conf") << "action(type=\"omfile\" fileCreateMode=\"0640\")\n";
    const auto extra = context.GetTempdirPath() + "/extra";
    ASSERT_EQ(0, mkdir(extra.c_str(), 0700));
    Check(RsyslogMode::FileMode, Status::Compliant);
    std::ofstream(extra + "/sample.inc") << "include(file=\"../main\")\n$FileCreateMode 0644\n";
    Check(RsyslogMode::FileMode, Status::NonCompliant);
    ASSERT_EQ(0, symlink(main.c_str(), (extra + "/z.inc").c_str()));
    std::ofstream(extra + "/sample.inc") << "fileCreateMode = 0600\n";
    Check(RsyslogMode::FileMode, Status::Compliant);
}

TEST_F(RsyslogConfigTest, ReceiversCoverLegacyAndModernFormsOutsideTheDefaultDirectory)
{
    const auto extra = context.GetTempdirPath() + "/additional";
    ASSERT_EQ(0, mkdir(extra.c_str(), 0700));
    std::ofstream(main) << "include(file=\"" << extra << "\")\n";
    std::ofstream(extra + "/custom") << "# input(type=\"imtcp\")\nmodule(load=\"imuxsock\")\n";
    Check(RsyslogMode::NoReceivers, Status::Compliant);
    for (const auto* directive : {"$ModLoad imudp", "$InputTCPServerRun 1514", "module(load=\"imptcp\")", "input(\n type=\"imrelp\" port=\"2050\")"})
    {
        std::ofstream(extra + "/custom") << directive << '\n';
        Check(RsyslogMode::NoReceivers, Status::NonCompliant);
    }
}

TEST_F(RsyslogConfigTest, ModeBoundaryAndLaterOverridesWorkInBothDirections)
{
    std::ofstream(main) << "$FileCreateMode 0640\n$IncludeConfig later.inc\n";
    const auto overrideFile = context.GetTempdirPath() + "/later.inc";
    for (const auto& entry : std::vector<std::pair<std::string, Status>>{
             {"0640", Status::Compliant}, {"0641", Status::NonCompliant}, {"0644", Status::NonCompliant}, {"0600", Status::Compliant}})
    {
        std::ofstream(overrideFile) << "action(type=\"omfile\" fileCreateMode=\"" << entry.first << "\")\n";
        Check(RsyslogMode::FileMode, entry.second);
    }
    std::ofstream(main) << "$FileCreateMode 0644\n$IncludeConfig later.inc\n";
    Check(RsyslogMode::FileMode, Status::Compliant);
}

TEST_F(RsyslogConfigTest, EachModernActionRequiresItsOwnValidEffectiveSettings)
{
    const std::string first = "action(type=\"omfwd\" StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/certvalid\")\n";
    const std::string second = "action(type=\"omfwd\" ";
    for (const auto* missing : {"StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\"", "StreamDriver=\"ossl\" StreamDriverAuthMode=\"x509/name\"",
             "StreamDriver=\"ossl\" StreamDriverMode=\"1\""})
    {
        std::ofstream(main) << first << second << missing << ")\n";
        Check(RsyslogMode::ForwardTls, Status::NonCompliant);
    }
    const std::string inherited = "$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1\n$ActionSendStreamDriverAuthMode x509/fingerprint\n";
    for (const auto* invalid : {"StreamDriver=\"plain\"", "StreamDriverMode=\"0\"", "StreamDriverAuthMode=\"unknown\""})
    {
        std::ofstream(main) << inherited << first << second << invalid << ")\n";
        Check(RsyslogMode::ForwardTls, Status::NonCompliant);
    }
    std::ofstream(main) << inherited << second << ")\n" << second << "StreamDriverAuthMode=\"anon\")\n";
    Check(RsyslogMode::ForwardTls, Status::Compliant);
    std::ofstream(main) << first << "*.* @@other.example\n";
    Check(RsyslogMode::ForwardTls, Status::NonCompliant);
}

TEST_F(RsyslogConfigTest, EveryForwardMustUseTlsAndModernActionsNeedAuthentication)
{
    const std::string defaults = "global(DefaultNetstreamDriver=\"ossl\")\n$ActionSendStreamDriverMode 1\n";
    const std::string action = "action(\n type=\"omfwd\" target=\"relay.example\" \n";
    std::ofstream(main) << "input(type=\"imtcp\")\n# *.* @disabled.example\n";
    Check(RsyslogMode::ForwardTls, Status::Compliant);
    std::ofstream(main) << "*.* @unprotected.example\n";
    Check(RsyslogMode::ForwardTls, Status::NonCompliant);
    std::ofstream(main) << defaults << "*.* @@relay.example\n";
    Check(RsyslogMode::ForwardTls, Status::Compliant);
    std::ofstream(main) << defaults << action << ")\n";
    Check(RsyslogMode::ForwardTls, Status::NonCompliant);
    std::ofstream(main) << defaults << action << "StreamDriverAuthMode=\"x509/name\")\n";
    Check(RsyslogMode::ForwardTls, Status::Compliant);
    std::ofstream(main, std::ios::app) << action << "StreamDriverMode=\"0\" StreamDriverAuthMode=\"anon\")\n";
    Check(RsyslogMode::ForwardTls, Status::NonCompliant);
}

TEST_F(RsyslogConfigTest, IncompleteSearchAndInvalidOperandsReturnErrors)
{
    RsyslogConfigParams params;
    params.mode = RsyslogMode::ForwardTls;
    std::ofstream(main) << "action(type=\"omfwd\"\n";
    EXPECT_FALSE(Kompli::AuditRsyslogConfig(params, indicators, context).HasValue());
    std::ofstream(main) << "$IncludeConfig missing.conf\n";
    EXPECT_FALSE(Kompli::AuditRsyslogConfig(params, indicators, context).HasValue());
    EXPECT_CALL(context, GetFileContents(testing::_)).Times(0);
    params.mask = "0077";
    EXPECT_FALSE(Kompli::AuditRsyslogConfig(params, indicators, context).HasValue());
    params.mode = RsyslogMode::FileMode;
    params.mask = "0022junk";
    EXPECT_FALSE(Kompli::AuditRsyslogConfig(params, indicators, context).HasValue());
}
