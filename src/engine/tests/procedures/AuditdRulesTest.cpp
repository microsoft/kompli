// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <AuditdRules.h>
#include <cerrno>
#include <fstream>
#include <gtest/gtest.h>
#include <map>
#include <parsers/LoginDefs.h>
#include <string>
#include <unistd.h>
#include <vector>

using Kompli::AuditAuditdRules;
using Kompli::AuditdRulesParams;
using Kompli::Error;
using Kompli::IndicatorsTree;
using Kompli::Result;
using Kompli::Status;
using ::testing::Return;

class AuditdRulesCheckTest : public ::testing::Test
{
protected:
    MockContext mContext;
    IndicatorsTree indicators;

    void SetUp() override
    {
        indicators.Push("AuditdRulesCheck");
        // Default UID_MIN for tests
        EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillRepeatedly(Return(Result<std::string>(std::string("UID_MIN 1000\n"))));
    }

    std::string MakeTempDir()
    {
        const std::string directory = mContext.GetTempdirPath() + "/audit-rules-" + std::to_string(++mTempdirCount);
        return (mkdir(directory.c_str(), 0700) == 0) ? directory : std::string();
    }

    static void WriteFile(const std::string& path, const std::string& content)
    {
        std::ofstream ofs(path);
        ofs << content;
        ofs.close();
    }

    std::size_t mTempdirCount{0};
};

TEST_F(AuditdRulesCheckTest, InvalidSearchRegexReturnsErrorBeforeInspectingRules)
{
    AuditdRulesParams params;
    params.searchItem = "(";
    EXPECT_CALL(mContext, ExecuteCommand(::testing::_)).Times(0);

    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EINVAL, result.Error().code);
    EXPECT_NE(std::string::npos, result.Error().message.find("Invalid searchItem regex"));
}

TEST_F(AuditdRulesCheckTest, CombinedSourcesRequireCompleteOptionsForEachSystemCall)
{
    const auto dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    WriteFile(dir + "/example.rules", "-a always,exit -F arch=b64 -S read -S write -F success=1\n");
    AuditdRulesParams params;
    params.configurationVersion = "5";
    params.searchItem = "-S read,write,close";
    params.excludeOption = "-F arch=b32";
    params.requiredOptions.items = {"-F arch=b64", "-F success=1"};
    EXPECT_CALL(mContext, ExecuteCommand("uname -m")).WillRepeatedly(Return(Result<std::string>("aarch64\n")));
    EXPECT_CALL(mContext, ExecuteCommand("ausyscall b64 chmod")).WillRepeatedly(Return(Result<std::string>(Error("not installed", 127))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l"))
        .WillOnce(Return(Result<std::string>("-a always,exit -S close_range -F success=1 -F arch=b64\n-S close -F arch=b64\n-S close -F success=1\n")))
        .WillOnce(Return(Result<std::string>("-a always,exit -F success=1 -S sync,close -F arch=b64\n")));
    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::NonCompliant, result.Value());
    result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
}

TEST_F(AuditdRulesCheckTest, CombinedSourcesConstrainWatchPathAndPermissions)
{
    const auto dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    mContext.SetSpecialFilePath("/srv/reports", dir);
    AuditdRulesParams params;
    params.configurationVersion = "5";
    params.searchItem = "-w /srv/reports";
    params.requiredOptions.items = {"-p rw"};
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).Times(2).WillRepeatedly(Return(Result<std::string>("No rules\n")));
    WriteFile(dir + "/sample.rules", "-w /srv/reports.old -p rw\n-w /srv/reports -p r\n-w /srv/reports -p w\n");
    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::NonCompliant, result.Value());
    WriteFile(dir + "/sample.rules", "-a always,exit -F dir=/srv/reports/ -F perm=wrx\n");
    result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
    mContext.SetSpecialFilePath("/srv/reports", dir + "/absent");
    result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
}

TEST_F(AuditdRulesCheckTest, CombinedSourcesUseVendorUidMinimumAndRespectExclusions)
{
    const auto dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillRepeatedly(Return(Result<std::string>(Error(ENOENT))));
    EXPECT_CALL(mContext, GetFileContents("/usr/etc/login.defs")).WillRepeatedly(Return(Result<std::string>("UID_MIN 2110\n")));
    EXPECT_CALL(mContext, ExecuteCommand("uname -m")).WillRepeatedly(Return(Result<std::string>("arm64\n")));
    EXPECT_CALL(mContext, ExecuteCommand("ausyscall b64 chmod")).WillRepeatedly(Return(Result<std::string>(Error(127))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l"))
        .WillOnce(Return(Result<std::string>("-a always,exit -F arch=b64 -F success=0 -S link -F auid>=2110\n")))
        .WillOnce(Return(Result<std::string>("-a always,exit -S link -F auid>=2110 -F arch=b64\n")));
    AuditdRulesParams params;
    params.configurationVersion = "5";
    params.searchItem = "-S link";
    params.excludeOption = "-F success=0";
    params.requiredOptions.items = {"-F arch=b64", "-F auid>=42"};
    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::NonCompliant, result.Value());
    result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
}

TEST_F(AuditdRulesCheckTest, CombinedSourcesRespectDisabledCompatAbiAndUndefinedCalls)
{
    AuditdRulesParams params;
    params.configurationVersion = "5";
    params.searchItem = "-S example_call";
    params.requiredOptions.items = {"-F arch=b32"};
    EXPECT_CALL(mContext, ExecuteCommand("uname -m")).WillRepeatedly(Return(Result<std::string>("x86_64\n")));
    EXPECT_CALL(mContext, GetFileContents("/proc/cmdline"))
        .WillOnce(Return(Result<std::string>("quiet ia32_emulation=off\n")))
        .WillOnce(Return(Result<std::string>("ia32_emulation=on\n")));
    EXPECT_CALL(mContext, ExecuteCommand("ausyscall b64 chmod")).WillOnce(Return(Result<std::string>("90\n")));
    EXPECT_CALL(mContext, ExecuteCommand("ausyscall b32 example_call")).WillOnce(Return(Result<std::string>(Error("unknown", 1))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).Times(0);
    for (int i = 0; i < 2; ++i)
    {
        const auto result = AuditAuditdRules(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(Status::Compliant, result.Value());
    }
}

TEST_F(AuditdRulesCheckTest, CombinedSourcesDoNotBorrowOptionsFromAnotherAbiOrExit)
{
    const auto dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    EXPECT_CALL(mContext, ExecuteCommand("uname -m")).WillRepeatedly(Return(Result<std::string>("x86_64")));
    EXPECT_CALL(mContext, GetFileContents("/proc/cmdline")).WillRepeatedly(Return(Result<std::string>("ia32_emulation=on")));
    EXPECT_CALL(mContext, ExecuteCommand("ausyscall b64 chmod")).WillRepeatedly(Return(Result<std::string>(Error(127))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillRepeatedly(Return(Result<std::string>("No rules")));
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillRepeatedly(Return(Result<std::string>("UID_MIN 1630\nUID_MIN 2050\n")));
    AuditdRulesParams params;
    params.configurationVersion = "5";
    params.searchItem = "-S link,unlink";
    for (const std::string abi : {"b32", "b64"})
    {
        for (const std::string code : {"-EACCES", "-EPERM"})
        {
            const std::string otherAbi = abi == "b32" ? "b64" : "b32";
            const std::string otherCode = code == "-EACCES" ? "-EPERM" : "-EACCES";
            params.excludeOption = "-F (arch=" + otherAbi + "|exit=" + otherCode + ")";
            params.requiredOptions.items = {"-a (exit,always|always,exit)", "-F arch=" + abi, "-F exit=" + code, "-C (uid!=euid|euid!=uid)",
                "-F auid>=50", "-F auid!=(unset|4294967295|-1)"};
            const auto candidate = [&](const std::string& arch, const std::string& exit, const std::string& calls) {
                return "-A exit,always -F arch=" + arch + " -S " + calls + " -F exit=" + exit + " -C uid!=euid -F auid>=1630 -F auid!=-1\n";
            };
            const std::string partial = candidate(abi, code, "link") + candidate(otherAbi, code, "unlink") + candidate(abi, otherCode, "unlink");
            WriteFile(dir + "/paths.rules", partial);
            auto result = AuditAuditdRules(params, indicators, mContext);
            ASSERT_TRUE(result.HasValue());
            EXPECT_EQ(Status::NonCompliant, result.Value());
            WriteFile(dir + "/paths.rules", partial + candidate(abi, code, "unlink"));
            result = AuditAuditdRules(params, indicators, mContext);
            ASSERT_TRUE(result.HasValue());
            EXPECT_EQ(Status::Compliant, result.Value());
        }
    }
}

TEST_F(AuditdRulesCheckTest, UncertainCompatConfigDoesNotRemoveCoverageRequirement)
{
    mContext.SetSpecialFilePath("/etc/audit/rules.d", MakeTempDir());
    EXPECT_CALL(mContext, ExecuteCommand("uname -m")).WillRepeatedly(Return(Result<std::string>("x86_64")));
    EXPECT_CALL(mContext, GetFileContents("/proc/cmdline")).WillRepeatedly(Return(Result<std::string>("quiet")));
    mContext.SetRunningKernelRelease(Result<std::string>("example"));
    EXPECT_CALL(mContext, GetFileContents("/boot/config-example"))
        .WillOnce(Return(Result<std::string>("CONFIG_IA32_EMULATION=y\nCONFIG_IA32_EMULATION_DEFAULT_DISABLED=y\n")))
        .WillOnce(Return(Result<std::string>(Error(ENOENT))));
    EXPECT_CALL(mContext, ExecuteCommand("zcat /proc/config.gz")).WillOnce(Return(Result<std::string>(Error(127))));
    EXPECT_CALL(mContext, ExecuteCommand("ausyscall b64 chmod")).WillOnce(Return(Result<std::string>(Error(1))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>("No rules")));
    AuditdRulesParams params;
    params.configurationVersion = "5";
    params.searchItem = "-S open";
    params.requiredOptions.items = {"-F arch=b32"};
    for (auto expected : {Status::Compliant, Status::NonCompliant})
    {
        auto result = AuditAuditdRules(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(expected, result.Value());
    }
}

TEST_F(AuditdRulesCheckTest, ConfiguredLogWatchUsesMainThenDropInAndReportsReadErrors)
{
    const auto dir = MakeTempDir();
    const auto config = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    ASSERT_FALSE(config.empty());
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    mContext.SetSpecialFilePath("/etc/sudoers.d", config);
    mContext.SetSpecialFilePath("/srv/example", dir);
    WriteFile(config + "/test", "");
    WriteFile(dir + "/test.rules", "-w /srv/example -p rw");
    AuditdRulesParams params;
    params.configurationVersion = "5";
    params.searchItem = "SUDOLOGFILE";
    params.requiredOptions.items = {"-p rw"};
    EXPECT_CALL(mContext, GetFileContents("/etc/sudoers"))
        .WillOnce(Return(Result<std::string>("Defaults logfile=\"/srv/example\"\n")))
        .WillRepeatedly(Return(Result<std::string>("# Defaults logfile=/ignored\n")));
    EXPECT_CALL(mContext, GetFileContents(config + "/test"))
        .WillOnce(Return(Result<std::string>("Defaults env_reset,logfile = /srv/example\n")))
        .WillOnce(Return(Result<std::string>("Defaults env_reset\n")))
        .WillOnce(Return(Result<std::string>(Error(EACCES))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).Times(2).WillRepeatedly(Return(Result<std::string>(Error(127))));
    for (int i = 0; i < 3; ++i)
    {
        auto result = AuditAuditdRules(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(Status::Compliant, result.Value());
    }
    const auto error = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(error.HasValue());
    EXPECT_EQ(EACCES, error.Error().code);
}

TEST_F(AuditdRulesCheckTest, UnsupportedVersionAndInvalidSystemCallsDoNotStartAProbe)
{
    AuditdRulesParams params;
    params.searchItem = "-S read";
    params.requiredOptions.items = {"-F arch=b64"};
    EXPECT_CALL(mContext, ExecuteCommand(::testing::_)).Times(0);
    params.configurationVersion = "6";
    ASSERT_FALSE(AuditAuditdRules(params, indicators, mContext).HasValue());
    params.configurationVersion = "5";
    for (const auto* search : {"-S read,", "-S read extra", "-S  ", "-S read,,write"})
    {
        params.searchItem = search;
        ASSERT_FALSE(AuditAuditdRules(params, indicators, mContext).HasValue());
    }
}

TEST_F(AuditdRulesCheckTest, ForwardReferenceReturnsErrorInsteadOfNoncompliance)
{
    AuditdRulesParams params;
    params.searchItem = R"(^(?!(\2))(a)(b)$)";
    EXPECT_CALL(mContext, ExecuteCommand(::testing::_)).Times(0);

    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EINVAL, result.Error().code);
}

// Test invalid requiredOptions regex
TEST_F(AuditdRulesCheckTest, InvalidRequiredOptionsRegexReturnsError)
{
    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"(invalid"}; // unbalanced paren

    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
}

// Test invalid excludeOptions regex
TEST_F(AuditdRulesCheckTest, InvalidExcludeOptionsRegexReturnsError)
{
    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"-p wa"};
    params.excludeOption = "[*"; // invalid regex

    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
}

// Test auditctl -l command fails
TEST_F(AuditdRulesCheckTest, AuditctlCommandFails)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(Error("Command execution failed", -1))));

    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: override audit rules path with a temp directory containing matching rule -> Compliant
TEST_F(AuditdRulesCheckTest, OverridePathWithMatchingFileRuleIsCompliant)
{
    // Running config has matching rule
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("-w /etc/sudoers -p wa\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/test.rules";
    WriteFile(file, "# sample\n-w /etc/sudoers -p wa\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AuditdRulesCheckTest, TimeChangeSyscallsAcceptAnyNonemptyKey)
{
    const std::string directory = MakeTempDir();
    ASSERT_FALSE(directory.empty());
    const std::string filename = directory + "/sys.rules";
    mContext.SetSpecialFilePath("/etc/audit/rules.d", directory);
    AuditdRulesParams params;
    params.searchItem = "-S adjtimex,settimeofday,clock_settime";
    params.requiredOptions.items = {"-F arch=b32",
        "^-a[ \t]+(always,exit|exit,always)[ \t]+-F[ \t]+arch=b32[ \t]+-S[ \t]+[a-zA-Z0-9_,]+([ \t]+-S[ \t]+[a-zA-Z0-9_,]+)*[ \t]+(-F[ \t]+key=|-k[ "
        "\t]+)[^ \t]+[ \t]*$"};
    const std::vector<std::pair<std::string, Status>> cases = {
        {"-a always,exit -F arch=b32 -S execve,settimeofday,adjtimex,init_module,clock_settime,clock_adjtime,finit_module,execveat -F key=auoms\n", Status::Compliant},
        {"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k site-audit\n", Status::Compliant},
        {"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime\n", Status::NonCompliant},
        {"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k \n", Status::NonCompliant},
        {"-a always,exit -F arch=b32 -S adjtimex,settimeofday -k auoms\n", Status::NonCompliant},
        {"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -C uid!=euid -F key=auoms\n", Status::NonCompliant},
        {"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -F auid>=1000 -F auid!=-1 -F key=auoms\n", Status::NonCompliant},
        {"-a exit,always\t-F arch=b32  -S adjtimex -S settimeofday,clock_settime\t-k site-audit\n", Status::Compliant},
    };
    for (const auto& entry : cases)
    {
        SCOPED_TRACE(entry.first);
        WriteFile(filename, entry.first);
        EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(entry.first)));
        const auto result = AuditAuditdRules(params, indicators, mContext);
        EXPECT_TRUE(result.HasValue());
        if (result.HasValue())
        {
            EXPECT_EQ(entry.second, result.Value());
        }
    }
}

TEST_F(AuditdRulesCheckTest, SyscallFieldLayoutUsesRuntimeUidMin)
{
    const std::string directory = MakeTempDir();
    ASSERT_FALSE(directory.empty());
    const std::string filename = directory + "/sys.rules";
    mContext.SetSpecialFilePath("/etc/audit/rules.d", directory);
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs"))
        .WillRepeatedly(Return(Result<std::string>("UID_MIN 500 # runtime UID\nPASS_MIN_DAYS 1  # Updated by CIS Build Kit\n")));
    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F arch=b64",
        "^-a[ \t]+(always,exit|exit,always)[ \t]+-F[ \t]+arch=b64[ \t]+-S[ \t]+[a-zA-Z0-9_,]+[ \t]+"
        "(-F[ \t]+auid>=1000[ \t]+-F[ \t]+auid!=(unset|-1|4294967295)|-F[ \t]+auid!=(unset|-1|4294967295)[ \t]+-F[ \t]+auid>=1000)"
        "[ \t]+(-F[ \t]+key=|-k[ \t]+)[^ \t]+[ \t]*$"};
    const std::vector<std::pair<std::string, Status>> cases = {
        {"-F auid>=500 -F auid!=-1 -F key=auoms", Status::Compliant},
        {"-F auid!=unset -F auid>=500 -k alternate", Status::Compliant},
        {"-F auid>=1000 -F auid!=-1 -F key=auoms", Status::NonCompliant},
        {"-C uid!=euid -F auid>=500 -F auid!=-1 -F key=auoms", Status::NonCompliant},
        {"-F key=auoms -F auid>=500 -F auid!=-1", Status::NonCompliant},
    };
    for (const auto& entry : cases)
    {
        SCOPED_TRACE(entry.first);
        const std::string rule = "-a always,exit -F arch=b64 -S execve,init_module " + entry.first + "\n";
        WriteFile(filename, rule);
        EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rule)));
        const auto result = AuditAuditdRules(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(entry.second, result.Value());
    }
}

TEST_F(AuditdRulesCheckTest, OversizedLoginDefsDoesNotUseDefaultUidMin)
{
    std::string loginDefs = "UID_MIN 500\n";
    loginDefs.resize(Kompli::LoginDefs::MaxBytes + 1, '#');
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillOnce(Return(Result<std::string>(loginDefs)));

    const std::string directory = MakeTempDir();
    ASSERT_FALSE(directory.empty());
    const std::string rule = "-a always,exit -F arch=b64 -S init_module -F auid>=1000 -k audit-key\n";
    WriteFile(directory + "/audit.rules", rule);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", directory);
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).Times(testing::AnyNumber()).WillRepeatedly(Return(Result<std::string>(rule)));

    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F auid>=1000"};
    const auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(E2BIG, result.Error().code);
    EXPECT_EQ("/etc/login.defs: login.defs byte limit exceeded: 1048577 bytes (maximum 1048576 bytes)", result.Error().message);
    const auto* root = indicators.GetRootNode();
    ASSERT_NE(nullptr, root);
    EXPECT_TRUE(root->indicators.empty());
}

TEST_F(AuditdRulesCheckTest, CorruptedUidMinKeyDoesNotUseDefaultUidMin)
{
    const char contents[] = "UID_MIN\0 500\nUID_MIN 1000\n";
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillOnce(Return(Result<std::string>(std::string(contents, sizeof(contents) - 1))));

    const std::string directory = MakeTempDir();
    ASSERT_FALSE(directory.empty());
    const std::string rule = "-a always,exit -F arch=b64 -S init_module -F auid>=1000 -k audit-key\n";
    WriteFile(directory + "/audit.rules", rule);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", directory);
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).Times(testing::AnyNumber()).WillRepeatedly(Return(Result<std::string>(rule)));

    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F auid>=1000"};
    const auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EBADMSG, result.Error().code);
    EXPECT_EQ("/etc/login.defs:1:8: login.defs embedded NUL", result.Error().message);
    const auto* root = indicators.GetRootNode();
    ASSERT_NE(nullptr, root);
    EXPECT_TRUE(root->indicators.empty());
}

TEST_F(AuditdRulesCheckTest, InvalidUidMinCannotUseDefault)
{
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillOnce(Return(Result<std::string>("UID_MIN junk\n")));

    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F auid>=1000"};
    const auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EBADMSG, result.Error().code);
    EXPECT_EQ("/etc/login.defs:1:9: invalid UID_MIN value: Invalid integer value: junk", result.Error().message);
    EXPECT_TRUE(indicators.GetRootNode()->indicators.empty());
}

TEST_F(AuditdRulesCheckTest, InvalidUnselectedNumericKeyCannotUseValidUidMin)
{
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillOnce(Return(Result<std::string>("UID_MIN 1000\nPASS_WARN_AGE junk\n")));

    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F auid>=1000"};
    const auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EBADMSG, result.Error().code);
    EXPECT_EQ("/etc/login.defs:2:15: invalid PASS_WARN_AGE value: Invalid integer value: junk", result.Error().message);
    EXPECT_TRUE(indicators.GetRootNode()->indicators.empty());
}

TEST_F(AuditdRulesCheckTest, InvalidLoginDefsSyntaxDoesNotUseDefaultUidMin)
{
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillOnce(Return(Result<std::string>("UID_MIN 1000\nOTHER\n")));

    const std::string directory = MakeTempDir();
    ASSERT_FALSE(directory.empty());
    const std::string rule = "-a always,exit -F arch=b64 -S init_module -F auid>=1000 -k audit-key\n";
    WriteFile(directory + "/audit.rules", rule);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", directory);
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).Times(testing::AnyNumber()).WillRepeatedly(Return(Result<std::string>(rule)));

    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F auid>=1000"};
    const auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EBADMSG, result.Error().code);
    EXPECT_EQ("/etc/login.defs:2:6: login.defs missing value", result.Error().message);
    const auto* root = indicators.GetRootNode();
    ASSERT_NE(nullptr, root);
    EXPECT_TRUE(root->indicators.empty());
}

TEST_F(AuditdRulesCheckTest, RequiredLoginDefsReadFailureDoesNotUseDefaultUidMin)
{
    const std::string directory = MakeTempDir();
    ASSERT_FALSE(directory.empty());
    const std::string rule = "-a always,exit -F arch=b64 -S init_module -F auid>=1000 -k audit-key\n";
    WriteFile(directory + "/audit.rules", rule);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", directory);
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).Times(testing::AnyNumber()).WillRepeatedly(Return(Result<std::string>(rule)));

    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F auid>=1000"};
    const auto* root = indicators.GetRootNode();
    ASSERT_NE(nullptr, root);
    for (int code : {EIO, EACCES, -1})
    {
        SCOPED_TRACE(code);
        EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillOnce(Return(Result<std::string>(Error("Read failed", code))));
        const auto result = AuditAuditdRules(params, indicators, mContext);
        ASSERT_FALSE(result.HasValue());
        EXPECT_EQ(code, result.Error().code);
        EXPECT_EQ("Read failed", result.Error().message);
        EXPECT_TRUE(root->indicators.empty());
    }
}

TEST_F(AuditdRulesCheckTest, MissingLoginDefsStillUsesExistingDefault)
{
    EXPECT_CALL(mContext, GetFileContents("/etc/login.defs")).WillOnce(Return(Result<std::string>(Error("File not found: /etc/login.defs", ENOENT))));

    const std::string directory = MakeTempDir();
    ASSERT_FALSE(directory.empty());
    const std::string rule = "-a always,exit -F arch=b64 -S init_module -F auid>=1000 -k audit-key\n";
    WriteFile(directory + "/audit.rules", rule);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", directory);
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rule)));

    AuditdRulesParams params;
    params.searchItem = "-S init_module";
    params.requiredOptions.items = {"-F auid>=1000"};
    const auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(Status::Compliant, result.Value());
}

// Test: override path where running has rule but files do not -> NonCompliant
TEST_F(AuditdRulesCheckTest, OverridePathMissingFileRuleIsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("-w /etc/sudoers -p wa\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/test.rules";
    WriteFile(file, "# unrelated rule\n-w /var/log/auth.log -p wa\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: invalid override path returns NonCompliant when directory cannot be opened
TEST_F(AuditdRulesCheckTest, InvalidOverridePathReturnsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("No rules\n"))));
    mContext.SetSpecialFilePath("/etc/audit/rules.d", "/does/not/exist");

    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: syscall search compliant when both running and files match
TEST_F(AuditdRulesCheckTest, SyscallSearchCompliantWithOverridePath)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l"))
        .WillOnce(Return(Result<std::string>(std::string("-S chattr,mount -F arch=b64 -a always,exit -F auid>=1000 -F auid!=4294967295\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/sys.rules";
    WriteFile(file, "-S mount -F arch=b64 -a always,exit -F auid>=1000 -F auid!=4294967295\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S mount";
    params.requiredOptions.items = {{"-F arch=b64", "-a (always,exit|exit,always)", "-F auid>=123", "-F auid!=(unset|-1|4294967295)"}};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AuditdRulesCheckTest, SyscallSuppressionRespectsFirstMatchingRule)
{
    const std::string auditing = "-a always,exit -F arch=b64 -S execve -C uid!=euid -F auid!=unset\n";
    const std::string suppressing = "-a never,exit -F arch=b64 -S execve -F exe=/usr/bin/ls\n";
    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/execve.rules";
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    AuditdRulesParams params;
    params.searchItem = "-S execve";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)", "-C (euid!=uid|uid!=euid)", "-F auid!=(unset|-1|4294967295)"};
    for (bool runningSuppressed : {false, true})
    {
        for (bool filesSuppressed : {false, true})
        {
            SCOPED_TRACE(::testing::Message() << "running suppressed=" << runningSuppressed << ", files suppressed=" << filesSuppressed);
            EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(runningSuppressed ? suppressing + auditing : auditing + suppressing)));
            WriteFile(file, filesSuppressed ? suppressing + auditing : auditing + suppressing);
            IndicatorsTree caseIndicators;
            caseIndicators.Push("AuditdRulesCheck");
            auto result = AuditAuditdRules(params, caseIndicators, mContext);
            ASSERT_TRUE(result.HasValue());
            EXPECT_EQ(result.Value(), runningSuppressed || filesSuppressed ? Status::NonCompliant : Status::Compliant);
        }
    }
}

TEST_F(AuditdRulesCheckTest, AdditionalAuditingRuleDoesNotInvalidateCompliantRule)
{
    const std::string rules =
        "-a always,exit -F arch=b64 -S init_module -F auid>=1000 -F auid!=unset\n"
        "-a always,exit -F arch=b64 -S execve,init_module -F auid!=unset\n";
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/kernel.rules";
    WriteFile(file, rules);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "init_module";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)", "-F auid>=123", "-F auid!=(unset|-1|4294967295)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AuditdRulesCheckTest, PersistentRulesUseNaturalOrderAndPrependActions)
{
    const std::string auditing = "-a always,exit -F arch=b64 -S execve\n";
    const std::string suppressing = "-a never,exit -F arch=b64 -S execve\n";
    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    const std::string earlyFile = dir + "/2-audit.rules";
    const std::string lateFile = dir + "/10-suppress.rules";
    WriteFile(lateFile, suppressing);
    WriteFile(earlyFile, auditing);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    AuditdRulesParams params;
    params.searchItem = "-S execve";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)"};
    for (bool prepend : {false, true})
    {
        SCOPED_TRACE(::testing::Message() << "prepend=" << prepend);
        if (prepend)
        {
            WriteFile(lateFile, "-A never,exit -F arch=b64 -S execve\n");
        }
        EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(auditing)));
        auto result = AuditAuditdRules(params, indicators, mContext);
        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(result.Value(), prepend ? Status::NonCompliant : Status::Compliant);
    }
}

TEST_F(AuditdRulesCheckTest, EarlierDisjointSuppressionDoesNotInvalidateRule)
{
    const std::string rules =
        "-a never,exit -F arch=b32 -S open -F exit=-EACCES\n"
        "-a never,exit -F arch=b64 -S open -F exit=-EPERM\n"
        "-a always,exit -F arch=b64 -S open -F exit=-EACCES\n";
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));
    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/access.rules";
    WriteFile(file, rules);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);
    AuditdRulesParams params;
    params.searchItem = "-S open";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)", "-F exit=-EACCES"};
    auto result = AuditAuditdRules(params, indicators, mContext);
    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AuditdRulesCheckTest, SyscallPrefixDoesNotMatchLongerSyscall)
{
    const std::string rules =
        "-a always,exit -F arch=b64 -S create_module -F auid>=1000 -F auid!=unset\n"
        "-a always,exit -F arch=b64 -S creat -F exit=-EACCES -F auid>=1000 -F auid!=unset\n";
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/access.rules";
    WriteFile(file, rules);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S creat";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)", "-F exit=-EACCES", "-F auid>=123", "-F auid!=(unset|-1|4294967295)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AuditdRulesCheckTest, HighBitSyscallSuffixDoesNotSatisfyExactToken)
{
    const std::string rules = "-a always,exit -F arch=b64 -S unlink\x80 -F auid>=1000 -F auid!=unset\n";
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/deletion.rules";
    WriteFile(file, rules);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S unlink";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(AuditdRulesCheckTest, SyscallMatchesTabAndEndOfLineBoundaries)
{
    const std::vector<std::string> ruleVariants = {"-a always,exit -F arch=b64 -S unlink\t-k deletion\n", "-a always,exit -F arch=b64 -S unlink\n"};
    for (const auto& rules : ruleVariants)
    {
        EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));

        std::string dir = MakeTempDir();
        ASSERT_FALSE(dir.empty());
        std::string file = dir + "/deletion.rules";
        WriteFile(file, rules);
        mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

        AuditdRulesParams params;
        params.searchItem = "-S unlink";
        params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)"};

        auto result = AuditAuditdRules(params, indicators, mContext);

        ASSERT_TRUE(result.HasValue());
        EXPECT_EQ(result.Value(), Status::Compliant) << rules;
    }
}

TEST_F(AuditdRulesCheckTest, ParallelArchAndExitVariantsDoNotInvalidateRule)
{
    const std::string rules =
        "-a always,exit -F arch=b64 -S open -F exit=-EPERM -F auid>=1000 -F auid!=unset\n"
        "-a always,exit -F arch=b32 -S open -F exit=-EACCES -F auid>=1000 -F auid!=unset\n";
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/access.rules";
    WriteFile(file, rules);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S open";
    params.requiredOptions.items = {"-F arch=b32", "-a (always,exit|exit,always)", "-F exit=-EACCES", "-F auid>=123", "-F auid!=(unset|-1|4294967295)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AuditdRulesCheckTest, SyscallListWithLongerSuffixStillMatchesExactToken)
{
    const std::string rules = "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset\n";
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/deletion.rules";
    WriteFile(file, rules);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S unlink,unlinkat,rename,renameat";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)", "-F auid>=123", "-F auid!=(unset|-1|4294967295)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AuditdRulesCheckTest, LongerSyscallAloneDoesNotSatisfyExactToken)
{
    const std::string rules = "-a always,exit -F arch=b64 -S unlinkat,renameat -F auid>=1000 -F auid!=unset\n";
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(rules)));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/deletion.rules";
    WriteFile(file, rules);
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S unlink";
    params.requiredOptions.items = {"-F arch=b64", "-a (always,exit|exit,always)", "-F auid>=123", "-F auid!=(unset|-1|4294967295)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: syscall search non-compliant when files missing required rule
TEST_F(AuditdRulesCheckTest, SyscallSearchFilesMissingIsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l"))
        .WillOnce(Return(Result<std::string>(std::string("-S mount -F arch=b64 -a always,exit -F auid>=1000 -F auid!=4294967295\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/sys.rules";
    WriteFile(file, "# unrelated syscall\n-S umount -F arch=b64 -a always,exit -F auid>=1000 -F auid!=4294967295\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S mount";
    params.requiredOptions.items = {"-F arch=b64:-a (always,exit|exit,always):-F auid>=123:-F auid!=(unset|-1|4294967295)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: multi-syscall search where one missing in files -> NonCompliant
TEST_F(AuditdRulesCheckTest, MultiSyscallOneMissingInFilesIsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l"))
        .WillOnce(Return(Result<std::string>(std::string("-S mount -F arch=b64 -a always,exit -F auid>=1000 -F auid!=4294967295\n"
                                                         "-S umount -F arch=b64 -a always,exit -F auid>=1000 -F auid!=4294967295\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/sys.rules";
    // Only mount present in files, umount missing
    WriteFile(file, "-S mount -F arch=b64 -a always,exit -F auid>=1000 -F auid!=4294967295\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-S mount,umount";
    params.requiredOptions.items = {"-F arch=b64:-a (always,exit|exit,always):-F auid>=123:-F auid!=(unset|-1|4294967295)"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: excludeOptions causes matching rules to be ignored leading to NonCompliant
TEST_F(AuditdRulesCheckTest, ExcludeOptionsSkipsMatchingRules)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("-w /var/log/secure -p wa -k badkey\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/watch.rules";
    WriteFile(file, "-w /var/log/secure -p wa -k badkey\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-w /var/log/secure";
    params.requiredOptions.items = {"-p wa"};
    params.excludeOption = "-k badkey";

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: SUDOLOGFILE resolved via sudoers with quotes, compliant when both present
TEST_F(AuditdRulesCheckTest, SudoLogfileCompliantWithOverridePath)
{
    EXPECT_CALL(mContext, ExecuteCommand("grep -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers 2>/dev/null | tail -1"))
        .WillOnce(Return(Result<std::string>(std::string("Defaults logfile=\"/var/log/sudo/test.log\"\n"))));
    EXPECT_CALL(mContext, ExecuteCommand("grep -h -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers.d/* 2>/dev/null | tail -1"))
        .WillRepeatedly(Return(Result<std::string>(std::string(""))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("-w /var/log/sudo/test.log -p wa\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/sudo.rules";
    WriteFile(file, "-w /var/log/sudo/test.log -p wa\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "SUDOLOGFILE";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test: SUDOLOGFILE non-compliant when file rule missing
TEST_F(AuditdRulesCheckTest, SudoLogfileFilesMissingIsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("grep -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers 2>/dev/null | tail -1"))
        .WillOnce(Return(Result<std::string>(std::string("Defaults logfile=/var/log/audit/sudolog-test.log\n"))));
    EXPECT_CALL(mContext, ExecuteCommand("grep -h -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers.d/* 2>/dev/null | tail -1"))
        .WillRepeatedly(Return(Result<std::string>(std::string(""))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l"))
        .WillOnce(Return(Result<std::string>(std::string("-w /var/log/audit/sudolog-test.log -p wa\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/sudo.rules";
    WriteFile(file, "# no sudo logfile watch here\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "SUDOLOGFILE";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: immutable rule (-e 2) compliant when present in files
TEST_F(AuditdRulesCheckTest, ImmutableRuleCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("No rules\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/immutable.rules";
    WriteFile(file, "-e 2\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-e 2";
    params.requiredOptions.items = {".*"}; // allow any content for this simple line

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::Compliant);
}

// Test: immutable rule (-e 2) non-compliant when missing in files
TEST_F(AuditdRulesCheckTest, ImmutableRuleMissingIsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("No rules\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/immutable.rules";
    WriteFile(file, "# empty file, no -e 2\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-e 2";
    params.requiredOptions.items = {".*"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: running rule present but missing required options -> NonCompliant even if files have proper rule
TEST_F(AuditdRulesCheckTest, RunningRuleMissingRequiredOptionsIsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("-w /etc/sudoers -p w\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/watch.rules";
    WriteFile(file, "-w /etc/sudoers -p wa\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: running rules empty but files contain matching rule -> NonCompliant (running checked first)
TEST_F(AuditdRulesCheckTest, RunningRulesEmptyButFileMatchesIsNonCompliant)
{
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("No rules\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    std::string file = dir + "/watch.rules";
    WriteFile(file, "-w /etc/sudoers -p wa\n");
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "-w /etc/sudoers";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}

// Test: SUDOLOGFILE not found in sudoers or sudoers.d -> returns NonCompliant
TEST_F(AuditdRulesCheckTest, SudoLogfileNotFoundReturnsFailure)
{
    EXPECT_CALL(mContext, ExecuteCommand("grep -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers 2>/dev/null | tail -1"))
        .WillOnce(Return(Result<std::string>(std::string(""))));
    EXPECT_CALL(mContext, ExecuteCommand("grep -h -E '^[[:space:]]*[Dd]efaults.*logfile' /etc/sudoers.d/* 2>/dev/null | tail -1"))
        .WillOnce(Return(Result<std::string>(std::string(""))));
    EXPECT_CALL(mContext, ExecuteCommand("auditctl -l")).WillOnce(Return(Result<std::string>(std::string("No rules\n"))));

    std::string dir = MakeTempDir();
    ASSERT_FALSE(dir.empty());
    mContext.SetSpecialFilePath("/etc/audit/rules.d", dir);

    AuditdRulesParams params;
    params.searchItem = "SUDOLOGFILE";
    params.requiredOptions.items = {"-p wa"};

    auto result = AuditAuditdRules(params, indicators, mContext);

    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(result.Value(), Status::NonCompliant);
}
