// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <MockContext.h>
#include <SshdAlgorithm.h>
#include <cerrno>
#include <fstream>

namespace
{
using namespace Kompli;

class SshdAlgorithmTest : public testing::Test
{
protected:
    testing::NiceMock<MockContext> context;
    IndicatorsTree indicators;
    SshdAlgorithmParams params;
    std::string output;

    void SetUp() override
    {
        indicators.Push("SSH");
        context.SetSpecialFilePath("/usr/sbin/sshd", context.MakeTempfile("installed"));
        context.SetSpecialFilePath("/etc/ssh/sshd_config", context.GetTempdirPath() + "/absent");
        context.SetSpecialFilePath("/etc/default/ssh", context.GetTempdirPath() + "/absent");
        context.SetSpecialFilePath("/etc/sysconfig/sshd", context.GetTempdirPath() + "/absent");
        params.option = "kexalgorithms";
        params.operation = "all_in";
        params.values = "mlkem768x25519-sha256,ecdh-sha2-nistp384";
    }

    void ExpectDump()
    {
        EXPECT_CALL(context, ExecuteCommand("/usr/sbin/sshd -T")).WillRepeatedly([this](const std::string&) { return Result<std::string>(output); });
    }

    void Check(Status expected)
    {
        const auto result = AuditSshdAlgorithm(params, indicators, context);
        ASSERT_TRUE(result.HasValue()) << result.Error().message;
        EXPECT_EQ(expected, result.Value());
    }
};

TEST_F(SshdAlgorithmTest, MixedFallbackMissingSettingAndMissingServiceAreDistinct)
{
    ExpectDump();
    output = "kexalgorithms mlkem768x25519-sha256,ecdh-sha2-nistp384\n";
    Check(Status::Compliant);
    output = "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n";
    Check(Status::NonCompliant);
    params.operation = "any_in";
    params.values = "mlkem768x25519-sha256";
    Check(Status::Compliant);
    params.operation = "none_in";
    for (const auto* text : {"port 22\n", "kexalgorithms \n", "kexalgorithms a,\n", "kexalgorithms a\nkexalgorithms b\n"})
    {
        output = text;
        Check(Status::NonCompliant);
    }
    context.SetSpecialFilePath("/usr/sbin/sshd", context.GetTempdirPath() + "/missing");
    Check(Status::NotApplicable);
    context.SetSpecialFilePath("/etc/ssh/sshd_config", context.MakeTempfile("Port 22\n"));
    Check(Status::NonCompliant);
}

TEST_F(SshdAlgorithmTest, ChecksExplicitConditionalOverridesIncludingAliasesWithoutExecutingPatterns)
{
    ExpectDump();
    params.option = "pubkeyacceptedalgorithms";
    params.values = "rsa-sha2-512";
    output = "pubkeyacceptedkeytypes rsa-sha2-512\n";
    const auto dropIn = context.MakeTempfile("PubkeyAcceptedKeyTypes rsa-sha2-512,ssh-dss\n");
    context.SetSpecialFilePath("/etc/ssh/example.conf", dropIn);
    context.SetSpecialFilePath("/etc/ssh/sshd_config", context.MakeTempfile("Match User *,!root\n    Include example.conf\n"));
    Check(Status::Compliant);
    params.conditional = true;
    Check(Status::NonCompliant);
    std::ofstream(dropIn) << "PubkeyAcceptedAlgorithms rsa-sha2-512\n";
    Check(Status::Compliant);
    std::ofstream(dropIn) << "PubkeyAcceptedAlgorithms -ssh-dss\n";
    Check(Status::NonCompliant);
}

TEST_F(SshdAlgorithmTest, GssapiSwitchAndGroupListAreIndependentOfRegularKeyExchange)
{
    ExpectDump();
    output = "kexalgorithms mlkem768x25519-sha256\ngssapikeyexchange yes\ngssapikexalgorithms gss-group16-sha512-,gss-nistp256-sha256-\n";
    Check(Status::Compliant);
    params.option = "gssapikeyexchange";
    params.values = "no";
    Check(Status::NonCompliant);
    params.option = "gssapikexalgorithms";
    params.values = "gss-group16-sha512-";
    Check(Status::NonCompliant);
    output = "gssapikeyexchange yes\ngssapikexalgorithms gss-group16-sha512-\n";
    Check(Status::Compliant);
    output = "gssapikeyexchange yes\n";
    Check(Status::NonCompliant);
}

TEST_F(SshdAlgorithmTest, RefusesCustomStartupAndPropagatesCollectorFailure)
{
    const auto environment = context.MakeTempfile("SSHD_OPTS='-f other.conf'\n");
    context.SetSpecialFilePath("/etc/default/ssh", environment);
    EXPECT_CALL(context, ExecuteCommand(testing::_)).Times(0);
    Check(Status::NonCompliant);
    std::ofstream(environment) << "SSHD_OPTS=\"\"\n";
    EXPECT_CALL(context, ExecuteCommand("/usr/sbin/sshd -T")).WillOnce(testing::Return(Result<std::string>(Error("failure", EIO))));
    const auto result = AuditSshdAlgorithm(params, indicators, context);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EIO, result.Error().code);
}

TEST_F(SshdAlgorithmTest, UsesEveryConfiguredPublicKeyWithoutOpeningPrivateKeysOrRecordingComments)
{
    ExpectDump();
    const auto host = context.MakeTempfile("not read");
    context.SetSpecialFilePath("/etc/ssh/Host", host);
    context.SetSpecialFilePath("/etc/ssh/Absent", context.GetTempdirPath() + "/absent");
    EXPECT_CALL(context, OpenExistingFile(testing::_, testing::_)).Times(testing::AnyNumber());
    EXPECT_CALL(context, OpenExistingFile(testing::StrEq(host), testing::_)).Times(0);
    output = "hostkey /etc/ssh/Absent\nhostkey /etc/ssh/Host\n";
    const SshHostKeyAlgorithmParams policy{"all_in", "ssh-ed25519"};
    const auto missing = AuditSshHostKeyAlgorithm(policy, indicators, context);
    ASSERT_TRUE(missing.HasValue());
    EXPECT_EQ(Status::NonCompliant, missing.Value());
    const std::string blob = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    context.SetSpecialFilePath("/etc/ssh/Host.pub", context.MakeTempfile("ssh-ed25519 " + blob + " private-comment\n"));
    const auto present = AuditSshHostKeyAlgorithm(policy, indicators, context);
    ASSERT_TRUE(present.HasValue());
    EXPECT_EQ(Status::Compliant, present.Value());
    EXPECT_EQ(std::string::npos, indicators.Back().indicators.back().message.find("private-comment"));
    context.SetSpecialFilePath("/etc/ssh/Host.pub", context.MakeTempfile("ssh-rsa " + blob + "\n"));
    EXPECT_FALSE(AuditSshHostKeyAlgorithm(policy, indicators, context).HasValue());
    context.SetSpecialFilePath("/etc/ssh/Host.pub", context.MakeTempfile("ssh-ed25519 " + blob.substr(0, blob.size() - 4) + "\n"));
    EXPECT_FALSE(AuditSshHostKeyAlgorithm(policy, indicators, context).HasValue());
}

TEST_F(SshdAlgorithmTest, RequiresStandardServiceArgumentsAndReportsLocalOverrides)
{
    context.SetSpecialFilePath("/run/systemd/system", context.GetTempdirPath());
    const std::string base = "LoadState=loaded\nFragmentPath=/usr/lib/systemd/system/ssh.service\n";
    const std::string standard = "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; }\n";
    const std::string customArgs = "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D -o KexAlgorithms=curve25519-sha256 ; }\n";
    EXPECT_CALL(context, ExecuteCommand("/usr/bin/systemctl show ssh.service --no-pager --all --property=LoadState,FragmentPath,DropInPaths,ExecStart"))
        .WillRepeatedly([this](const std::string&) { return Result<std::string>(output); });
    output = base + "DropInPaths=\n" + standard;
    const auto clean = AuditSshdStartup({"ssh.service"}, indicators, context);
    ASSERT_TRUE(clean.HasValue());
    EXPECT_EQ(Status::Compliant, clean.Value());
    for (const auto& input : {base + "DropInPaths=\n" + customArgs, base + "DropInPaths=/etc/systemd/system/ssh.service.d/override.conf\n" + standard})
    {
        output = input;
        const auto custom = AuditSshdStartup({"ssh.service"}, indicators, context);
        ASSERT_TRUE(custom.HasValue());
        EXPECT_EQ(Status::NonCompliant, custom.Value());
    }
}
} // namespace
