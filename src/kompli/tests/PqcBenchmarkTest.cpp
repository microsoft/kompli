// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <BenchmarkDefinition.hpp>
#include <Engine.h>
#include <MockContext.h>
#include <fstream>
#include <map>
#include <memory>
#include <set>

namespace
{
using namespace Kompli;

class PqcBenchmarkTest : public testing::TestWithParam<std::string>
{
protected:
    Engine engine{std::unique_ptr<ContextInterface>(new testing::NiceMock<MockContext>), std::unique_ptr<PayloadFormatter>(new JsonFormatter)};
    MockContext& context = static_cast<MockContext&>(engine.GetContext());
    std::map<std::string, Status> results;

    void SetUp() override
    {
        for (const auto* path :
            {"/etc/ssh/sshd_config", "/usr/sbin/sshd", "/etc/default/ssh", "/etc/sysconfig/sshd", "/usr/sbin/swanctl", "/etc/ipsec.conf",
                "/etc/strongswan/ipsec.conf", "/etc/swanctl/swanctl.conf", "/etc/strongswan/swanctl/swanctl.conf", "/etc/nginx/nginx.conf",
                "/usr/sbin/nginx", "/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/state/CURRENT.pol"})
        {
            context.SetSpecialFilePath(path, context.GetTempdirPath() + "/absent");
        }
    }

    void Evaluate(const std::string& profile)
    {
        std::ifstream file(std::string(KOMPLI_PQC_DIR) + "/pqc-" + profile + "-" + GetParam() + ".benchmark.json");
        ASSERT_TRUE(file);
        const auto definition = BenchmarkDefinition::ParseStream(file, nullptr);
        ASSERT_TRUE(definition.HasValue()) << definition.Error().message;
        std::set<std::string> ids;
        for (const auto& rule : definition->resources)
        {
            SCOPED_TRACE(rule.id);
            EXPECT_TRUE(ids.insert(rule.ruleId).second);
            EXPECT_EQ(std::string::npos, rule.procedure.find("\"remediate\""));
            const auto registered = engine.MmiSet(("procedure" + rule.ruleName).c_str(), rule.procedure);
            ASSERT_TRUE(registered.HasValue()) << registered.Error().message;
            const auto audit = engine.MmiGet(("audit" + rule.ruleName).c_str());
            ASSERT_TRUE(audit.HasValue()) << audit.Error().message;
            EXPECT_TRUE(results.emplace(rule.id, audit->status).second);
            EXPECT_NE("[]", audit->payload);
        }
    }

    void ConfigureSsh(const std::string& output)
    {
        context.SetSpecialFilePath("/usr/sbin/sshd", context.MakeTempfile("fixture"));
        context.SetSpecialFilePath("/etc/ssh/sshd_config", context.MakeTempfile("Match User example\nPubkeyAcceptedAlgorithms ssh-dss\n"));
        context.SetSpecialFilePath("/run/systemd/system", context.GetTempdirPath());
        const bool ubuntu = GetParam() == "ubuntu-24.04";
        const std::string unit = ubuntu ? "ssh.service" : "sshd.service";
        const auto startup = "LoadState=loaded\nFragmentPath=/usr/lib/systemd/system/" + unit +
                             "\nDropInPaths=\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D " + (ubuntu ? "$SSHD_OPTS" : "$OPTIONS") +
                             " ; }\n";
        EXPECT_CALL(context, ExecuteCommand("/usr/bin/systemctl show " + unit + " --no-pager --all --property=LoadState,FragmentPath,DropInPaths,ExecStart"))
            .WillRepeatedly(testing::Return(Result<std::string>(startup)));
        EXPECT_CALL(context, ExecuteCommand("/usr/sbin/sshd -T")).WillRepeatedly(testing::Return(Result<std::string>(output)));
    }
};

TEST_P(PqcBenchmarkTest, AbsenceDoesNotCountAsProofAndNoReviewIsAssumed)
{
    EXPECT_CALL(context, ExecuteCommand(testing::_)).Times(0);
    ASSERT_NO_FATAL_FAILURE(Evaluate("transition"));
    ASSERT_NO_FATAL_FAILURE(Evaluate("readiness"));
    EXPECT_EQ(Status::NotApplicable, results.at("PQC.SSH.01.user"));
    EXPECT_EQ(Status::NotApplicable, results.at("PQC.X509.02"));
    EXPECT_EQ(Status::NotApplicable, results.at("PQC.IKE.01.ike"));
    EXPECT_EQ(Status::NotApplicable, results.at("PQC.TLS.READY"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.POLICY.01"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.REVIEW.01"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.REVIEW.02"));
}

TEST_P(PqcBenchmarkTest, ProfilesDistinguishAvailabilityFallbackAndConditionalAuthentication)
{
    const bool ubuntu = GetParam() == "ubuntu-24.04";
    context.SetSpecialFilePath("/etc/ssh/key", context.MakeTempfile("private key not read"));
    context.SetSpecialFilePath("/etc/ssh/key.pub",
        context.MakeTempfile("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"));
    ConfigureSsh(
        "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\ngssapikeyexchange no\nhostkeyalgorithms ecdsa-sha2-nistp384\nhostkey /etc/ssh/key\n"
        "pubkeyacceptedalgorithms rsa-sha2-512\ncasignaturealgorithms ssh-ed25519\nhostbasedacceptedalgorithms ssh-dss-cert-v01@openssh.com\n");
    context.SetSpecialFilePath(ubuntu ? "/etc/swanctl/swanctl.conf" : "/etc/strongswan/swanctl/swanctl.conf",
        context.MakeTempfile(
            "connections { test { proposals = aes256-sha256-modp2048-modp2048s256\nchildren { a { esp_proposals = aes128-sha256-ecp256 } } } }"));
    context.SetSpecialFilePath(ubuntu ? "/etc/ssl/openssl.cnf" : "/etc/pki/tls/openssl.cnf",
        context.MakeTempfile("openssl_conf=init\n[init]\nssl_conf=ssl\n[ssl]\nsystem_default=defaults\n[defaults]\n"
                             "Groups=secp384r1:X25519MLKEM768\nSignatureAlgorithms=ed25519\n"));
    context.SetSpecialFilePath("/etc/crypto-policies/state/CURRENT.pol",
        context.MakeTempfile("group = SECP384R1 SECP256R1\nsign = RSA-SHA3-256 DSA-SHA3-256\n"));
    context.SetSpecialFilePath("/etc/nginx/nginx.conf",
        context.MakeTempfile(
            "http { server { listen 443 ssl; ssl_ecdh_curve X25519MLKEM768:prime256v1; ssl_conf_command SignatureAlgorithms RSA+SHA224:DSA+SHA1; } }"));
    ASSERT_NO_FATAL_FAILURE(Evaluate("transition"));
    ASSERT_NO_FATAL_FAILURE(Evaluate("readiness"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.SSH.01.host"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.SSH.02.host"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.SSH.01.user"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.SSH.01.hostbased"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.SSH.02.ca"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.KEY.01"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.KEY.02"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.SSH.03"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.SSH.04"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.SSH.READY"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.IKE.01.ike"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.IKE.01.child"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.IKE.02.child"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.POLICY.01"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.POLICY.02"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.POLICY.05"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.TLS.01"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.TLS.02"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.TLS.03"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.TLS.READY"));
    if (!ubuntu)
    {
        EXPECT_EQ(Status::NonCompliant, results.at("PQC.POLICY.03.group"));
        EXPECT_EQ(Status::Compliant, results.at("PQC.POLICY.03.sign"));
        EXPECT_EQ(Status::NonCompliant, results.at("PQC.POLICY.03.dsa"));
    }
}

TEST_P(PqcBenchmarkTest, ChecksEnabledGssapiAndClassifiesImmediateAndAcceleratedFindingsSeparately)
{
    ConfigureSsh(
        "kexalgorithms mlkem768x25519-sha256\ngssapikeyexchange yes\ngssapikexalgorithms gss-nistp256-sha256-\n"
        "hostkeyalgorithms ssh-rsa\n");
    context.SetSpecialFilePath("/etc/crypto-policies/state/CURRENT.pol", context.MakeTempfile("group = SECP384R1\nsign = ECDSA-SHA2-256\n"));
    context.SetSpecialFilePath("/etc/nginx/nginx.conf",
        context.MakeTempfile(
            "http { server { listen 443 ssl; ssl_ecdh_curve X25519MLKEM768; ssl_conf_command ECDHParameters prime256v1; ssl_dhparam /custom.pem; } }"));
    ASSERT_NO_FATAL_FAILURE(Evaluate("transition"));
    ASSERT_NO_FATAL_FAILURE(Evaluate("readiness"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.SSH.03"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.SSH.04"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.SSH.01.host"));
    EXPECT_EQ(Status::Compliant, results.at("PQC.SSH.02.host"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.TLS.01"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.TLS.04"));
    EXPECT_EQ(Status::NonCompliant, results.at("PQC.TLS.READY"));
    if (GetParam() == "rhel-9")
    {
        EXPECT_EQ(Status::NonCompliant, results.at("PQC.POLICY.03.sign"));
        EXPECT_EQ(Status::Compliant, results.at("PQC.POLICY.03.dsa"));
    }
}

INSTANTIATE_TEST_SUITE_P(Linux, PqcBenchmarkTest, testing::Values("ubuntu-24.04", "rhel-9"));
} // namespace
