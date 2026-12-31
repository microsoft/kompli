// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <IkeProposal.h>
#include <MockContext.h>
#include <cerrno>
#include <fstream>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

using Kompli::Status;
using testing::_;

namespace
{
const std::string Ubuntu = "/etc/swanctl/swanctl.conf";
const std::string Rhel = "/etc/strongswan/swanctl/swanctl.conf";

class IkeProposalTest : public testing::Test
{
protected:
    void SetUp() override
    {
        context.SetSpecialFilePath(Ubuntu, context.GetTempdirPath() + "/missing-ubuntu");
        context.SetSpecialFilePath(Rhel, context.GetTempdirPath() + "/missing-rhel");
        context.SetSpecialFilePath("/usr/sbin/swanctl", context.GetTempdirPath() + "/missing-binary");
        for (const auto* path : {"/etc/ipsec.conf", "/etc/strongswan/ipsec.conf"})
            context.SetSpecialFilePath(path, context.GetTempdirPath() + "/absent");
        EXPECT_CALL(context, ExecuteCommand(_)).Times(0);
        indicators.Push("IkeProposal");
    }

    void Write(const std::string& path, const std::string& text)
    {
        context.SetSpecialFilePath(path, context.MakeTempfile(text));
    }

    void Check(const std::string& scope, const std::string& operation, const std::string& values, Status expected)
    {
        const auto result = Kompli::AuditIkeProposal({scope, operation, values}, indicators, context);
        ASSERT_TRUE(result.HasValue()) << result.Error().message;
        EXPECT_EQ(expected, result.Value());
    }

    testing::NiceMock<MockContext> context;
    Kompli::IndicatorsTree indicators;
};

TEST_F(IkeProposalTest, DistinguishesSubgroupsAndChecksEveryFallbackButOnlyInTheSelectedScope)
{
    Write(Ubuntu, R"(connections {
        private-peer {
            proposals = aes256gcm16-prfsha384-ecp384-modp2048, aes128-sha2_256-modp2048s224-modp2048s256-modp1024s160 # modp768
            children {
                esp { esp_proposals = chacha20poly1305-x25519-ke1_mlkem768-esn }
                ah { ah_proposals = sha256-ecp512bp-modpnone }
            }
        }
    }
    secrets { ike-key { secret = "private-value # }" } })");

    Check("ike", "all_in", "ECP384,modp2048,modp2048s224,modp2048s256,modp1024s160", Status::Compliant);
    Check("ike", "all_in", "ecp384,modp2048", Status::NonCompliant);
    Check("ike", "none_in", "modp2048s256", Status::NonCompliant);
    Check("ike", "any_in", "modp1024s160", Status::Compliant);
    Check("ike", "none_in", "modp1024,modp768,curve25519,aes256gcm16,prfsha384,sha2_256", Status::Compliant);
    Check("child", "all_in", "curve25519,mlkem768,ecp512bp,none", Status::Compliant);
    Check("child", "none_in", "ecp512bp", Status::NonCompliant);
    Check("child", "any_in", "mlkem768", Status::Compliant);
    for (const auto& indicator : indicators.Back().indicators)
    {
        EXPECT_EQ(std::string::npos, indicator.message.find("private-"));
    }
}

TEST_F(IkeProposalTest, ResolvesSortedAndScopedIncludesForwardReferencesAndInheritedSubsections)
{
    Write(Rhel, R"(connections {
        a : base, alternate { children { inherited { local_ts = dynamic } } }
        b : connections.a { proposals = aes128-sha256-ecp384 }
    }
    alternate { proposals = aes128-sha256-modp1024 }
    include ./conf.d/*.conf)");
    const auto dir = context.GetTempdirPath() + "/conf.d";
    ASSERT_EQ(0, mkdir(dir.c_str(), 0700));
    context.SetSpecialFilePath("/etc/strongswan/swanctl/conf.d", dir);
    std::ofstream(dir + "/20.conf") << "base { proposals = \"aes256-sha256-x448\" }\n";
    std::ofstream(dir + "/10.conf") << R"(base {
        proposals = aes256-sha256-modp1536
        children { inherited : template { } }
    }
    template { include child.inc })";
    Write("/etc/strongswan/swanctl/conf.d/child.inc", "esp_proposals = aes256gcm16-ecp256\n");

    Check("ike", "all_in", "curve448,ecp384", Status::Compliant);
    Check("ike", "any_in", "curve448", Status::Compliant);
    Check("ike", "any_in", "ecp384", Status::Compliant);
    Check("child", "all_in", "ecp256", Status::Compliant);
}

TEST_F(IkeProposalTest, EmptyOverrideClearsInheritedGroupInsteadOfFallingThrough)
{
    Write("/etc/swanctl/defaults.conf", "base { proposals = aes128-sha256-ecp384 }");
    Write(Ubuntu, "include /etc/swanctl/defaults.conf\nconnections { a : base { } }");
    Check("ike", "any_in", "ecp384", Status::Compliant);

    Write(Ubuntu, "include /etc/swanctl/defaults.conf\nconnections { a : base { proposals = } }");
    Check("ike", "any_in", "ecp384", Status::NonCompliant);
    Check("ike", "none_in", "modp768", Status::NonCompliant);
}

TEST_F(IkeProposalTest, DistinguishesNoSeparateChildExchangeFromAnUnresolvedDefault)
{
    Write(Ubuntu, "connections { a { children { c { esp_proposals = aes128-sha256-modp2048, aes256gcm16 } } } }");
    Check("child", "all_in", "modp2048", Status::NonCompliant);
    Check("child", "all_in", "modp2048,none", Status::Compliant);
    Check("ike", "none_in", "modp768", Status::NonCompliant);

    Write(Ubuntu, "connections { a { children { c { ah_proposals = sha256-ecp384 } d { } } } }");
    Check("child", "any_in", "ecp384", Status::NonCompliant);

    Write(Ubuntu, "connections { a { esp_proposals = aes128-sha256-modp2048 } }");
    Check("child", "none_in", "modp768", Status::NonCompliant);
}

TEST_F(IkeProposalTest, DoesNotAllowPartialEvidenceToPassOrDiscloseTheConfiguration)
{
    Write("/etc/swanctl/loop.conf", "include loop.conf");
    context.SetSpecialFilePath("/etc/swanctl/missing.conf", context.GetTempdirPath() + "/missing.conf");
    for (const auto* tail : {"connections { other { } }", "connections { other { proposals = aes256-sha256-modp2048,default } }",
             "connections { other { proposals = aes256-sha256-ecp384-private-transform } }", "connections { other { proposals = aes256-sha256 } }",
             "connections { other : absent { } }", "connections { other : connections.other { } }", "connections { other {", "include loop.conf",
             "include ../outside.conf", "include missing.conf"})
    {
        SCOPED_TRACE(tail);
        Write(Ubuntu, std::string("connections { private-peer { proposals = aes256-sha256-ecp384 } }\n") + tail);
        Check("ike", "any_in", "ecp384", Status::NonCompliant);
        ASSERT_FALSE(indicators.Back().indicators.empty());
        const auto& message = indicators.Back().indicators.back().message;
        EXPECT_NE(std::string::npos, message.find("incomplete"));
        EXPECT_EQ(std::string::npos, message.find("private-"));
    }
}

TEST_F(IkeProposalTest, RequiresVerifiedAbsenceAndDoesNotGuessBetweenInstallations)
{
    Check("ike", "all_in", "ecp256", Status::NotApplicable);
    Write("/usr/sbin/swanctl", "installed");
    Check("ike", "all_in", "ecp256", Status::NonCompliant);
    Write(Ubuntu, "include conf.d/*.conf\n");
    context.SetSpecialFilePath("/etc/swanctl/conf.d", context.GetTempdirPath() + "/missing");
    Check("ike", "all_in", "ecp256", Status::NotApplicable);
    Write(Ubuntu, "connections { a { proposals = aes128-sha256-ecp256 } }");
    Check("child", "all_in", "ecp256", Status::NotApplicable);
    Write(Rhel, "connections { b { proposals = aes128-sha256-ecp384 } }");
    Check("ike", "any_in", "ecp256", Status::NonCompliant);
}

TEST_F(IkeProposalTest, PropagatesIoFailuresAndRejectsInvalidArguments)
{
    EXPECT_FALSE(Kompli::AuditIkeProposal({"both", "all_in", "ecp256"}, indicators, context).HasValue());
    EXPECT_FALSE(Kompli::AuditIkeProposal({"ike", "contains", "ecp256"}, indicators, context).HasValue());
    EXPECT_FALSE(Kompli::AuditIkeProposal({"child", "none_in", ""}, indicators, context).HasValue());

    Write(Ubuntu, "connections { a { proposals = aes128-sha256-ecp256 } }");
    ON_CALL(context, OpenExistingFile(testing::StrEq(context.GetSpecialFilePath(Rhel)), _)).WillByDefault(testing::SetErrnoAndReturn(EACCES, -1));
    const auto result = Kompli::AuditIkeProposal({"ike", "all_in", "ecp256"}, indicators, context);
    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(EACCES, result.Error().code);
}

TEST_F(IkeProposalTest, LegacyAndSymlinkedInputsAreEvidenceGapsNotAbsence)
{
    const auto file = context.MakeTempfile("connections { a { proposals = aes128-sha256-ecp384 } }");
    const auto symlinkPath = context.GetTempdirPath() + "/linked";
    ASSERT_EQ(0, symlink(file.c_str(), symlinkPath.c_str()));
    context.SetSpecialFilePath(Ubuntu, symlinkPath);
    Check("ike", "all_in", "ecp384", Status::NonCompliant);
    context.SetSpecialFilePath("/etc/swanctl/link.conf", symlinkPath);
    Write(Ubuntu, "include link.conf\n");
    Check("ike", "all_in", "ecp384", Status::NonCompliant);
    Write("/etc/ipsec.conf", "conn legacy\n  ike=aes128-sha256-modp1024s160!\n");
    Write(Ubuntu, "connections { }\n");
    Check("ike", "none_in", "modp1024s160", Status::NonCompliant);
    context.SetSpecialFilePath(Ubuntu, file);
    Check("ike", "all_in", "ecp384", Status::NonCompliant);
    Write("/etc/ipsec.conf", "# conn unused\nconfig setup\nconn %default\n  keyexchange=ikev2\n");
    Check("ike", "all_in", "ecp384", Status::Compliant);
    Write("/etc/strongswan/ipsec.conf", "  include ipsec.d/*.conf\n");
    Check("ike", "all_in", "ecp384", Status::NonCompliant);
}
} // namespace
