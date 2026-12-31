// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <CryptoPolicy.h>
#include <MockContext.h>
#include <cerrno>

namespace
{
using namespace Kompli;

class CryptoPolicyTest : public testing::Test
{
protected:
    testing::NiceMock<MockContext> context;
    IndicatorsTree indicators;

    void SetUp() override
    {
        indicators.Push("CryptoPolicy");
        EXPECT_CALL(context, ExecuteCommand(testing::_)).Times(0);
    }

    void Check(const std::string& config, const std::string& format, const std::string& option, Status expected)
    {
        const CryptoPolicyParams params{format, context.MakeTempfile(config), option, "all_in", "P-384,P-521,RSA-SHA2-256"};
        const auto result = AuditCryptoPolicy(params, indicators, context);
        ASSERT_TRUE(result.HasValue()) << result.Error().message;
        EXPECT_EQ(expected, result.Value());
    }
};

TEST_F(CryptoPolicyTest, RequiresTheExpandedGlobalListAndChecksEveryScope)
{
    const std::string state = "group = P-384 P-521 # omitted X25519\nsign = RSA-SHA2-256\n";
    Check(state, "crypto-policies", "group", Status::Compliant);
    Check(state + "group@SSH = P-521 X25519\n", "crypto-policies", "group", Status::NonCompliant);
    Check("group@SSH = P-384\n", "crypto-policies", "group", Status::NonCompliant);
    Check(state + "sign@TLS = DSA-SHA2-256\n", "crypto-policies", "sign", Status::NonCompliant);
}

TEST_F(CryptoPolicyTest, UsesTheLinkedOpenSslSectionNotAnUnusedExample)
{
    const std::string base = "openssl_conf = init\n[unused]\nGroups = P-256\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = defaults\n[defaults]\n";
    context.SetSpecialFilePath("/etc/example.conf", context.MakeTempfile("Curves = P-384:P-521\n"));
    Check(base + ".include = /etc/example.conf\n", "openssl", "Groups", Status::Compliant);
    Check(base + "Groups = P-384:X25519\n", "openssl", "Groups", Status::NonCompliant);
    Check(base + "Groups = P-384\n1.Groups = P-256\n", "openssl", "Groups", Status::NonCompliant);
    Check(base + "Groups = P-384\nECDHParameters = prime256v1\n", "openssl", "Groups", Status::NonCompliant);
    Check(base + "ECDHParameters = P-521\n", "openssl", "Groups", Status::Compliant);
    const CryptoPolicyParams dh{"openssl", context.MakeTempfile(base + "DHParameters = /custom.pem\n"), "DHParameters", "all_in", "none"};
    const auto custom = AuditCryptoPolicy(dh, indicators, context);
    ASSERT_TRUE(custom.HasValue());
    EXPECT_EQ(Status::NonCompliant, custom.Value());
    Check(base + "Groups = P-384\n[other]\ndefaults::Groups = P-256\n", "openssl", "Groups", Status::NonCompliant);
    Check(base + "Groups = P-384\n", "openssl", "SignatureAlgorithms", Status::NonCompliant);
    Check(base + ".include $ENV::HOME/example.conf\n", "openssl", "Groups", Status::NonCompliant);
    context.SetSpecialFilePath("/etc/example.conf", context.MakeTempfile(".include /etc/example.conf\n"));
    Check(base + ".include /etc/example.conf\n", "openssl", "Groups", Status::NonCompliant);
}

TEST_F(CryptoPolicyTest, AbsentDhBindingIsDifferentFromABrokenReference)
{
    CryptoPolicyParams params{"openssl", context.MakeTempfile("openssl_conf=init\n[init]\n"), "DHParameters", "all_in", "none"};
    const auto absent = AuditCryptoPolicy(params, indicators, context);
    ASSERT_TRUE(absent.HasValue());
    EXPECT_EQ(Status::Compliant, absent.Value());
    params.path = context.MakeTempfile("openssl_conf=init\n[init]\nssl_conf=missing\n");
    const auto broken = AuditCryptoPolicy(params, indicators, context);
    ASSERT_TRUE(broken.HasValue());
    EXPECT_EQ(Status::NonCompliant, broken.Value());
}
} // namespace
