// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <MockContext.h>
#include <TlsAlgorithm.h>
#include <cerrno>

using namespace Kompli;

TEST(TlsAlgorithmTest, RequiresExplicitEvidenceOnEveryTlsServer)
{
    testing::NiceMock<MockContext> context;
    IndicatorsTree indicators;
    indicators.Push("nginx");
    context.SetSpecialFilePath("/etc/nginx/nginx.conf", context.MakeTempfile(R"(
        http {
            ssl_conf_command Groups X25519MLKEM768;
            server { listen 443 ssl; }
            server { listen 8443 ssl; ssl_conf_command Groups X25519MLKEM768:X25519; }
        })"));
    const auto disabled = AuditNginxTlsOption({"groups", "all_in", "X25519MLKEM768"}, indicators, context);
    ASSERT_TRUE(disabled.HasValue());
    EXPECT_EQ(Status::NonCompliant, disabled.Value());
    const auto available = AuditNginxTlsOption({"groups", "any_in", "X25519MLKEM768"}, indicators, context);
    ASSERT_TRUE(available.HasValue());
    EXPECT_EQ(Status::Compliant, available.Value());
    const auto missing = AuditNginxTlsOption({"signatureAlgorithms", "none_in", "ed25519"}, indicators, context);
    ASSERT_TRUE(missing.HasValue());
    EXPECT_EQ(Status::NonCompliant, missing.Value());
    const auto unbound = AuditX509Algorithm({"subject", "all_in", "RSA"}, indicators, context);
    ASSERT_TRUE(unbound.HasValue());
    EXPECT_EQ(Status::NonCompliant, unbound.Value());
}

TEST(TlsAlgorithmTest, DistinguishesUnconfiguredTlsFromInvalidOrUnavailableCertificateEvidence)
{
    testing::NiceMock<MockContext> context;
    IndicatorsTree indicators;
    indicators.Push("certificate");
    const X509AlgorithmParams params{"issuer", "all_in", "P-384"};
    context.SetSpecialFilePath("/etc/nginx/nginx.conf", context.MakeTempfile("http { server { listen 80; } }"));
    const auto absent = AuditX509Algorithm(params, indicators, context);
    ASSERT_TRUE(absent.HasValue());
    EXPECT_EQ(Status::NotApplicable, absent.Value());
    context.SetSpecialFilePath("/etc/nginx/nginx.conf", context.MakeTempfile("http { server { listen 443 ssl; ssl_certificate /chain; } }"));
    context.SetSpecialFilePath("/chain", context.MakeTempfile("invalid"));
    const auto invalid = AuditX509Algorithm(params, indicators, context);
    ASSERT_TRUE(invalid.HasValue());
    EXPECT_EQ(Status::NonCompliant, invalid.Value());
    context.SetSpecialFilePath("/chain", context.GetTempdirPath() + "/missing");
    const auto missing = AuditX509Algorithm(params, indicators, context);
    ASSERT_FALSE(missing.HasValue());
    EXPECT_EQ(ENOENT, missing.Error().code);
}
