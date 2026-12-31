// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <cerrno>
#include <fstream>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <parsers/NginxTls.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace
{
using Kompli::ReadNginxTlsServers;
using testing::ElementsAre;
using testing::IsEmpty;

class NginxTlsTest : public testing::Test
{
protected:
    void SetUp() override
    {
        mContext.SetSpecialFilePath("/etc/nginx/nginx.conf", mContext.GetTempdirPath() + "/missing.conf");
        mContext.SetSpecialFilePath("/usr/sbin/nginx", mContext.GetTempdirPath() + "/missing-binary");
        EXPECT_CALL(mContext, ExecuteCommand(testing::_)).Times(0);
    }

    Kompli::Result<std::vector<Kompli::NginxTlsServer>> Read(const std::string& config)
    {
        mContext.SetSpecialFilePath("/etc/nginx/nginx.conf", mContext.MakeTempfile(config));
        return ReadNginxTlsServers(mContext);
    }

    testing::NiceMock<MockContext> mContext;
};

TEST_F(NginxTlsTest, MissingConfigurationIsNotEvidenceOfAbsenceWhenInstalled)
{
    const auto absent = ReadNginxTlsServers(mContext);
    ASSERT_TRUE(absent.HasValue());
    EXPECT_THAT(absent.Value(), IsEmpty());

    mContext.SetSpecialFilePath("/usr/sbin/nginx", mContext.MakeTempfile("present"));
    const auto installed = ReadNginxTlsServers(mContext);
    ASSERT_FALSE(installed.HasValue());
    EXPECT_EQ(ENOTSUP, installed.Error().code);
}

TEST_F(NginxTlsTest, OnlyHttpTlsListenersCount)
{
    const auto result = Read(R"(
        events {}
        http {
            # server { listen 443 ssl; }
            upstream backend { server 127.0.0.1:443; }
            map $host $cert { default "listen 443 ssl;"; }
            ssl_certificate /unused.crt;
            server {
                listen 443;
                server_name ssl;
                location / {
                    proxy_ssl_certificate /client.crt;
                    return 200 "quoted \"} # { listen 443 ssl;\"";
                }
            }
        } # no newline)");
    ASSERT_TRUE(result.HasValue());
    EXPECT_THAT(result.Value(), IsEmpty());
}

TEST_F(NginxTlsTest, CollectsSharedSocketVhostsAndLateHttpDefaultsWithoutOpeningCertificateOrKey)
{
    EXPECT_CALL(mContext, OpenExistingFile(testing::_, testing::_)).Times(testing::AnyNumber());
    EXPECT_CALL(mContext, OpenExistingFile(testing::StrEq("/secret.key"), testing::_)).Times(0);
    EXPECT_CALL(mContext, OpenExistingFile(testing::StrEq("/public.crt"), testing::_)).Times(0);
    const auto result = Read(R"(
        http {
            server {
                listen 0.0.0.0:8443;
                ssl_certificate "certs/alternate #1.crt";
                ssl_certificate /alternate-2.crt;
                ssl_ecdh_curve LocalCurve;
            }
            server { listen 80; }
            server {
                listen 8443 # flags follow
                    ssl default_server;
                listen [::]:8443 ssl http2 ipv6only=on;
            }
            ssl_certificate /public.crt;
            ssl_certificate_key /secret.key;
            ssl_ecdh_curve 'Curve-1:Curve_2';
            ssl_conf_command SignatureAlgorithms "RSA+SHA256:ecdsa_secp256r1_sha256";
        })");
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(2U, result->size());
    EXPECT_THAT(result.Value()[0].certificates, ElementsAre("/etc/nginx/certs/alternate #1.crt", "/alternate-2.crt"));
    EXPECT_THAT(result.Value()[0].groups, ElementsAre("LocalCurve"));
    EXPECT_THAT(result.Value()[1].certificates, ElementsAre("/public.crt"));
    EXPECT_THAT(result.Value()[1].groups, ElementsAre("Curve-1", "Curve_2"));
    for (const auto& server : result.Value())
    {
        EXPECT_THAT(server.signatureAlgorithms, ElementsAre("RSA+SHA256", "ecdsa_secp256r1_sha256"));
    }
}

TEST_F(NginxTlsTest, CommandsOverrideTheCurveAndAreInheritedOnlyAsASet)
{
    const auto result = Read(R"(
        http {
            ssl on;
            ssl_ecdh_curve Fallback;
            ssl_conf_command Groups Group1:Group2;
            ssl_conf_command SignatureAlgorithms Sig1:Sig2;
            server { listen 8001; ssl_ecdh_curve Local; }
            server { listen 8002; ssl_conf_command ClientSignatureAlgorithms Client; }
            server { listen 8003; ssl_conf_command Groups Replaced; ssl_conf_command Curves LocalGroup; }
            server { listen 8004; ssl off; }
        })");
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(3U, result->size());
    EXPECT_THAT(result.Value()[0].groups, ElementsAre("Group1", "Group2"));
    EXPECT_THAT(result.Value()[0].signatureAlgorithms, ElementsAre("Sig1", "Sig2"));
    EXPECT_THAT(result.Value()[1].groups, ElementsAre("Fallback"));
    EXPECT_THAT(result.Value()[1].signatureAlgorithms, IsEmpty());
    EXPECT_THAT(result.Value()[2].groups, ElementsAre("LocalGroup"));
    EXPECT_THAT(result.Value()[2].signatureAlgorithms, IsEmpty());
}

TEST_F(NginxTlsTest, CapturesDhParameterBindingsAndTheLastEcGroupOverride)
{
    const auto result = Read(R"(
        http {
            ssl_conf_command Groups X25519MLKEM768;
            ssl_conf_command DHParameters /unread-dh.pem;
            server { listen 443 ssl; }
            server {
                listen 8443 ssl;
                ssl_conf_command Groups P-384;
                ssl_conf_command ECDHParameters prime256v1;
            }
            server { listen 9443 ssl; ssl_dhparam /other.pem; ssl_conf_command Groups P-521; }
        })");
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(3U, result->size());
    EXPECT_TRUE(result.Value()[0].customDhParameters);
    EXPECT_FALSE(result.Value()[1].customDhParameters);
    EXPECT_THAT(result.Value()[1].groups, ElementsAre("prime256v1"));
    EXPECT_TRUE(result.Value()[2].customDhParameters);
}

TEST_F(NginxTlsTest, ExpandsSortedGlobsSymlinksAndRepeatedRelativeIncludesInTheCurrentScope)
{
    const auto directory = mContext.GetTempdirPath() + "/sites-enabled";
    ASSERT_EQ(0, mkdir(directory.c_str(), 0700));
    mContext.SetSpecialFilePath("/etc/nginx/sites-enabled", directory);
    mContext.SetSpecialFilePath("/etc/nginx/conf.d", mContext.GetTempdirPath() + "/absent");
    mContext.SetSpecialFilePath("/etc/nginx/snippets/tls.conf", mContext.MakeTempfile("listen 443 ssl; ssl_conf_command Groups Group;"));
    const auto site = mContext.MakeTempfile("server { include snippets/tls.conf; ssl_certificate second.crt; }");
    ASSERT_EQ(0, symlink(site.c_str(), (directory + "/20-site.conf").c_str()));
    std::ofstream(directory + "/10-site.conf") << "server { include snippets/tls.conf; ssl_certificate first.crt; }";
    std::ofstream(directory + "/.hidden.conf") << "}";
    std::ofstream(directory + "/backup.bak") << "}";
    const auto result = Read(R"(http { include /etc/nginx/conf.d/*.conf; include "sites-enabled/*.conf"; })");
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(2U, result->size());
    EXPECT_THAT(result.Value()[0].certificates, ElementsAre("/etc/nginx/first.crt"));
    EXPECT_THAT(result.Value()[1].certificates, ElementsAre("/etc/nginx/second.crt"));
    EXPECT_THAT(result.Value()[0].groups, ElementsAre("Group"));
    EXPECT_THAT(result.Value()[1].groups, ElementsAre("Group"));
}

TEST_F(NginxTlsTest, UnresolvedEvidenceNeverFallsBackOrRetainsAPartialList)
{
    const auto result = Read(R"(
        http {
            ssl_certificate /fallback.crt;
            ssl_ecdh_curve Fallback;
            server {
                listen 443 ssl;
                ssl_certificate /known.crt;
                ssl_certificate ${ssl_server_name}.crt;
                ssl_ecdh_curve auto;
            }
            server {
                listen 8443 ssl;
                ssl_certificate data:$cert;
                ssl_conf_command Groups Listed:DEFAULT;
            }
            server {
                listen 9443 ssl;
                ssl_conf_command Certificate /other.crt;
                ssl_conf_command Groups DEFAULT;
            }
        })");
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(3U, result->size());
    for (const auto& server : result.Value())
    {
        EXPECT_THAT(server.groups, IsEmpty());
        EXPECT_THAT(server.signatureAlgorithms, IsEmpty());
        EXPECT_THAT(server.certificates, IsEmpty());
    }
}

TEST_F(NginxTlsTest, RejectsMalformedAndUnsupportedSyntaxWithoutDisclosingValues)
{
    for (const std::string config : {"http { server { listen 443 ssl; }", "http { server { listen 443 ssl } }",
             "http { server { listen 443 ssl; ssl_certificate 'private-value; } }", "http { ssl_ecdh_curve A; ssl_ecdh_curve B; }",
             "http { server { listen 443 ssl; ssl_conf_command Groups A::B; } }", "http { ssl_certificate_key private-value extra; }"})
    {
        const auto result = Read(config);
        ASSERT_FALSE(result.HasValue());
        EXPECT_EQ(EINVAL, result.Error().code);
        EXPECT_EQ(std::string::npos, result.Error().message.find("private-value"));
    }
    for (const std::string config : {"stream { server { listen 443 ssl; } }", "http { include $dynamic; }", "http { include sites/*/*.conf; }",
             "http { server { listen 443 quic; } }", "http { server { listen private-value:443 ssl; } }",
             "http { server { listen 443 ssl; ssl_conf_command Groups A:?private-value; } }", "http { ssl_certificate_by_lua_file private-value; }"})
    {
        const auto result = Read(config);
        ASSERT_FALSE(result.HasValue());
        EXPECT_EQ(ENOTSUP, result.Error().code);
        EXPECT_EQ(std::string::npos, result.Error().message.find("private-value"));
    }
}

TEST_F(NginxTlsTest, IncompleteIncludesCannotReturnPartialServersOrCloseOuterScopes)
{
    const std::string config = "http { server { listen 443 ssl; } include extra.conf; }";
    mContext.SetSpecialFilePath("/etc/nginx/extra.conf", mContext.GetTempdirPath() + "/missing-extra");
    const auto missing = Read(config);
    ASSERT_FALSE(missing.HasValue());
    EXPECT_EQ(ENOENT, missing.Error().code);

    mContext.SetSpecialFilePath("/etc/nginx/extra.conf", mContext.MakeTempfile("}"));
    const auto closing = Read(config);
    ASSERT_FALSE(closing.HasValue());
    EXPECT_EQ(EINVAL, closing.Error().code);

    mContext.SetSpecialFilePath("/etc/nginx/extra.conf", mContext.MakeTempfile("include extra.conf;"));
    const auto cycle = Read(config);
    ASSERT_FALSE(cycle.HasValue());
    EXPECT_EQ(E2BIG, cycle.Error().code);
}
} // namespace
