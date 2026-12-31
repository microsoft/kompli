// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <MockContext.h>
#include <TlsAlgorithm.h>
#include <cerrno>
#include <gtest/gtest.h>
#include <memory>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <parsers/CertificateAlgorithms.h>
#include <string>
#include <vector>

namespace
{
using Kompli::ReadCertificateAlgorithms;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

struct PublicCertificate
{
    std::string pem;
    std::string der;

    void Issue(EVP_PKEY* subject, EVP_PKEY* signer, const EVP_MD* digest = EVP_sha256(), const char* keyOid = nullptr)
    {
        ASSERT_NE(nullptr, subject);
        ASSERT_NE(nullptr, signer);
        std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
        ASSERT_NE(nullptr, cert);
        ASSERT_EQ(1, ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), (subject == signer) ? 1 : 2));
        ASSERT_EQ(1, ASN1_TIME_set_string_X509(X509_getm_notBefore(cert.get()), "200101000000Z"));
        ASSERT_EQ(1, ASN1_TIME_set_string_X509(X509_getm_notAfter(cert.get()), "210101000000Z"));
        const unsigned char issuer[] = "issuer";
        const unsigned char leaf[] = "leaf";
        ASSERT_EQ(1, X509_NAME_add_entry_by_txt(X509_get_subject_name(cert.get()), "CN", MBSTRING_ASC, (subject == signer) ? issuer : leaf, -1, -1, 0));
        ASSERT_EQ(1, X509_NAME_add_entry_by_txt(X509_get_issuer_name(cert.get()), "CN", MBSTRING_ASC, issuer, -1, -1, 0));
        ASSERT_EQ(1, X509_set_pubkey(cert.get(), subject));
        if (keyOid)
        {
            std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> oid(OBJ_txt2obj(keyOid, 1), ASN1_OBJECT_free);
            ASSERT_NE(nullptr, oid);
            ASSERT_EQ(1, X509_PUBKEY_set0_param(X509_get_X509_PUBKEY(cert.get()), oid.get(), V_ASN1_UNDEF, nullptr, nullptr, 0));
            oid.release();
        }
        ASSERT_GT(X509_sign(cert.get(), signer, digest), 0);

        std::unique_ptr<BIO, decltype(&BIO_free)> buffer(BIO_new(BIO_s_mem()), BIO_free);
        ASSERT_NE(nullptr, buffer);
        ASSERT_EQ(1, PEM_write_bio_X509(buffer.get(), cert.get()));
        char* data = nullptr;
        const auto size = BIO_get_mem_data(buffer.get(), &data);
        ASSERT_GT(size, 0);
        pem.assign(data, size);
        const int length = i2d_X509(cert.get(), nullptr);
        ASSERT_GT(length, 0);
        der.resize(length);
        auto* output = reinterpret_cast<unsigned char*>(&der[0]);
        ASSERT_EQ(length, i2d_X509(cert.get(), &output));
    }
};

class CertificateAlgorithmsTest : public testing::Test
{
protected:
    PublicCertificate issuer;
    PublicCertificate leaf;

    void SetUp() override
    {
        Key signer(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp384r1"), EVP_PKEY_free);
        Key subject(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
        ASSERT_NO_FATAL_FAILURE(issuer.Issue(signer.get(), signer.get()));
        ASSERT_NO_FATAL_FAILURE(leaf.Issue(subject.get(), signer.get()));
    }
};

TEST_F(CertificateAlgorithmsTest, PreservesLeafFirstOrderAndUsesTheVerifiedIssuerCurveRatherThanTheDigest)
{
    const auto result = ReadCertificateAlgorithms(" \r\n" + leaf.pem + "\n" + issuer.pem);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(2U, result.Value().size());
    EXPECT_EQ("P-256", result.Value()[0].subject);
    EXPECT_EQ("P-384", result.Value()[0].issuer);
    EXPECT_EQ("ECDSA", result.Value()[0].signature);
    EXPECT_EQ("P-384", result.Value()[1].subject);
    EXPECT_EQ("P-384", result.Value()[1].issuer);
    EXPECT_EQ("ECDSA", result.Value()[1].signature);
}

TEST_F(CertificateAlgorithmsTest, ReadsSingleDerCertificateWithoutInventingAnIssuer)
{
    const auto result = ReadCertificateAlgorithms(leaf.der);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(1U, result.Value().size());
    EXPECT_EQ("P-256", result.Value()[0].subject);
    EXPECT_TRUE(result.Value()[0].issuer.empty());
    EXPECT_EQ("ECDSA", result.Value()[0].signature);
}

TEST_F(CertificateAlgorithmsTest, AuditsTheBoundLeafAndIssuerIndependently)
{
    testing::NiceMock<MockContext> context;
    Kompli::IndicatorsTree indicators;
    indicators.Push("certificate");
    context.SetSpecialFilePath("/etc/nginx/nginx.conf", context.MakeTempfile("http { server { listen 443 ssl; ssl_certificate /test-chain; } }"));
    context.SetSpecialFilePath("/test-chain", context.MakeTempfile(leaf.pem + issuer.pem));
    const auto subject = Kompli::AuditX509Algorithm({"subject", "all_in", "P-384"}, indicators, context);
    const auto signer = Kompli::AuditX509Algorithm({"issuer", "all_in", "P-384"}, indicators, context);
    ASSERT_TRUE(subject && signer);
    EXPECT_EQ(Kompli::Status::NonCompliant, subject.Value());
    EXPECT_EQ(Kompli::Status::Compliant, signer.Value());
    context.SetSpecialFilePath("/test-chain", context.MakeTempfile(leaf.pem));
    const auto missing = Kompli::AuditX509Algorithm({"issuer", "none_in", "P-256"}, indicators, context);
    ASSERT_TRUE(missing.HasValue());
    EXPECT_EQ(Kompli::Status::NonCompliant, missing.Value());
}

TEST_F(CertificateAlgorithmsTest, MatchingIssuerNameWithoutAValidSignatureIsInsufficient)
{
    Key other(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp521r1"), EVP_PKEY_free);
    PublicCertificate unrelated;
    ASSERT_NO_FATAL_FAILURE(unrelated.Issue(other.get(), other.get()));
    const auto result = ReadCertificateAlgorithms(leaf.pem + unrelated.pem);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(2U, result.Value().size());
    EXPECT_TRUE(result.Value()[0].issuer.empty());
    EXPECT_EQ("P-521", result.Value()[1].issuer);
}

TEST(CertificateSignatureTest, SeparatesSigningFamilyFromKeyAgreementSubject)
{
    Key signer(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
    Key subject(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free);
    PublicCertificate leaf;
    PublicCertificate issuer;
    ASSERT_NO_FATAL_FAILURE(leaf.Issue(subject.get(), signer.get(), nullptr));
    ASSERT_NO_FATAL_FAILURE(issuer.Issue(signer.get(), signer.get(), nullptr));
    const auto result = ReadCertificateAlgorithms(leaf.pem + issuer.pem);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(2U, result.Value().size());
    EXPECT_EQ("X25519", result.Value()[0].subject);
    EXPECT_EQ("Ed25519", result.Value()[0].issuer);
    EXPECT_EQ("Ed25519", result.Value()[0].signature);

    testing::NiceMock<MockContext> context;
    Kompli::IndicatorsTree indicators;
    indicators.Push("certificate");
    context.SetSpecialFilePath("/etc/nginx/nginx.conf", context.MakeTempfile("http { server { listen 443 ssl; ssl_certificate /leaf; } }"));
    context.SetSpecialFilePath("/leaf", context.MakeTempfile(leaf.pem));
    const auto missingRoot = Kompli::AuditX509Algorithm({"issuer", "all_in", "Ed25519"}, indicators, context);
    ASSERT_TRUE(missingRoot.HasValue());
    EXPECT_EQ(Kompli::Status::Compliant, missingRoot.Value());
    EXPECT_NE(std::string::npos, indicators.Back().indicators.back().message.find("issuer not verified"));
}

TEST(CertificateSignatureTest, DistinguishesKeyVariantsFromTheirSigningFamilies)
{
    const struct
    {
        const char* key;
        const char* family;
        const EVP_MD* digest;
    } algorithms[] = {
        {"RSA-PSS", "RSA-PSS", EVP_sha256()},
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
        {"ML-DSA-44", "ML-DSA", nullptr},
        {"SLH-DSA-SHA2-128f", "SLH-DSA", nullptr},
#endif
    };
    for (const auto& algorithm : algorithms)
    {
        SCOPED_TRACE(algorithm.key);
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(EVP_PKEY_CTX_new_from_name(nullptr, algorithm.key, nullptr), EVP_PKEY_CTX_free);
        ASSERT_NE(nullptr, context);
        ASSERT_EQ(1, EVP_PKEY_keygen_init(context.get()));
        EVP_PKEY* generated = nullptr;
        ASSERT_EQ(1, EVP_PKEY_generate(context.get(), &generated));
        Key key(generated, EVP_PKEY_free);
        PublicCertificate certificate;
        ASSERT_NO_FATAL_FAILURE(certificate.Issue(key.get(), key.get(), algorithm.digest));
        const auto result = ReadCertificateAlgorithms(certificate.der);
        ASSERT_TRUE(result.HasValue());
        ASSERT_EQ(1U, result.Value().size());
        EXPECT_EQ(algorithm.key, result.Value()[0].subject);
        EXPECT_EQ(algorithm.key, result.Value()[0].issuer);
        EXPECT_EQ(algorithm.family, result.Value()[0].signature);
    }
}

TEST(CertificateSignatureTest, UnknownPublicKeyDoesNotInheritTheSigningAlgorithm)
{
    Key signer(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
    PublicCertificate certificate;
    ASSERT_NO_FATAL_FAILURE(certificate.Issue(signer.get(), signer.get(), nullptr, "1.3.6.1.4.1.32473.1"));
    const auto result = ReadCertificateAlgorithms(certificate.der);
    ASSERT_TRUE(result.HasValue());
    ASSERT_EQ(1U, result.Value().size());
    EXPECT_EQ("unknown", result.Value()[0].subject);
    EXPECT_TRUE(result.Value()[0].issuer.empty());
    EXPECT_EQ("Ed25519", result.Value()[0].signature);
}

TEST_F(CertificateAlgorithmsTest, RejectsMalformedOrMixedInputWithoutReturningAPartialChain)
{
    const std::string other = "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n";
    auto trailingData = leaf.pem;
    trailingData.insert(trailingData.find("-----END CERTIFICATE-----"), "AAAA\n");
    const std::vector<std::string> invalid = {
        "",
        " \r\n",
        "unexpected\n" + leaf.pem,
        leaf.pem + "unexpected",
        leaf.pem + '\0',
        other + leaf.pem,
        leaf.pem + other,
        trailingData,
        leaf.pem + issuer.pem.substr(0, issuer.pem.size() - 8),
        leaf.pem + "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n",
        leaf.der.substr(0, leaf.der.size() - 1),
        leaf.der + '\0',
        leaf.der + issuer.der,
        leaf.der + issuer.pem,
        leaf.pem + issuer.der,
    };
    for (const auto& bytes : invalid)
    {
        const auto result = ReadCertificateAlgorithms(bytes);
        ASSERT_FALSE(result.HasValue());
        EXPECT_EQ(EBADMSG, result.Error().code);
        EXPECT_EQ(std::string::npos, result.Error().message.find("unexpected"));
    }
}

TEST_F(CertificateAlgorithmsTest, LimitsChainLengthAndInputSize)
{
    std::string chain;
    for (int i = 0; i < 17; ++i)
    {
        chain += issuer.pem;
    }
    for (const auto& bytes : {chain, std::string(1024 * 1024 + 1, ' ')})
    {
        const auto result = ReadCertificateAlgorithms(bytes);
        ASSERT_FALSE(result.HasValue());
        EXPECT_EQ(E2BIG, result.Error().code);
    }
}

TEST(CertificateSignatureTest, DoesNotLeaveParsingErrorsOnTheCallersOpenSslQueue)
{
    ERR_raise(ERR_LIB_USER, 1);
    const auto previous = ERR_peek_last_error();
    EXPECT_FALSE(ReadCertificateAlgorithms("0invalid").HasValue());
    EXPECT_EQ(previous, ERR_peek_last_error());
    ERR_clear_error();
}
} // namespace
