// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "CertificateAlgorithms.h"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <utility>

namespace Kompli
{
namespace
{
constexpr std::size_t MaxBytes = 1024 * 1024;
constexpr std::size_t MaxCertificates = 16;
constexpr char Begin[] = "-----BEGIN CERTIFICATE-----";
constexpr char End[] = "-----END CERTIFICATE-----";
constexpr char Whitespace[] = " \t\r\n";
using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;

struct ErrorMark
{
    ErrorMark()
    {
        ERR_set_mark();
    }
    ErrorMark(const ErrorMark&) = delete;
    ErrorMark& operator=(const ErrorMark&) = delete;
    ~ErrorMark()
    {
        // With no previous error to mark, this clears the initially empty queue.
        ERR_pop_to_mark();
    }
};

const char* KeyFamily(int nid)
{
    switch (nid)
    {
        case NID_rsa:
        case NID_rsaEncryption:
            return "RSA";
        case NID_rsassaPss:
            return "RSA-PSS";
        case NID_dsa_2:
        case NID_dsa:
            return "DSA";
        case NID_ED25519:
            return "Ed25519";
        case NID_ED448:
            return "Ed448";
        case NID_X25519:
            return "X25519";
        case NID_X448:
            return "X448";
        case NID_sm2:
            return "SM2";
        case NID_dhKeyAgreement:
        case NID_dhpublicnumber:
            return "DH";
        default:
            return nullptr;
    }
}

// NIST CSOR identifiers are stable even on OpenSSL versions predating these providers.
const char* NistAlgorithm(const ASN1_OBJECT* algorithm, bool signature)
{
    static constexpr struct
    {
        const char* oid;
        const char* key;
        const char* family;
    } names[] = {
        {"2.16.840.1.101.3.4.3.17", "ML-DSA-44", "ML-DSA"},
        {"2.16.840.1.101.3.4.3.18", "ML-DSA-65", "ML-DSA"},
        {"2.16.840.1.101.3.4.3.19", "ML-DSA-87", "ML-DSA"},
        {"2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s", "SLH-DSA"},
        {"2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f", "SLH-DSA"},
        {"2.16.840.1.101.3.4.4.1", "ML-KEM-512", "unknown"},
        {"2.16.840.1.101.3.4.4.2", "ML-KEM-768", "unknown"},
        {"2.16.840.1.101.3.4.4.3", "ML-KEM-1024", "unknown"},
    };
    char oid[32];
    if ((OBJ_length(algorithm) < sizeof(oid)) && (OBJ_obj2txt(oid, sizeof(oid), algorithm, 1) > 0))
    {
        for (const auto& name : names)
        {
            if (0 == std::strcmp(oid, name.oid))
            {
                return signature ? name.family : name.key;
            }
        }
    }
    return nullptr;
}

const char* SubjectKey(const X509* certificate)
{
    ASN1_OBJECT* algorithm = nullptr;
    if (1 != X509_PUBKEY_get0_param(&algorithm, nullptr, nullptr, nullptr, X509_get_X509_PUBKEY(certificate)))
    {
        return nullptr;
    }
    const int nid = OBJ_obj2nid(algorithm);
    const auto* key = X509_get0_pubkey(certificate);
    if (NID_X9_62_id_ecPublicKey == nid)
    {
        char group[80];
        if (!key || (1 != EVP_PKEY_get_group_name(key, group, sizeof(group), nullptr)))
        {
            return nullptr;
        }
        const int curve = OBJ_txt2nid(group);
        const auto* nist = EC_curve_nid2nist(curve);
        if (nist)
        {
            return nist;
        }
        return (NID_undef == curve) ? "unknown" : OBJ_nid2sn(curve);
    }
    const auto* family = KeyFamily(nid);
    if (!family)
    {
        family = NistAlgorithm(algorithm, false);
    }
    if (!family)
    {
        return "unknown";
    }
    // Older OpenSSL releases can identify a standardized OID without a decoder.
    return (key || (NID_undef == nid)) ? family : nullptr;
}

const char* SignatureFamily(const X509* certificate)
{
    const int signature = X509_get_signature_nid(certificate);
    if (NID_rsassaPss == signature)
    {
        return "RSA-PSS";
    }
    int nid = NID_undef;
    if (1 == OBJ_find_sigid_algs(signature, nullptr, &nid))
    {
        if (NID_X9_62_id_ecPublicKey == nid)
        {
            return "ECDSA";
        }
        const auto* family = KeyFamily(nid);
        if (family)
        {
            return family;
        }
    }
    const ASN1_OBJECT* algorithm = nullptr;
    X509_ALGOR_get0(&algorithm, nullptr, nullptr, X509_get0_tbs_sigalg(certificate));
    const auto* family = NistAlgorithm(algorithm, true);
    return family ? family : "unknown";
}

bool AppendDer(OSSL_LIB_CTX* context, const unsigned char* data, std::size_t size, std::vector<Certificate>& chain)
{
    X509* raw = X509_new_ex(context, nullptr);
    const auto* cursor = data;
    const bool decoded = raw && d2i_X509(&raw, &cursor, static_cast<long>(size));
    Certificate certificate(raw, X509_free);
    if (!decoded || (cursor != data + size))
    {
        return false;
    }
    const ASN1_BIT_STRING* signature = nullptr;
    const X509_ALGOR* algorithm = nullptr;
    X509_get0_signature(&signature, &algorithm, raw);
    if ((0 != X509_ALGOR_cmp(algorithm, X509_get0_tbs_sigalg(raw))) || (ASN1_STRING_length(signature) <= 0) ||
        (ASN1_STRING_length(X509_get0_pubkey_bitstr(raw)) <= 0))
    {
        return false;
    }
    // d2i also accepts BER and caches the original signed bytes. Require DER.
    if ((i2d_re_X509_tbs(raw, nullptr) <= 0) || (i2d_X509(raw, nullptr) != static_cast<int>(size)))
    {
        return false;
    }
    std::vector<unsigned char> canonical(size);
    auto* output = canonical.data();
    if ((i2d_X509(raw, &output) != static_cast<int>(size)) || (0 != std::memcmp(data, canonical.data(), size)))
    {
        return false;
    }
    chain.push_back(std::move(certificate));
    return true;
}

bool AppendPem(OSSL_LIB_CTX* context, const std::string& bytes, std::size_t& cursor, std::vector<Certificate>& chain)
{
    // Generic PEM readers can skip non-certificate blocks and trailing data.
    if (0 != bytes.compare(cursor, sizeof(Begin) - 1, Begin))
    {
        return false;
    }
    const auto start = cursor + sizeof(Begin) - 1;
    const auto end = bytes.find(End, start);
    if ((std::string::npos == end) || (('\n' != bytes[start]) && (0 != bytes.compare(start, 2, "\r\n"))) || ('\n' != bytes[end - 1]))
    {
        return false;
    }
    const auto after = end + sizeof(End) - 1;
    cursor = bytes.find_first_not_of(Whitespace, after);
    if ((std::string::npos != cursor) && (bytes.find('\n', after) >= cursor))
    {
        return false;
    }

    auto body = bytes.substr(start, end - start);
    body.erase(std::remove_if(body.begin(), body.end(), [](char c) { return ('\r' == c) || ('\n' == c); }), body.end());
    if (body.empty() || (0 != body.size() % 4))
    {
        return false;
    }
    std::vector<unsigned char> der(body.size());
    const int decoded = EVP_DecodeBlock(der.data(), reinterpret_cast<const unsigned char*>(body.data()), static_cast<int>(body.size()));
    const int length = decoded - ('=' == body.back()) - ('=' == body[body.size() - 2]);
    if (length <= 0)
    {
        return false;
    }
    std::vector<unsigned char> canonical(body.size() + 1);
    if ((EVP_EncodeBlock(canonical.data(), der.data(), length) != static_cast<int>(body.size())) || (0 != std::memcmp(body.data(), canonical.data(), body.size())))
    {
        return false;
    }
    return AppendDer(context, der.data(), static_cast<std::size_t>(length), chain);
}
} // namespace

Result<std::vector<CertificateAlgorithms>> ReadCertificateAlgorithms(const std::string& bytes)
{
    if (MaxBytes < bytes.size())
    {
        return Error("Certificate input size limit exceeded", E2BIG);
    }
    ErrorMark mark;
    std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> context(OSSL_LIB_CTX_new(), OSSL_LIB_CTX_free);
    if (!context)
    {
        return Error("Cannot initialize certificate reader", ENOMEM);
    }
    std::vector<Certificate> chain;
    if (!bytes.empty() && (0x30 == bytes.front()))
    {
        if (!AppendDer(context.get(), reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), chain))
        {
            return Error("Invalid DER certificate", EBADMSG);
        }
    }
    else
    {
        auto cursor = bytes.find_first_not_of(Whitespace);
        do
        {
            if (MaxCertificates == chain.size())
            {
                return Error("Certificate count limit exceeded", E2BIG);
            }
            if ((std::string::npos == cursor) || !AppendPem(context.get(), bytes, cursor, chain))
            {
                return Error("Invalid PEM certificate chain", EBADMSG);
            }
        } while (std::string::npos != cursor);
    }

    std::vector<CertificateAlgorithms> records;
    for (const auto& certificate : chain)
    {
        const auto* subject = SubjectKey(certificate.get());
        if (!subject)
        {
            return Error("Invalid certificate public key", EBADMSG);
        }
        records.push_back({subject, {}, SignatureFamily(certificate.get())});
    }
    for (std::size_t i = 0; i < chain.size(); ++i)
    {
        for (std::size_t j = 0; j < chain.size(); ++j)
        {
            if (0 != X509_NAME_cmp(X509_get_issuer_name(chain[i].get()), X509_get_subject_name(chain[j].get())))
            {
                continue;
            }
            ErrorMark verification;
            auto* key = X509_get0_pubkey(chain[j].get());
            if (key && (1 == X509_verify(chain[i].get(), key)))
            {
                records[i].issuer = records[j].subject;
                break;
            }
        }
    }
    return records;
}
} // namespace Kompli
