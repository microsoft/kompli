#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Build the standalone, audit-only transition and readiness definitions offline."""

import json
from pathlib import Path
import sys


STATEMENT = "https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography"
TIMELINES = "https://csrc.nist.gov/projects/crypto-transitions/timelines"
TARGETS = {
    "ubuntu": ("24.04", "/etc/ssl/openssl.cnf"),
    "rhel": ("9.*", "/etc/pki/tls/openssl.cnf"),
}


def rule(identifier, name, title, priority, audit, rationale, fix, evidence="configuration"):
    return {
        "id": identifier,
        "ruleId": "kompli." + identifier.lower(),
        "ruleName": name,
        "title": title,
        "tags": ["priority:" + priority, "surface:" + identifier.split(".")[1].lower(), "evidence:" + evidence],
        "metadata": {
            "description": title,
            "rationale": rationale,
            "fixtext": fix,
            "references": STATEMENT + " " + TIMELINES,
        },
        "payload": {"audit": audit},
    }


def compare(procedure, values, operation="all_in", **fields):
    return {procedure: dict(fields, operation=operation, values=",".join(values))}


def ssh_types(*names):
    return [token for name in names for token in (name, name + "-cert-v01@openssh.com")]


SSH_DSA = ssh_types("ssh-dss")
SSH_TARGET_EC = ssh_types("ssh-ed25519", "ecdsa-sha2-nistp256") + [
    name + suffix
    for name in ("sk-ssh-ed25519", "sk-ecdsa-sha2-nistp256", "webauthn-sk-ecdsa-sha2-nistp256")
    for suffix in ("@openssh.com", "-cert-v01@openssh.com")
]
SSH_OTHER_EC = ssh_types("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521") + [
    name + suffix
    for name in ("sk-ecdsa-sha2-nistp384", "webauthn-sk-ecdsa-sha2-nistp384")
    for suffix in ("@openssh.com", "-cert-v01@openssh.com")
]
SSH_HYBRID_SIGNATURES = ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384", "ssh-mldsa44-ed25519-cert", "ssh-mldsa87-p384-cert"]
SSH_SIGNATURES = ssh_types("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512") + SSH_OTHER_EC + SSH_HYBRID_SIGNATURES
SSH_MLKEM = ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"]
SSH_KEX = SSH_MLKEM + [
    "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
    "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
]
SSH_DH = ["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256"]
SSH_EC = ["ecdh-sha2-nistp256", "curve25519-sha256", "curve25519-sha256@libssh.org"]
GSS_KEX = ["gss-group14-sha1-", "gss-group14-sha256-", "gss-group16-sha512-"]

MLKEM = ["MLKEM512", "MLKEM768", "MLKEM1024"]
TLS_MLKEM = MLKEM + ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
TLS_GROUPS = TLS_MLKEM + ["P-384", "secp384r1", "P-521", "secp521r1"] + [
    "ffdhe" + size for size in ("2048", "3072", "4096", "6144", "8192")
]
MLDSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
SLHDSA = ["SLH-DSA-" + family + "-" + strength + variant
          for family in ("SHA2", "SHAKE") for strength in ("128", "192", "256") for variant in ("s", "f")]
PQ_KEYS = MLDSA + SLHDSA
TLS_SIGNATURES = [
    scheme + size
    for scheme in ("rsa_pss_rsae_sha", "rsa_pss_pss_sha", "RSA-PSS+SHA")
    for size in ("256", "384", "512")
] + ["ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512", "mldsa44", "mldsa65", "mldsa87"] + PQ_KEYS
TLS_HASH_SIZES = ("1", "224", "256", "384", "512")
TLS_SIGNATURES += ["RSA+SHA"] + [prefix + size for prefix in ("rsa_pkcs1_sha", "RSA+SHA") for size in TLS_HASH_SIZES]
TLS_DSA = ["DSA", "DSA+SHA"] + [prefix + size for prefix in ("dsa_sha", "DSA+SHA") for size in TLS_HASH_SIZES]
# Each tier is independent: for example, a DSA-only finding is not an EC finding.
TLS_CHECKS = (
    ("Groups", "key exchange groups", "Groups", "groups", TLS_GROUPS, "all_in", "accelerated"),
    ("EcSignatures", "EC signature choices", "SignatureAlgorithms", "signatureAlgorithms", TLS_SIGNATURES + TLS_DSA, "all_in", "accelerated"),
    ("DsaSignatures", "DSA signature exclusions", "SignatureAlgorithms", "signatureAlgorithms", TLS_DSA, "none_in", "immediate"),
    ("DhParameters", "custom DH parameter bindings", "DHParameters", "dhParameters", ["none"], "all_in", "immediate"),
)


def ssh_checks(distro, *checks):
    unit = "ssh.service" if distro == "ubuntu" else "sshd.service"
    return {"allOf": [*checks, {"SshdStartup": {"unit": unit}}]}


def ssh_rules(distro):
    for role, option in (("Host", "hostkeyalgorithms"), ("User", "pubkeyacceptedalgorithms"),
                         ("CA", "casignaturealgorithms"), ("HostBased", "hostbasedacceptedalgorithms")):
        for number, family, label, priority, allowed in (
            ("01", "Dsa", "DSA", "immediate", SSH_SIGNATURES + SSH_TARGET_EC),
            ("02", "Ec", "targeted classical EC", "accelerated", SSH_SIGNATURES + SSH_DSA),
        ):
            checks = [compare("SshdAlgorithm", allowed, option=option)]
            if role != "Host":
                checks.append(compare("SshdAlgorithm", allowed, option=option, conditional="true"))
            yield rule(
                "PQC.SSH." + number + "." + role.lower(), "CheckSsh" + role + family,
                "Exclude " + label + " signatures from SSH " + option, priority,
                ssh_checks(distro, *checks),
                "Every listed alternative matters, including certificate and security-key forms. Unknown names require review.",
                "Review the effective " + option + " and its overrides. Confirm replacement credentials before changing access.",
            )
    for number, family, priority, other, gss_other in (
        ("03", "Ec", "accelerated", SSH_DH, ["gss-group1-sha1-", "gss-gex-sha1-"]),
        ("04", "Dh", "immediate", SSH_EC, ["gss-nistp256-sha256-", "gss-curve25519-sha256-"]),
    ):
        gss = {"anyOf": [
            compare("SshdAlgorithm", ["no"], option="gssapikeyexchange"),
            {"allOf": [
                compare("SshdAlgorithm", ["yes"], option="gssapikeyexchange"),
                compare("SshdAlgorithm", GSS_KEX + gss_other, option="gssapikexalgorithms"),
            ]},
        ]}
        yield rule(
            "PQC.SSH." + number, "CheckSsh" + family + "KeyExchange",
            "Restrict SSH " + family.upper() + " key exchanges including GSSAPI fallbacks", priority,
            ssh_checks(distro, compare("SshdAlgorithm", SSH_KEX + other, option="kexalgorithms"), gss),
            "Offering an ML-KEM hybrid does not remove classical fallbacks. Variable DH groups are not proven by name.",
            "Review KexAlgorithms and GSSAPIKexAlgorithms with clients. Test a separate administrative connection first.",
        )
    for number, family, priority, other in (("01", "Dsa", "immediate", SSH_TARGET_EC), ("02", "Ec", "accelerated", SSH_DSA)):
        yield rule(
            "PQC.KEY." + number, "CheckSsh" + family + "HostKeys",
            "Exclude targeted " + family.upper() + " public host keys and certificates", priority,
            ssh_checks(distro, compare("SshHostKeyAlgorithm", ssh_types("ssh-rsa") + SSH_OTHER_EC + SSH_HYBRID_SIGNATURES + other)),
            "Allowed signature names alone do not inventory host key material. Public key type is not a signature hash.",
            "Review each HostKey public sidecar and HostCertificate, including the issuer. Plan rotation and client trust updates.",
            "public-key",
        )


def ike_rules():
    deprecated = ["modp768", "modp1024", "modp1536", "modp1024s160", "modp2048s224", "modp2048s256", "modpnull"]
    other = ["modp2048", "modp3072", "modp4096", "modp6144", "modp8192", "ecp384", "ecp521"] + MLKEM
    for scope in ("ike", "child"):
        yield rule(
            "PQC.IKE.01." + scope, "Check" + scope.title() + "DhGroups",
            "Exclude deprecated DH groups from strongSwan " + scope + " proposals", "immediate",
            compare("IkeProposal", deprecated, "none_in", scope=scope),
            "IKE groups 22, 23 and 24 are distinct from ordinary MODP groups of similar size.",
            "Review inherited proposals and remove deprecated alternatives, including those used on rekey.",
        )
        yield rule(
            "PQC.IKE.02." + scope, "Check" + scope.title() + "EcGroups",
            "Check strongSwan " + scope + " proposals for targeted EC groups", "accelerated",
            compare("IkeProposal", other + deprecated + (["none"] if scope == "child" else []), scope=scope),
            "Every key-exchange component must be accounted for. No separate child exchange is not evidence of PQC.",
            "Set explicit reviewed proposals for each connection and child. Validate peer compatibility before deployment.",
        )


def policy_rules(distro):
    numbers = {"Groups": "01", "EcSignatures": "02", "DhParameters": "04", "DsaSignatures": "05"}
    for label, title, option, _, values, operation, priority in TLS_CHECKS:
        yield rule(
            "PQC.POLICY." + numbers[label], "CheckOpenSsl" + label,
            "Check OpenSSL system defaults for " + title, priority,
            compare("CryptoPolicy", values, operation, format="openssl", path=TARGETS[distro][1], option=option),
            "Capabilities and cipher suites do not establish an effective list. Implicit defaults and custom DH parameters require review.",
            "Review the linked OpenSSL system defaults and includes, then verify application overrides separately.",
        )
    if distro == "rhel":
        state = "/etc/crypto-policies/state/CURRENT.pol"
        groups = ["SECP384R1", "SECP521R1", "MLKEM768-X25519", "P256-MLKEM768", "P384-MLKEM1024",
                  "MLKEM1024-X448"] + MLKEM + ["FFDHE-" + size for size in ("2048", "3072", "4096", "6144", "8192")]
        hashes = ["SHA1"] + [family + size for family in ("SHA2-", "SHA3-") for size in ("224", "256", "384", "512")]
        sign = [prefix + digest for prefix in ("RSA-", "RSA-PSS-", "RSA-PSS-RSAE-") for digest in hashes]
        dsa = ["DSA-" + digest for digest in hashes]
        for key, option, values, operation in (
            ("group", "group", groups, "all_in"),
            ("sign", "sign", sign + dsa + PQ_KEYS + ["MLDSA44", "MLDSA65", "MLDSA87"], "all_in"),
            ("dsa", "sign", dsa, "none_in"),
        ):
            yield rule(
                "PQC.POLICY.03." + key, "CheckRhelPolicy" + key.title(),
                "Check expanded RHEL crypto-policies " + key + " settings", "immediate" if key == "dsa" else "accelerated",
                compare("CryptoPolicy", values, operation, format="crypto-policies", path=state, option=option),
                "Global and scoped lists can differ. Generic ECDSA hashes do not prove that only P-384 or P-521 is permitted.",
                "Review the selected system policy and subpolicies, regenerate backends and check application opt-outs.",
            )


def tls_rules():
    numbers = {"Groups": "01", "EcSignatures": "02", "DsaSignatures": "03", "DhParameters": "04"}
    for label, title, _, option, values, operation, priority in TLS_CHECKS:
        yield rule(
            "PQC.TLS." + numbers[label], "CheckNginx" + label,
            "Check nginx HTTP TLS " + title + " on every virtual server", priority,
            compare("NginxTlsOption", values, operation, option=option),
            "TLS versions and cipher suites do not prove permitted groups or signatures. Custom DH parameters require review.",
            "Review inherited and local TLS directives on every listener. Resolve dynamic or provider defaults separately.",
        )
    keys = ["RSA", "RSA-PSS", "P-384", "P-521", "DSA"] + PQ_KEYS
    yield rule(
        "PQC.X509.01", "CheckTlsLeafKeys", "Exclude targeted EC keys from nginx leaf certificates", "accelerated",
        compare("X509Algorithm", keys, field="subject"),
        "A leaf key and the certificate's signing key may use different algorithms.",
        "Inventory service certificates and plan replacement of targeted keys before removing old bindings.", "public-key",
    )
    yield rule(
        "PQC.X509.02", "CheckTlsSigningKeys", "Exclude targeted EC signing keys from nginx chains", "accelerated",
        compare("X509Algorithm", keys + ["ML-DSA", "SLH-DSA"], field="issuer"),
        "An ECDSA signature hash does not identify the issuer curve. Other unambiguous families can be read from the signature.",
        "Review signing authorities and trust anchors separately. Do not serve a root certificate just to satisfy this check.",
        "public-key",
    )
    yield rule(
        "PQC.X509.03", "CheckTlsDsa", "Exclude DSA leaf keys and signatures from nginx chains", "immediate",
        {"allOf": [
            compare("X509Algorithm", ["DSA"], "none_in", field="subject"),
            compare("X509Algorithm", ["DSA"], "none_in", field="signature"),
        ]},
        "DSA is a different family from ECDSA, ML-DSA and SLH-DSA.",
        "Replace DSA credentials used for active service authentication.",
        "public-key",
    )


def review(identifier, name, title, priority, scope):
    reference = "^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}$"
    audit = {"allOf": [
        {"ReviewField": {"name": "outcome", "value": "$OUTCOME", "pattern": "^clear$"}},
        {"ReviewField": {"name": "evidence reference", "value": "$REFERENCE", "pattern": reference}},
        {"ReviewExpiry": {"date": "$EXPIRES"}},
    ]}
    entry = rule(
        identifier, name, title, priority, audit, scope,
        "Record a scoped owner review. Use clear only with affirmative evidence, a non-sensitive reference and a valid expiry.",
        "attested",
    )
    parameters = {
        "OUTCOME": ("unreviewed", "^(unreviewed|present|clear)$"),
        "REFERENCE": ("", "^$|" + reference),
        "EXPIRES": ("", "^$|^[0-9]{4}-[0-9]{2}-[0-9]{2}$"),
    }
    entry["parameterMetadata"] = {
        key: {"type": "string", "default": default, "validationRegex": pattern}
        for key, (default, pattern) in parameters.items()
    }
    entry["payload"]["parameters"] = {key: field["default"] for key, field in entry["parameterMetadata"].items()}
    return entry


def transition(distro):
    yield from ssh_rules(distro)
    yield from ike_rules()
    yield from policy_rules(distro)
    yield from tls_rules()
    yield review(
        "PQC.REVIEW.01", "ReviewPairingCryptography", "Owner review: exclude pairing-based cryptography", "immediate",
        "Review application, identity and vendor inventories for pairing-based schemes. A missing package is not proof of absence.",
    )
    yield review(
        "PQC.REVIEW.02", "ReviewOtherCryptography", "Owner review: account for other services, clients and trust infrastructure",
        "accelerated",
        "Check remaining cryptographic dependencies, overrides, credentials, updates and external signing systems. "
        "Prioritize exposed assets, long-lived secrets and hard-to-replace trust roots.",
    )


def readiness(distro):
    for surface, name, title, audit in (
        ("SSH", "Ssh", "OpenSSH enables an ML-KEM hybrid", ssh_checks(distro, compare("SshdAlgorithm", SSH_MLKEM, "any_in", option="kexalgorithms"))),
        ("TLS", "Nginx", "Each nginx HTTP TLS server enables ML-KEM", compare("NginxTlsOption", TLS_MLKEM, "any_in", option="groups")),
        ("IKE", "Ike", "At least one strongSwan IKE proposal includes ML-KEM", compare("IkeProposal", MLKEM, "any_in", scope="ike")),
        ("X509", "Certificate", "Configured nginx leaf keys use ML-DSA or SLH-DSA", compare("X509Algorithm", PQ_KEYS, field="subject")),
    ):
        yield rule(
            "PQC." + surface + ".READY", "Check" + name + "Readiness", title, "readiness", audit,
            "Availability does not prove exclusive use, peer support, trust validation or actual negotiation.",
            "Review support for NIST FIPS 203, 204 or 205 as appropriate to the role and plan a compatible migration.",
            "public-key" if surface == "X509" else "configuration",
        )


def generate(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for distro, (version, _) in TARGETS.items():
        for profile, rules in (("transition", transition(distro)), ("readiness", readiness(distro))):
            name = "pqc-{}-{}-{}".format(profile, distro, version.rstrip(".*"))
            document = {
                "apiVersion": "v1",
                "kind": "BenchmarkDefinition",
                "metadata": {
                    "name": name,
                    "labels": {"framework": "kompli-pqc-" + profile, "distribution": distro, "distributionVersion": version},
                    "annotations": {"benchmarkVersion": "2026-12-30"},
                },
                "spec": {"version": "0.1.0", "rules": list(rules)},
            }
            (directory / (name + ".benchmark.json")).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
