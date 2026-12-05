"""Classify cryptographic artefacts and apply Mosca's quantum-risk timeline."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Sequence

# Years until a cryptographically relevant quantum computer, used when the caller
# does not supply z. NIST migration guidance treats the early 2030s as the planning horizon.
DEFAULT_CRQC_YEARS = 10.0

SEVERITY_CRITICALITY = {
    "Critical": "High",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Pass": "Low",
}

# Ordered most-specific first. shelf_life is how long protected data must stay confidential (x).
# migration_years is how long a realistic enterprise cutover takes (y).
_PROFILES: List[Dict[str, Any]] = [
    {
        "pattern": re.compile(r"^(ML[-_ ]?KEM|KYBER)", re.I),
        "asset_type": "algorithm",
        "primitive": "kem",
        "mode": None,
        "parameter_set": "ML-KEM-768",
        "classical_security_level": 192,
        "nist_quantum_security_level": 3,
        "shelf_life_years": 15,
        "migration_years": 0,
        "compliance": "NIST FIPS 203",
        "alternative": "Keep ML-KEM-768; pair with AES-256-GCM.",
        "latency": "Ciphertext is about 1 KB. Handshake cost is acceptable for TLS.",
        "cost": "Needs an OpenSSL 3.5+ or equivalent PQC-capable library.",
    },
    {
        "pattern": re.compile(r"^(ML[-_ ]?DSA|DILITHIUM|SLH[-_ ]?DSA|SPHINCS\+)", re.I),
        "asset_type": "algorithm",
        "primitive": "signature",
        "mode": None,
        "parameter_set": "ML-DSA-65",
        "classical_security_level": 192,
        "nist_quantum_security_level": 3,
        "shelf_life_years": 15,
        "migration_years": 0,
        "compliance": "NIST FIPS 204 / FIPS 205",
        "alternative": "Keep ML-DSA for general signatures; use SLH-DSA where a hash-based fallback is required.",
        "latency": "ML-DSA signatures are a few kilobytes. SLH-DSA is slower and larger.",
        "cost": "Verifier and HSM firmware must support the chosen parameter set.",
    },
    {
        "pattern": re.compile(r"^AES[-_ ]?256[-_ ]?GCM$", re.I),
        "asset_type": "algorithm",
        "primitive": "ae",
        "mode": "gcm",
        "parameter_set": "256",
        "classical_security_level": 256,
        "nist_quantum_security_level": 5,
        "shelf_life_years": 15,
        "migration_years": 0.5,
        "compliance": "NIST SP 800-38D; CNSA 2.0 symmetric baseline",
        "alternative": "Retain AES-256-GCM. Exchange the key with ML-KEM-768.",
        "latency": "Negligible versus AES-128 on modern CPUs.",
        "cost": "Key rotation and KMS policy update.",
    },
    {
        "pattern": re.compile(r"^CHACHA20[-_ ]?POLY1305$", re.I),
        "asset_type": "algorithm",
        "primitive": "ae",
        "mode": "chacha20-poly1305",
        "parameter_set": "256",
        "classical_security_level": 256,
        "nist_quantum_security_level": 5,
        "shelf_life_years": 15,
        "migration_years": 0.5,
        "compliance": "RFC 8439",
        "alternative": "Retain ChaCha20-Poly1305 or AES-256-GCM.",
        "latency": "Often faster than AES on devices without AES-NI.",
        "cost": "Low if the TLS stack already offers the suite.",
    },
    {
        "pattern": re.compile(r"^(SHA[-_ ]?(384|512)|SHA3)", re.I),
        "asset_type": "algorithm",
        "primitive": "hash",
        "mode": None,
        "parameter_set": "384+",
        "classical_security_level": 192,
        "nist_quantum_security_level": 5,
        "shelf_life_years": 15,
        "migration_years": 0.5,
        "compliance": "FIPS 180-4 / FIPS 202",
        "alternative": "Retain SHA-384, SHA-512, or SHA-3.",
        "latency": "Negligible.",
        "cost": "Low.",
    },
    {
        "pattern": re.compile(r"^(3DES|TRIPLE[-_ ]?DES|DES[-_ ]?EDE)", re.I),
        "asset_type": "algorithm",
        "primitive": "block-cipher",
        "mode": "cbc",
        "parameter_set": "168",
        "classical_security_level": 112,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Deprecated (NIST SP 800-131A; Sweet32)",
        "alternative": "AES-256-GCM.",
        "latency": "AES-GCM is faster than 3DES.",
        "cost": "Configuration change and re-encryption of stored ciphertext.",
    },
    {
        "pattern": re.compile(r"^DES$", re.I),
        "asset_type": "algorithm",
        "primitive": "block-cipher",
        "mode": None,
        "parameter_set": "56",
        "classical_security_level": 56,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Broken (NIST withdrawn)",
        "alternative": "AES-256-GCM.",
        "latency": "AES-GCM is faster.",
        "cost": "Immediate replacement of the cipher and stored data.",
    },
    {
        "pattern": re.compile(r"^(RC4|ARC4)$", re.I),
        "asset_type": "algorithm",
        "primitive": "stream-cipher",
        "mode": None,
        "parameter_set": None,
        "classical_security_level": 0,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 5,
        "migration_years": 1,
        "compliance": "Prohibited (RFC 7465)",
        "alternative": "AES-256-GCM or ChaCha20-Poly1305.",
        "latency": "Replacement AEAD is comparable.",
        "cost": "Disable the suite and reissue configs.",
    },
    {
        "pattern": re.compile(r"^MD5$", re.I),
        "asset_type": "algorithm",
        "primitive": "hash",
        "mode": None,
        "parameter_set": "128",
        "classical_security_level": 0,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Broken for collisions",
        "alternative": "SHA-384 for new integrity and signature use.",
        "latency": "Negligible.",
        "cost": "Password stores need a slow KDF (bcrypt/scrypt/Argon2), not a raw hash swap.",
    },
    {
        "pattern": re.compile(r"^SHA[-_ ]?1$", re.I),
        "asset_type": "algorithm",
        "primitive": "hash",
        "mode": None,
        "parameter_set": "160",
        "classical_security_level": 0,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Disallowed for signatures (NIST SP 800-131A)",
        "alternative": "SHA-384.",
        "latency": "Negligible.",
        "cost": "Certificate and code-signing reissue.",
    },
    {
        "pattern": re.compile(r"^(TLS\s*1\.[01]|SSL|TLSV1)", re.I),
        "asset_type": "protocol",
        "primitive": "other",
        "mode": None,
        "parameter_set": "legacy",
        "classical_security_level": 0,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 7,
        "migration_years": 1,
        "compliance": "Deprecated protocol",
        "alternative": "TLS 1.3 with hybrid X25519 + ML-KEM-768.",
        "latency": "TLS 1.3 is typically one round trip.",
        "cost": "Disable legacy versions on load balancers and clients.",
    },
    {
        "pattern": re.compile(r"^TLS\s*1\.3$", re.I),
        "asset_type": "protocol",
        "primitive": "other",
        "mode": None,
        "parameter_set": "1.3",
        "classical_security_level": 128,
        "nist_quantum_security_level": 1,
        "shelf_life_years": 10,
        "migration_years": 2,
        "compliance": "Modern TLS; PQC hybrid still required for the key exchange",
        "alternative": "TLS 1.3 hybrid key exchange (X25519 + ML-KEM-768) and AES-256-GCM.",
        "latency": "Hybrid KEM adds about 1 KB to the handshake.",
        "cost": "Edge and library upgrade.",
    },
    {
        "pattern": re.compile(r"^(RSA[-_ ]?(512|768|1024)|DH[-_ ]?1024)$", re.I),
        "asset_type": "algorithm",
        "primitive": "pke",
        "mode": None,
        "parameter_set": "1024",
        "classical_security_level": 80,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 15,
        "migration_years": 3,
        "compliance": "Below NIST minimum key size and broken by Shor",
        "alternative": "Interim RSA-3072 only if required, then ML-KEM-768 and ML-DSA-65.",
        "latency": "ML-KEM-768 is faster than RSA-2048 key transport.",
        "cost": "Certificate reissue plus library and HSM support.",
    },
    {
        "pattern": re.compile(r"^RSA", re.I),
        "asset_type": "algorithm",
        "primitive": "pke",
        "mode": None,
        "parameter_set": "2048+",
        "classical_security_level": 112,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 15,
        "migration_years": 3,
        "compliance": "Classically acceptable at 2048+ bits; quantum-vulnerable (Shor)",
        "alternative": "Hybrid X25519+ML-KEM-768 for key establishment; ML-DSA-65 for signatures.",
        "latency": "ML-KEM encapsulation is small compared with RSA private-key operations.",
        "cost": "Highest for HSMs, code signing, and long-lived archives.",
    },
    {
        "pattern": re.compile(r"^(ECDSA|ED25519|P-256|P-384|X25519)$", re.I),
        "asset_type": "algorithm",
        "primitive": "signature",
        "mode": None,
        "parameter_set": "curve",
        "classical_security_level": 128,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 15,
        "migration_years": 3,
        "compliance": "Strong classically; quantum-vulnerable (Shor)",
        "alternative": "Hybrid X25519+ML-KEM-768 and ML-DSA-65.",
        "latency": "PQC signatures are larger than Ed25519.",
        "cost": "Protocol and certificate profile change.",
    },
    {
        "pattern": re.compile(r"^AES[-_ ]?(128|192)$", re.I),
        "asset_type": "algorithm",
        "primitive": "block-cipher",
        "mode": None,
        "parameter_set": "128",
        "classical_security_level": 128,
        "nist_quantum_security_level": 1,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Grover reduces AES-128 below a long-term margin",
        "alternative": "AES-256-GCM.",
        "latency": "Small difference on AES-NI hardware.",
        "cost": "Key-size and mode change.",
    },
    {
        "pattern": re.compile(r"^AES$", re.I),
        "asset_type": "algorithm",
        "primitive": "block-cipher",
        "mode": "unspecified",
        "parameter_set": "unspecified",
        "classical_security_level": 128,
        "nist_quantum_security_level": 1,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Key size and mode must be confirmed",
        "alternative": "AES-256-GCM. Do not use ECB.",
        "latency": "Negligible once the mode is fixed.",
        "cost": "Code review of every call site.",
    },
    {
        "pattern": re.compile(r"^SHA[-_ ]?256$", re.I),
        "asset_type": "algorithm",
        "primitive": "hash",
        "mode": None,
        "parameter_set": "256",
        "classical_security_level": 128,
        "nist_quantum_security_level": 2,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Acceptable; SHA-384 preferred for long-lived PQC signatures",
        "alternative": "SHA-384 for new long-term signatures.",
        "latency": "Negligible.",
        "cost": "Low.",
    },
    {
        "pattern": re.compile(r"^SHA$", re.I),
        "asset_type": "algorithm",
        "primitive": "hash",
        "mode": None,
        "parameter_set": "unspecified",
        "classical_security_level": 0,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 10,
        "migration_years": 1,
        "compliance": "Ambiguous; many APIs default to SHA-1",
        "alternative": "Name SHA-384 explicitly.",
        "latency": "Negligible.",
        "cost": "Call-site audit.",
    },
    {
        "pattern": re.compile(r"PRIVATE KEY", re.I),
        "asset_type": "related-crypto-material",
        "primitive": "other",
        "mode": None,
        "parameter_set": None,
        "classical_security_level": 0,
        "nist_quantum_security_level": 0,
        "shelf_life_years": 15,
        "migration_years": 1,
        "compliance": "Hard-coded key material",
        "alternative": "Move the key to a KMS or HSM and rotate it.",
        "latency": "No runtime latency change.",
        "cost": "Secret rotation and removal from source history.",
    },
]


def _lifetime_label(years: float) -> str:
    if years <= 3:
        return "Short"
    if years <= 10:
        return "Medium"
    return "Long"


def match_profile(algorithm: str) -> Dict[str, Any]:
    """Return classification metadata for one detected algorithm token."""
    token = (algorithm or "").strip()
    for profile in _PROFILES:
        if profile["pattern"].search(token):
            return profile
    return {
        "pattern": None,
        "asset_type": "algorithm",
        "primitive": "other",
        "mode": None,
        "parameter_set": None,
        "classical_security_level": None,
        "nist_quantum_security_level": None,
        "shelf_life_years": 10,
        "migration_years": 2,
        "compliance": "Unclassified — manual review",
        "alternative": "Compare with NIST SP 800-57 and FIPS 203/204/205.",
        "latency": "Depends on the chosen replacement.",
        "cost": "Requires a design review.",
    }


def evaluate_mosca(
    shelf_life_years: float,
    migration_years: float,
    crqc_years: float = DEFAULT_CRQC_YEARS,
) -> Dict[str, Any]:
    """Apply Mosca's inequality: migrate urgently when x + y > z.

    x is the confidentiality lifetime of the data, y is migration time,
    and z is the estimated years until a cryptographically relevant quantum computer.
    """
    x = float(shelf_life_years)
    y = float(migration_years)
    z = float(crqc_years)
    margin = z - (x + y)
    unsafe = x + y > z
    if unsafe and margin <= -5:
        category = "Immediate"
    elif unsafe:
        category = "High"
    elif margin < 3:
        category = "Watch"
    else:
        category = "Acceptable"

    if unsafe:
        explanation = (
            f"Mosca: shelf life ({x:g}y) + migration ({y:g}y) exceeds the {z:g}y "
            "CRQC horizon, so this data can be harvested now and decrypted later."
        )
    else:
        explanation = (
            f"Mosca: shelf life ({x:g}y) + migration ({y:g}y) still fits inside the "
            f"{z:g}y CRQC horizon (margin {margin:g}y)."
        )

    return {
        "x_shelf_life_years": x,
        "y_migration_years": y,
        "z_crqc_years": z,
        "margin_years": margin,
        "quantum_unsafe_in_time": unsafe,
        "mosca_category": category,
        "explanation": explanation,
    }


def annotate_findings(
    findings: Sequence[Dict[str, Any]],
    crqc_years: float = DEFAULT_CRQC_YEARS,
) -> List[Dict[str, Any]]:
    """Attach asset class, Mosca result, and a PQC alternative to each finding."""
    annotated: List[Dict[str, Any]] = []
    for item in findings:
        profile = match_profile(str(item.get("algorithm", "")))
        severity = str(item.get("severity", "Medium"))
        level = profile["nist_quantum_security_level"]
        if level is not None and level >= 3:
            mosca = {
                "x_shelf_life_years": float(profile["shelf_life_years"]),
                "y_migration_years": float(profile["migration_years"]),
                "z_crqc_years": float(crqc_years),
                "margin_years": None,
                "quantum_unsafe_in_time": False,
                "mosca_category": "Acceptable",
                "explanation": (
                    "This primitive already has a post-quantum security margin, so Mosca's "
                    "harvest-now-decrypt-later test does not mark it urgent."
                ),
            }
        else:
            mosca = evaluate_mosca(profile["shelf_life_years"], profile["migration_years"], crqc_years)
        enriched = dict(item)
        enriched.update(
            {
                "asset_type": profile["asset_type"],
                "primitive": profile["primitive"],
                "mode": profile["mode"],
                "parameter_set": profile["parameter_set"],
                "business_criticality": SEVERITY_CRITICALITY.get(severity, "Medium"),
                "data_lifetime": _lifetime_label(profile["shelf_life_years"]),
                "compliance": profile["compliance"],
                "pqc_alternative": profile["alternative"],
                "latency_note": profile["latency"],
                "cost_note": profile["cost"],
                "classical_security_level": profile["classical_security_level"],
                "nist_quantum_security_level": profile["nist_quantum_security_level"],
                "mosca": mosca,
            }
        )
        annotated.append(enriched)
    return annotated


def summarize_inventory(findings: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Roll annotated findings into counts the dashboard and CBOM can share."""
    by_type: Dict[str, int] = {}
    by_criticality: Dict[str, int] = {}
    by_lifetime: Dict[str, int] = {}
    mosca_counts = {"Immediate": 0, "High": 0, "Watch": 0, "Acceptable": 0}
    unsafe = 0

    for item in findings:
        by_type[item.get("asset_type", "algorithm")] = by_type.get(item.get("asset_type", "algorithm"), 0) + 1
        crit = item.get("business_criticality", "Medium")
        by_criticality[crit] = by_criticality.get(crit, 0) + 1
        life = item.get("data_lifetime", "Medium")
        by_lifetime[life] = by_lifetime.get(life, 0) + 1
        mosca = item.get("mosca") or {}
        category = mosca.get("mosca_category", "Watch")
        mosca_counts[category] = mosca_counts.get(category, 0) + 1
        if mosca.get("quantum_unsafe_in_time"):
            unsafe += 1

    priority = sorted(
        findings,
        key=lambda row: (
            0 if (row.get("mosca") or {}).get("quantum_unsafe_in_time") else 1,
            {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Pass": 4}.get(row.get("severity"), 5),
        ),
    )

    return {
        "total_assets": len(findings),
        "mosca_unsafe": unsafe,
        "by_type": by_type,
        "by_business_criticality": by_criticality,
        "by_data_lifetime": by_lifetime,
        "mosca_counts": mosca_counts,
        "migration_priority": [
            {
                "algorithm": row.get("algorithm"),
                "location": row.get("file_name") or row.get("asset"),
                "severity": row.get("severity"),
                "mosca_category": (row.get("mosca") or {}).get("mosca_category"),
                "pqc_alternative": row.get("pqc_alternative"),
            }
            for row in priority[:12]
        ],
    }
