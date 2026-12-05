"""Quantum Vulnerability Analysis engine for ECDAT source code findings."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Sequence

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Pass": 4}

QUANTUM_PROFILES = [
    {
        "pattern": re.compile(r"^(ML[-_ ]?KEM(?:[-_ ]?\d+)?|KYBER(?:[-_ ]?\d+)?)$", re.IGNORECASE),
        "category": "Post-Quantum Ready",
        "chart_group": "Secure",
        "risk_origin": "Quantum-Resistant (NIST PQC)",
        "quantum_status": "Post-Quantum Ready (NIST FIPS 203)",
        "severity": "Pass",
        "explanation": (
            "ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism, standardized by NIST FIPS 203; "
            "e.g., ML-KEM-768) relies on the hardness of the Module Learning With Errors (MLWE) lattice problem. "
            "Unlike RSA or ECC, no efficient polynomial-time quantum algorithm (such as Shor's algorithm) "
            "is known to break MLWE, providing quantum-resistant key establishment."
        ),
        "recommended_action": (
            "Retain ML-KEM-768 / NIST PQC key establishment and pair it with AES-256-GCM and SHA-384+ "
            "for full quantum-resistant transport and data protection."
        ),
    },
    {
        "pattern": re.compile(r"^(ML[-_ ]?DSA(?:[-_ ]?\d+)?|DILITHIUM(?:[-_ ]?\d+)?|SLH[-_ ]?DSA|SPHINCS\+)$", re.IGNORECASE),
        "category": "Post-Quantum Ready",
        "chart_group": "Secure",
        "risk_origin": "Quantum-Resistant (NIST PQC)",
        "quantum_status": "Post-Quantum Ready (NIST PQC Signature)",
        "severity": "Pass",
        "explanation": (
            "NIST-standardized post-quantum digital signature algorithms (ML-DSA / FIPS 204, SLH-DSA / FIPS 205) "
            "are built on structured lattice or hash-based hardness assumptions rather than factoring or discrete "
            "logarithms, resisting Shor's algorithm."
        ),
        "recommended_action": "Maintain NIST PQC signature parameters and verify library compliance with FIPS 204/205.",
    },
    {
        "pattern": re.compile(r"^(AES[-_ ]?256[-_ ]?GCM|AES[-_ ]?256|CHACHA20[-_ ]?POLY1305)$", re.IGNORECASE),
        "category": "Post-Quantum Ready",
        "chart_group": "Secure",
        "risk_origin": "Quantum-Resistant (Symmetric Margin)",
        "quantum_status": "Quantum-Resistant (256-bit Symmetric)",
        "severity": "Pass",
        "explanation": (
            "Symmetric ciphers are immune to Shor's algorithm. Grover's quantum search offers at most a quadratic "
            "speedup, reducing 256-bit effective security to 128 bits—preserving a strong post-quantum security margin."
        ),
        "recommended_action": "Keep AES-256-GCM / ChaCha20-Poly1305 and ensure symmetric keys are exchanged via ML-KEM-768.",
    },
    {
        "pattern": re.compile(r"^(SHA[-_ ]?384|SHA[-_ ]?512|SHA3[-_ ]?(?:256|384|512))$", re.IGNORECASE),
        "category": "Post-Quantum Ready",
        "chart_group": "Secure",
        "risk_origin": "Quantum-Resistant (Modern Hash Margin)",
        "quantum_status": "Quantum-Resistant (Modern Hash)",
        "severity": "Pass",
        "explanation": (
            "Modern hash functions with 384–512-bit outputs or SHA-3 sponge constructions are unaffected by Shor's "
            "algorithm and maintain strong preimage and collision margins against Grover-based quantum search."
        ),
        "recommended_action": "Retain SHA-384, SHA-512, or SHA-3; well aligned with CNSA 2.0 and post-quantum signing.",
    },
    {
        "pattern": re.compile(r"^(3DES|TRIPLE[-_ ]?DES|DES[-_ ]?EDE3?)$", re.IGNORECASE),
        "category": "Deprecated / Broken",
        "chart_group": "Deprecated",
        "risk_origin": "Conventional Weakness & Not Quantum-Safe",
        "quantum_status": "Deprecated & Not Quantum-Safe",
        "severity": "Critical",
        "explanation": (
            "3DES is conventionally deprecated due to its 64-bit block size (Sweet32 birthday collision risk) and "
            "~112-bit effective classical security, which Grover's quantum search reduces further below acceptable margins."
        ),
        "recommended_action": "Decommission 3DES immediately and migrate to AES-256-GCM or ChaCha20-Poly1305.",
    },
    {
        "pattern": re.compile(r"^DES$", re.IGNORECASE),
        "category": "Deprecated / Broken",
        "chart_group": "Deprecated",
        "risk_origin": "Conventional Weakness & Not Quantum-Safe",
        "quantum_status": "Weak Conventional & Not Quantum-Safe",
        "severity": "Critical",
        "explanation": (
            "DES uses a 56-bit key that is trivially broken by classical brute-force attacks today, and Grover's "
            "quantum search reduces its effective strength to roughly 28 bits."
        ),
        "recommended_action": "Remove DES immediately and replace with AES-256-GCM.",
    },
    {
        "pattern": re.compile(r"^(RC4|ARC4)$", re.IGNORECASE),
        "category": "Deprecated / Broken",
        "chart_group": "Deprecated",
        "risk_origin": "Conventional Weakness (Broken Cipher)",
        "quantum_status": "Broken & Deprecated (Classical Weakness)",
        "severity": "Critical",
        "explanation": (
            "RC4 is a deprecated stream cipher broken classically by severe statistical keystream biases. "
            "Its vulnerability is an immediate conventional security failure independent of quantum computing."
        ),
        "recommended_action": "Eliminate RC4 immediately and migrate to AES-256-GCM or ChaCha20-Poly1305.",
    },
    {
        "pattern": re.compile(r"^MD5$", re.IGNORECASE),
        "category": "Deprecated / Broken",
        "chart_group": "Deprecated",
        "risk_origin": "Conventional Weakness (Broken Hash)",
        "quantum_status": "Broken Hash Algorithm",
        "severity": "Critical",
        "explanation": (
            "MD5 is a classically broken 128-bit hash algorithm vulnerable to practical collision and chosen-prefix "
            "forgeries on commodity hardware. It fails conventional security requirements regardless of quantum risk."
        ),
        "recommended_action": "Replace MD5 immediately with SHA-256 (minimum) or SHA-384/SHA-512/SHA-3.",
    },
    {
        "pattern": re.compile(r"^SHA[-_ ]?1$", re.IGNORECASE),
        "category": "Deprecated / Broken",
        "chart_group": "Deprecated",
        "risk_origin": "Conventional Weakness (Broken Hash)",
        "quantum_status": "Broken Hash Algorithm (SHA-1)",
        "severity": "Critical",
        "explanation": (
            "SHA-1 is conventionally broken by practical collision attacks (SHAttered) and is prohibited for "
            "certificates, code signing, and integrity verification."
        ),
        "recommended_action": "Replace SHA-1 immediately with SHA-256, SHA-384, or SHA-3.",
    },
    {
        "pattern": re.compile(r"^(TLS\s*1\.0|TLS\s*1\.1|SSL\s*V?[23]|TLSV1(?:\.0|\.1)?)$", re.IGNORECASE),
        "category": "Deprecated / Broken",
        "chart_group": "Deprecated",
        "risk_origin": "Conventional Weakness (Legacy Protocol)",
        "quantum_status": "Deprecated Legacy Protocol",
        "severity": "High",
        "explanation": (
            "Legacy SSL and TLS 1.0/1.1 protocols suffer from classical downgrade and padding-oracle attacks "
            "and cannot negotiate modern AEAD or hybrid post-quantum key exchange."
        ),
        "recommended_action": "Disable TLS 1.0/1.1 and SSL; enforce TLS 1.3 with hybrid ML-KEM key exchange.",
    },
    {
        "pattern": re.compile(r"^(RSA[-_ ]?(?:512|768|1024)|DH[-_ ]?1024)$", re.IGNORECASE),
        "category": "Quantum-Vulnerable",
        "chart_group": "Vulnerable",
        "risk_origin": "Conventional Weak Key + Quantum (Shor)",
        "quantum_status": "Quantum-Vulnerable & Weak Key",
        "severity": "High",
        "explanation": (
            "Short asymmetric keys (<2048 bits) are already weak against classical factoring/discrete-log attacks "
            "and are broken in polynomial time by Shor's algorithm on a quantum computer."
        ),
        "recommended_action": "Immediately upgrade to RSA-3072+ for interim compatibility and plan migration to ML-KEM-768 / ML-DSA.",
    },
    {
        "pattern": re.compile(r"^(RSA[-_ ]?(?:2048|3072|4096)|RSA)$", re.IGNORECASE),
        "category": "Quantum-Vulnerable",
        "chart_group": "Vulnerable",
        "risk_origin": "Quantum Threat (Shor's Algorithm)",
        "quantum_status": "Quantum-Vulnerable (Shor's Algorithm)",
        "severity": "Medium",
        "explanation": (
            "RSA security relies on the hardness of integer factorization. Shor's algorithm solves factorization in "
            "polynomial time on a quantum computer, exposing RSA-encrypted data (Harvest-Now-Decrypt-Later) and signatures."
        ),
        "recommended_action": "Plan transition from RSA to NIST PQC standards: ML-KEM-768 for key establishment and ML-DSA for signatures.",
    },
    {
        "pattern": re.compile(r"^(ECDSA|ED25519|P-256|P-384|X25519)$", re.IGNORECASE),
        "category": "Quantum-Vulnerable",
        "chart_group": "Vulnerable",
        "risk_origin": "Quantum Threat (Shor's Algorithm)",
        "quantum_status": "Quantum-Vulnerable (Shor's Algorithm)",
        "severity": "Medium",
        "explanation": (
            "Elliptic-curve primitives (ECDSA, Ed25519, ECDH/X25519) depend on the Elliptic Curve Discrete Logarithm "
            "Problem, which Shor's quantum algorithm solves in polynomial time."
        ),
        "recommended_action": "Schedule migration to hybrid X25519+ML-KEM-768 for key exchange and ML-DSA for digital signatures.",
    },
    {
        "pattern": re.compile(r"^AES[-_ ]?(128|192)$", re.IGNORECASE),
        "category": "Requires Review",
        "chart_group": "Review",
        "risk_origin": "Quantum Consideration (Grover)",
        "quantum_status": "Reduced Quantum Margin (Grover)",
        "severity": "Low",
        "explanation": (
            "AES is symmetric encryption (not broken by Shor's algorithm). However, Grover's quantum search halves "
            "effective brute-force security, reducing AES-128 to ~64-bit quantum resistance, whereas AES-256 retains a 128-bit margin."
        ),
        "recommended_action": "Upgrade AES-128/192 keys to AES-256-GCM to achieve a strong 128-bit post-quantum symmetric margin.",
    },
    {
        "pattern": re.compile(r"^AES$", re.IGNORECASE),
        "category": "Requires Review",
        "chart_group": "Review",
        "risk_origin": "Key Size & Mode Verification",
        "quantum_status": "Symmetric — Verify Key Size (128 vs 256)",
        "severity": "Low",
        "explanation": (
            "Generic AES reference detected without an explicit key size. AES is immune to Shor's algorithm, "
            "but AES-128 has reduced resistance to Grover's search while AES-256 provides a strong post-quantum margin. "
            "Also verify that an authenticated mode (GCM) is used instead of ECB."
        ),
        "recommended_action": "Confirm 256-bit AES keys and authenticated GCM mode (AES-256-GCM) in source configuration.",
    },
    {
        "pattern": re.compile(r"^SHA[-_ ]?256$", re.IGNORECASE),
        "category": "Requires Review",
        "chart_group": "Review",
        "risk_origin": "Quantum Consideration (Hash Margin)",
        "quantum_status": "Modern Hash — Quantum Margin Consideration",
        "severity": "Low",
        "explanation": (
            "SHA-256 is a modern cryptographic hash secure against classical attacks and unaffected by Shor's algorithm. "
            "Under Grover's quantum search, preimage margin drops to 128 bits, so SHA-384 or SHA-512 is preferred for "
            "long-lived PQC signatures and high-assurance systems."
        ),
        "recommended_action": "Acceptable for general integrity checks; prefer SHA-384 or SHA-512 for long-term quantum security margins.",
    },
    {
        "pattern": re.compile(r"^SHA$", re.IGNORECASE),
        "category": "Requires Review",
        "chart_group": "Review",
        "risk_origin": "Conventional Ambiguity (Defaults to SHA-1)",
        "quantum_status": "Requires Review (Unspecified SHA Variant)",
        "severity": "High",
        "explanation": (
            "Unspecified 'SHA' identifiers in cryptographic APIs frequently resolve to SHA-1 (which is classically "
            "broken) rather than SHA-256 or SHA-384."
        ),
        "recommended_action": "Explicitly specify SHA-384, SHA-512, or SHA-256 instead of generic 'SHA'.",
    },
    {
        "pattern": re.compile(r"^TLS\s*1\.3$", re.IGNORECASE),
        "category": "Requires Review",
        "chart_group": "Review",
        "risk_origin": "Protocol Key-Exchange Verification",
        "quantum_status": "Modern Protocol — Check Hybrid PQC",
        "severity": "Low",
        "explanation": (
            "TLS 1.3 provides strong AEAD transport security, but standard ECDHE key exchange remains vulnerable to "
            "Shor's algorithm unless hybrid ML-KEM key establishment is enabled."
        ),
        "recommended_action": "Verify TLS 1.3 cipher suites use AES-256-GCM and enable hybrid X25519+ML-KEM-768 key exchange.",
    },
]


def classify_quantum_algorithm(algorithm: str, fallback_severity: str = "Medium", fallback_rec: str = "") -> Dict[str, str]:
    """Return accurate quantum and conventional classification metadata for an algorithm."""
    token = algorithm.strip()
    for profile in QUANTUM_PROFILES:
        if profile["pattern"].match(token):
            return {
                "category": profile["category"],
                "chart_group": profile["chart_group"],
                "risk_origin": profile["risk_origin"],
                "quantum_status": profile["quantum_status"],
                "severity": profile["severity"],
                "explanation": profile["explanation"],
                "recommended_action": profile["recommended_action"],
            }

    return {
        "category": "Requires Review",
        "chart_group": "Review",
        "risk_origin": "Manual Cryptographic Review",
        "quantum_status": "Requires Quantum Review",
        "severity": fallback_severity or "Medium",
        "explanation": (
            f"Algorithm '{token}' was detected in source code and requires manual verification of key size, "
            "mode of operation, and post-quantum migration path."
        ),
        "recommended_action": fallback_rec or "Evaluate against NIST SP 800-57 and FIPS 203/204/205 baselines.",
    }


def build_quantum_analysis(scan_data: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze actual source code scan findings for quantum and conventional risk."""
    findings = list(scan_data.get("findings") or [])
    file_summaries = list(scan_data.get("file_summaries") or [])

    files_scanned = len(file_summaries)
    total_lines_scanned = sum(int(item.get("line_count", 0)) for item in file_summaries)
    analyzed_at = str(scan_data.get("analyzed_at") or datetime.now(timezone.utc).isoformat())

    category_counts = {
        "Quantum-Vulnerable": 0,
        "Post-Quantum Ready": 0,
        "Requires Review": 0,
        "Deprecated / Broken": 0,
    }
    chart_distribution = {
        "Vulnerable": 0,
        "Secure": 0,
        "Deprecated": 0,
        "Review": 0,
    }
    risk_origin_counts = {
        "Shor's Algorithm (Asymmetric)": 0,
        "Grover / Margin Review": 0,
        "Conventional Weakness": 0,
        "Quantum-Resistant / PQC": 0,
    }

    grouped: Dict[str, Dict[str, Any]] = {}

    for item in findings:
        alg = str(item.get("algorithm", "")).strip().upper()
        if not alg:
            continue
        meta = classify_quantum_algorithm(
            alg,
            fallback_severity=str(item.get("severity", "Medium")),
            fallback_rec=str(item.get("recommendation", "")),
        )

        category_counts[meta["category"]] += 1
        chart_distribution[meta["chart_group"]] += 1

        if meta["chart_group"] == "Vulnerable":
            risk_origin_counts["Shor's Algorithm (Asymmetric)"] += 1
        elif meta["chart_group"] == "Deprecated":
            risk_origin_counts["Conventional Weakness"] += 1
        elif meta["chart_group"] == "Secure":
            risk_origin_counts["Quantum-Resistant / PQC"] += 1
        else:
            risk_origin_counts["Grover / Margin Review"] += 1

        file_name = str(item.get("file_name", "unknown"))
        line_no = item.get("line_number", "")
        loc = f"{file_name}:{line_no}" if line_no != "" else file_name

        if alg not in grouped:
            grouped[alg] = {
                "algorithm": alg,
                "occurrences": 0,
                "locations": [],
                "category": meta["category"],
                "chart_group": meta["chart_group"],
                "risk_origin": meta["risk_origin"],
                "quantum_status": meta["quantum_status"],
                "severity": meta["severity"],
                "explanation": meta["explanation"],
                "recommended_action": meta["recommended_action"],
            }
        grouped[alg]["occurrences"] += 1
        if loc not in grouped[alg]["locations"]:
            grouped[alg]["locations"].append(loc)

    algorithm_profiles: List[Dict[str, Any]] = sorted(
        grouped.values(),
        key=lambda x: (SEVERITY_RANK.get(x["severity"], 9), -x["occurrences"], x["algorithm"]),
    )

    total_detected = len(findings)
    unique_count = len(algorithm_profiles)

    if total_detected == 0:
        readiness_label = "No Cryptographic Primitives Detected"
        readiness_summary = (
            f"Analyzed {files_scanned} file(s) ({total_lines_scanned} lines) from the latest source code scan. "
            "No cryptographic algorithm references were found."
        )
    elif category_counts["Deprecated / Broken"] > 0:
        readiness_label = "Critical — Immediate Conventional & PQC Action Needed"
        readiness_summary = (
            f"Detected {total_detected} cryptographic reference(s) ({unique_count} unique algorithms) across "
            f"{files_scanned} file(s): {category_counts['Deprecated / Broken']} broken/deprecated primitive(s) require "
            f"immediate removal, and {category_counts['Quantum-Vulnerable']} asymmetric reference(s) are exposed to Shor's algorithm."
        )
    elif category_counts["Quantum-Vulnerable"] > 0:
        readiness_label = "Transition Required — Quantum-Vulnerable Asymmetric Crypto Found"
        readiness_summary = (
            f"Detected {total_detected} cryptographic reference(s) ({unique_count} unique algorithms) across "
            f"{files_scanned} file(s): {category_counts['Quantum-Vulnerable']} reference(s) are vulnerable to Shor's algorithm "
            f"and should be migrated toward ML-KEM-768 / ML-DSA."
        )
    elif category_counts["Requires Review"] > 0:
        readiness_label = "Moderate — Quantum Margin & Configuration Review"
        readiness_summary = (
            f"Detected {total_detected} cryptographic reference(s) across {files_scanned} file(s). "
            f"No Shor-vulnerable or broken primitives were detected, though {category_counts['Requires Review']} reference(s) "
            "require key-size or hash-margin verification."
        )
    else:
        readiness_label = "Quantum-Resistant Baseline"
        readiness_summary = (
            f"All {total_detected} detected cryptographic reference(s) across {files_scanned} file(s) align with "
            "modern quantum-resistant symmetric/hash margins or NIST PQC standards."
        )

    recommendations: List[Dict[str, str]] = []
    seen_actions = set()
    for profile in algorithm_profiles:
        action = profile["recommended_action"]
        if action in seen_actions:
            continue
        seen_actions.add(action)
        recommendations.append(
            {
                "algorithm": profile["algorithm"],
                "severity": profile["severity"],
                "category": profile["category"],
                "action": action,
            }
        )

    return {
        "analyzed_at": analyzed_at,
        "files_scanned": files_scanned,
        "total_lines_scanned": total_lines_scanned,
        "file_summaries": file_summaries,
        "total_algorithms_detected": total_detected,
        "unique_algorithms_count": unique_count,
        "category_counts": category_counts,
        "chart_distribution": chart_distribution,
        "risk_origin_counts": risk_origin_counts,
        "overall_quantum_readiness": readiness_label,
        "readiness_summary": readiness_summary,
        "algorithm_profiles": algorithm_profiles,
        "recommendations": recommendations,
    }
