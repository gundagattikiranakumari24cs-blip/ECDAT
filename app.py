"""Enterprise Cryptographic Discovery & Analysis Tool (ECDAT) Flask web app."""

from __future__ import annotations

import os
import re
import secrets
import socket
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from flask import Flask, Response, flash, jsonify, redirect, render_template, request, session, url_for
from werkzeug.utils import secure_filename

from auth_db import (
    api_login_required,
    create_user,
    get_user_by_email,
    get_user_by_id,
    init_db,
    login_required,
    verify_user_credentials,
)
from backend import (
    annotate_findings,
    build_cyclonedx_cbom,
    evaluate_mosca,
    init_inventory_db,
    inspect_tls_endpoint,
    list_scans,
    load_scan,
    save_scan,
    summarize_inventory,
)
from pdf_report import build_quantum_analysis_pdf, build_security_audit_pdf
from quantum_analysis import build_quantum_analysis

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRET_FILE_PATH = os.path.join(BASE_DIR, ".ecdat_secret")
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("ECDAT_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    if os.path.exists(SECRET_FILE_PATH):
        with open(SECRET_FILE_PATH, "r", encoding="utf-8") as fh:
            existing = fh.read().strip()
            if existing:
                return existing
    generated = secrets.token_hex(32)
    with open(SECRET_FILE_PATH, "w", encoding="utf-8") as fh:
        fh.write(generated)
    return generated


app.secret_key = _load_or_create_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

init_db()
init_inventory_db()

ALLOWED_SOURCE_EXTENSIONS = {".py", ".java", ".js", ".txt"}
MAX_UPLOAD_FILES = 10
MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MB per uploaded source file
LATEST_SOURCE_SCAN: Optional[Dict[str, Any]] = None


@dataclass
class Finding:
    """Represents a single cryptographic finding returned by the quick analyzer."""

    asset: str
    algorithm: str
    severity: str
    quantum_status: str
    recommendation: str


@dataclass
class CodeFinding:
    """Represents a single cryptographic reference detected in an uploaded source file."""

    file_name: str
    line_number: int
    algorithm: str
    severity: str
    quantum_status: str
    recommendation: str
    line_snippet: str


# Ordered from most specific to most general; overlapping spans on a line are skipped.
CRYPTO_SIGNATURES = [
    {
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "severity": "Critical",
        "quantum_status": "Hard-coded key material",
        "recommendation": "Remove the private key from source. Store it in a KMS or HSM and rotate it.",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(ml[-_ ]?kem(?:[-_ ]?\d+)?|kyber(?:[-_ ]?\d+)?|ml[-_ ]?dsa(?:[-_ ]?\d+)?|dilithium(?:[-_ ]?\d+)?|slh[-_ ]?dsa|sphincs\+|tls\s*1\.3)(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "Pass",
        "quantum_status": "Post-Quantum Ready",
        "recommendation": "Aligned with modern TLS 1.3 and NIST post-quantum cryptography standards.",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(aes[-_ ]?256[-_ ]?gcm|chacha20[-_ ]?poly1305|sha[-_ ]?384|sha[-_ ]?512|sha3[-_ ]?(?:256|384|512))(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "Pass",
        "quantum_status": "Quantum-Resistant (Symmetric / Hash)",
        "recommendation": "Meets modern enterprise cryptographic baseline.",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(3des|triple[-_ ]?des|des[-_ ]?ede3?)(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "Critical",
        "quantum_status": "Broken / Deprecated",
        "recommendation": "3DES is deprecated (64-bit block / Sweet32 risk). Replace with AES-256-GCM or ChaCha20-Poly1305.",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(md5|rc4|arc4|des|sha[-_ ]?1)(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "Critical",
        "quantum_status": "Broken / Deprecated",
        "recommendation": "Cryptographically weak or broken primitive. Replace immediately with AES-256-GCM, ChaCha20-Poly1305, or SHA-256/SHA-3.",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(tls\s*1\.0|tls\s*1\.1|ssl\s*v?[23]|tlsv1(?:\.0|\.1)?)(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "High",
        "quantum_status": "Legacy Protocol",
        "recommendation": "Disable legacy TLS/SSL versions and enforce TLS 1.3 with strong AEAD suites.",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(rsa[-_ ]?(?:512|768|1024)|dh[-_ ]?1024)(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "High",
        "quantum_status": "Vulnerable (Classical & Quantum)",
        "recommendation": "Upgrade asymmetric keys to RSA-3072+, ECDSA P-256/P-384, or plan hybrid ML-KEM.",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(rsa[-_ ]?(?:2048|3072|4096)|ecdsa|ed25519|p-256|p-384|x25519)(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "Medium",
        "quantum_status": "Quantum-Vulnerable (Shor)",
        "recommendation": "Compliant classically; schedule migration to NIST PQC standards (ML-KEM / ML-DSA).",
    },
    {
        "pattern": re.compile(
            r"(?<![a-zA-Z0-9])(aes[-_ ]?(?:128|192|256)|sha[-_ ]?256)(?![a-zA-Z0-9])",
            re.IGNORECASE,
        ),
        "severity": "Low",
        "quantum_status": "Quantum-Weakened (Grover)",
        "recommendation": "Acceptable for current use; prefer AES-256-GCM or SHA-384/SHA-512 for long-lived sensitive data.",
    },
    {
        "pattern": re.compile(r"(?<![a-zA-Z0-9])(rsa)(?![a-zA-Z0-9])", re.IGNORECASE),
        "severity": "Medium",
        "quantum_status": "Quantum-Vulnerable (Shor)",
        "recommendation": "Generic RSA reference detected. Enforce >= 2048-bit (3072+ recommended) keys with OAEP/PSS padding and plan PQC migration.",
    },
    {
        "pattern": re.compile(r"(?<![a-zA-Z0-9])(aes)(?![a-zA-Z0-9])", re.IGNORECASE),
        "severity": "Low",
        "quantum_status": "Verify Key Size & Mode",
        "recommendation": "Generic AES reference detected. Ensure 256-bit keys and an authenticated mode (AES-256-GCM); avoid ECB mode.",
    },
    {
        "pattern": re.compile(r"(?<![a-zA-Z0-9])(sha)(?![a-zA-Z0-9])", re.IGNORECASE),
        "severity": "High",
        "quantum_status": "Unspecified Hash Variant",
        "recommendation": "Unspecified 'SHA' often defaults to legacy SHA-1 in crypto APIs. Explicitly specify SHA-256, SHA-384, or SHA-3.",
    },
]

SAMPLE_INVENTORY = [
    {
        "asset": "api-gateway.ecdat.local:443",
        "protocol": "TLS 1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "key": "ECDSA P-384",
        "risk": "Low",
        "pqc_ready": "Hybrid Planned",
    },
    {
        "asset": "legacy-billing.internal:8443",
        "protocol": "TLS 1.1",
        "cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "key": "RSA-1024",
        "risk": "Critical",
        "pqc_ready": "Non-Compliant",
    },
    {
        "asset": "auth-service/token_signer.py",
        "protocol": "JWT / JWS",
        "cipher": "SHA-256 + Ed25519",
        "key": "Ed25519",
        "risk": "Medium",
        "pqc_ready": "Quantum-Vulnerable",
    },
    {
        "asset": "vault-kms/root-archive-key",
        "protocol": "Envelope KMS",
        "cipher": "AES-256-GCM + ML-KEM-768",
        "key": "ML-KEM-768",
        "risk": "Pass",
        "pqc_ready": "PQC Ready",
    },
]


def _scan_line_for_matches(line: str) -> List[Tuple[str, dict]]:
    """Return non-overlapping cryptographic matches found on a single line."""
    matched_spans: List[Tuple[int, int]] = []
    results: List[Tuple[str, dict]] = []
    seen_tokens = set()

    for rule in CRYPTO_SIGNATURES:
        for match in rule["pattern"].finditer(line):
            start, end = match.span()
            if any(not (end <= s or start >= e) for s, e in matched_spans):
                continue
            token = match.group(0)
            norm_token = token.upper()
            matched_spans.append((start, end))
            if norm_token in seen_tokens:
                continue
            seen_tokens.add(norm_token)
            results.append((norm_token, rule))

    return results


def _current_user_id() -> Optional[int]:
    user_id = session.get("user_id")
    return int(user_id) if user_id else None


def _store_classified_scan(
    source: str,
    analyzed_at: str,
    posture_score: int,
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Classify findings with Mosca's timeline, persist them, and return API fields."""
    annotated = annotate_findings(findings)
    summary = summarize_inventory(annotated)
    scan_id = save_scan(
        user_id=_current_user_id(),
        source=source,
        created_at=analyzed_at,
        posture_score=posture_score,
        summary=summary,
        findings=annotated,
    )
    return {
        "scan_id": scan_id,
        "findings": annotated,
        "inventory": summary,
    }


def compute_posture_summary(severities: Sequence[str]) -> Tuple[int, Dict[str, int]]:
    """Compute posture score and severity counts from a sequence of severity strings."""
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Pass": 0}
    for severity in severities:
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    penalty = (
        severity_counts["Critical"] * 30
        + severity_counts["High"] * 18
        + severity_counts["Medium"] * 8
        + severity_counts["Low"] * 3
    )
    posture_score = max(0, 100 - penalty) if severities else 100
    return posture_score, severity_counts


def analyze_crypto_input(raw_text: str) -> List[Finding]:
    """Scan user-supplied configuration or cipher text for known cryptographic primitives."""
    findings: List[Finding] = []

    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for token, rule in _scan_line_for_matches(stripped):
            findings.append(
                Finding(
                    asset=f"Line {line_no}",
                    algorithm=token,
                    severity=rule["severity"],
                    quantum_status=rule["quantum_status"],
                    recommendation=rule["recommendation"],
                )
            )

    return findings


def scan_source_code(file_name: str, content: str) -> List[CodeFinding]:
    """Scan uploaded source code line-by-line and return real findings with line numbers."""
    findings: List[CodeFinding] = []

    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        snippet = stripped if len(stripped) <= 140 else f"{stripped[:137]}..."
        for token, rule in _scan_line_for_matches(line):
            findings.append(
                CodeFinding(
                    file_name=file_name,
                    line_number=line_no,
                    algorithm=token,
                    severity=rule["severity"],
                    quantum_status=rule["quantum_status"],
                    recommendation=rule["recommendation"],
                    line_snippet=snippet,
                )
            )

    return findings


@app.context_processor
def inject_current_user() -> Dict[str, Any]:
    """Expose authenticated user profile to all templates."""
    user_id = session.get("user_id")
    if not user_id:
        return {"current_user": None}
    user = get_user_by_id(int(user_id))
    if not user:
        session.clear()
        return {"current_user": None}
    return {"current_user": user}


def _is_safe_redirect(target: str) -> bool:
    return bool(target) and target.startswith("/") and not target.startswith("//")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register a new ECDAT user in SQLite with hashed password."""
    if session.get("user_id"):
        return redirect(url_for("scanner"))

    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        error = None
        if len(name) < 2 or len(name) > 80:
            error = "Name must be between 2 and 80 characters."
        elif not EMAIL_REGEX.match(email):
            error = "Please enter a valid email address."
        elif len(password) < 8:
            error = "Password must be at least 8 characters long."
        elif password != confirm_password:
            error = "Passwords do not match."
        elif get_user_by_email(email):
            error = "An account with this email already exists."

        if error:
            return render_template("register.html", error=error, name=name, email=email), 400

        try:
            user_id = create_user(name=name, email=email, password=password)
        except sqlite3.IntegrityError:
            return (
                render_template(
                    "register.html",
                    error="An account with this email already exists.",
                    name=name,
                    email=email,
                ),
                400,
            )

        session.clear()
        session["user_id"] = user_id
        session["user_name"] = name
        flash(f"Welcome to ECDAT, {name}! Your account has been created.", "success")
        return redirect(url_for("scanner"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user and create a session."""
    if session.get("user_id"):
        return redirect(url_for("scanner"))

    next_url = (request.args.get("next") or request.form.get("next") or "").strip()
    safe_next = next_url if _is_safe_redirect(next_url) else ""

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not email or not password:
            return (
                render_template(
                    "login.html",
                    error="Please enter both your email and password.",
                    email=email,
                    next_url=safe_next,
                ),
                400,
            )

        user = verify_user_credentials(email, password)
        if not user:
            return (
                render_template(
                    "login.html",
                    error="Invalid email or password.",
                    email=email,
                    next_url=safe_next,
                ),
                401,
            )

        session.clear()
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        flash(f"Signed in as {user['name']}.", "success")
        return redirect(safe_next or url_for("scanner"))

    return render_template("login.html", next_url=safe_next)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    """Clear the user's session and redirect to the login page."""
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("login"))


@app.route("/")
def home():
    """Render the main ECDAT dark-themed cybersecurity homepage."""
    return render_template("index.html", sample_inventory=SAMPLE_INVENTORY)


@app.route("/scanner")
@login_required
def scanner():
    """Render the interactive cryptographic discovery & quick analysis workspace."""
    return render_template("scanner.html", sample_inventory=SAMPLE_INVENTORY)


@app.route("/code-scanner")
@login_required
def code_scanner():
    """Render the Source Code Cryptographic Scanner page."""
    return render_template("code_scanner.html")


@app.route("/quantum-dashboard")
@login_required
def quantum_dashboard():
    """Render the Quantum Vulnerability Analysis Dashboard page."""
    return render_template("quantum_dashboard.html")


@app.route("/api/analyze", methods=["POST"])
@api_login_required
def api_analyze():
    """Analyze pasted cryptographic configuration, logs, or algorithm lists."""
    payload = request.get_json(silent=True) or {}
    raw_text = str(payload.get("content", "")).strip()

    if not raw_text:
        return jsonify({"error": "Please provide configuration text or algorithms to analyze."}), 400
    if len(raw_text) > 20000:
        return jsonify({"error": "Input exceeds the 20,000-character preview limit."}), 400

    findings = analyze_crypto_input(raw_text)
    posture_score, severity_counts = compute_posture_summary([item.severity for item in findings])
    analyzed_at = datetime.now(timezone.utc).isoformat()
    stored = _store_classified_scan("quick-analyzer", analyzed_at, posture_score, [asdict(item) for item in findings])

    return jsonify(
        {
            "analyzed_at": analyzed_at,
            "posture_score": posture_score,
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "scan_id": stored["scan_id"],
            "inventory": stored["inventory"],
            "findings": stored["findings"],
        }
    )


@app.route("/api/scan-code", methods=["POST"])
@api_login_required
def api_scan_code():
    """Scan uploaded Python, Java, JavaScript, or TXT source files for cryptographic references."""
    uploaded_files = request.files.getlist("files") or request.files.getlist("file")
    uploaded_files = [f for f in uploaded_files if f and f.filename]

    if not uploaded_files:
        return jsonify({"error": "Please select at least one .py, .java, .js, or .txt file to scan."}), 400
    if len(uploaded_files) > MAX_UPLOAD_FILES:
        return jsonify({"error": f"You can upload up to {MAX_UPLOAD_FILES} files per scan."}), 400

    all_findings: List[CodeFinding] = []
    file_summaries = []

    for storage in uploaded_files:
        safe_name = secure_filename(storage.filename) or "uploaded_file"
        _, ext = os.path.splitext(safe_name)
        ext = ext.lower()
        if ext not in ALLOWED_SOURCE_EXTENSIONS:
            return (
                jsonify(
                    {
                        "error": f"Unsupported file '{storage.filename}'. Allowed types: .py, .java, .js, .txt."
                    }
                ),
                400,
            )

        raw_bytes = storage.read(MAX_FILE_SIZE_BYTES + 1)
        if len(raw_bytes) > MAX_FILE_SIZE_BYTES:
            return jsonify({"error": f"File '{safe_name}' exceeds the 1 MB size limit."}), 400
        if b"\x00" in raw_bytes:
            return jsonify({"error": f"File '{safe_name}' appears to be binary rather than source text."}), 400

        try:
            text_content = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text_content = raw_bytes.decode("latin-1", errors="replace")

        file_findings = scan_source_code(safe_name, text_content)
        all_findings.extend(file_findings)
        file_summaries.append(
            {
                "file_name": safe_name,
                "extension": ext,
                "line_count": len(text_content.splitlines()),
                "findings_count": len(file_findings),
            }
        )

    posture_score, severity_counts = compute_posture_summary([item.severity for item in all_findings])
    total_lines_scanned = sum(item["line_count"] for item in file_summaries)
    analyzed_at = datetime.now(timezone.utc).isoformat()
    stored = _store_classified_scan("source-code", analyzed_at, posture_score, [asdict(item) for item in all_findings])
    scan_result = {
        "analyzed_at": analyzed_at,
        "files_scanned": len(file_summaries),
        "total_lines_scanned": total_lines_scanned,
        "file_summaries": file_summaries,
        "posture_score": posture_score,
        "total_findings": len(all_findings),
        "severity_counts": severity_counts,
        "scan_id": stored["scan_id"],
        "inventory": stored["inventory"],
        "findings": stored["findings"],
    }

    global LATEST_SOURCE_SCAN
    LATEST_SOURCE_SCAN = scan_result

    return jsonify(scan_result)


@app.route("/api/quantum-analysis", methods=["GET", "POST"])
@api_login_required
def api_quantum_analysis():
    """Analyze quantum vulnerability posture from real uploaded source code scan results."""
    if request.method == "POST":
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON payload. Upload and scan source files first."}), 400
        file_summaries = payload.get("file_summaries")
        findings = payload.get("findings")
        if not isinstance(file_summaries, list) or len(file_summaries) == 0 or not isinstance(findings, list):
            return jsonify({"error": "No actual source code scan results provided."}), 400
        return jsonify({"has_scan_data": True, **build_quantum_analysis(payload)})

    if not LATEST_SOURCE_SCAN:
        return jsonify(
            {
                "has_scan_data": False,
                "message": "No source code scan results available yet. Upload source files to run quantum analysis.",
            }
        )

    return jsonify({"has_scan_data": True, **build_quantum_analysis(LATEST_SOURCE_SCAN)})


@app.route("/api/export-quantum-pdf", methods=["POST"])
@api_login_required
def api_export_quantum_pdf():
    """Generate and download a Quantum Security Analysis PDF report from actual scan results."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("file_summaries"):
        if LATEST_SOURCE_SCAN:
            payload = LATEST_SOURCE_SCAN
        else:
            return (
                jsonify(
                    {
                        "error": "No actual source code scan results available. Scan source files before exporting PDF."
                    }
                ),
                400,
            )

    file_summaries = payload.get("file_summaries")
    findings = payload.get("findings")
    if not isinstance(file_summaries, list) or len(file_summaries) == 0 or not isinstance(findings, list):
        return jsonify({"error": "No actual source code scan results provided."}), 400

    quantum_data = build_quantum_analysis(payload)
    pdf_bytes = build_quantum_analysis_pdf(quantum_data)
    timestamp_slug = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"ecdat-quantum-security-analysis-{timestamp_slug}.pdf"

    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@app.route("/api/export-pdf", methods=["POST"])
@api_login_required
def api_export_pdf():
    """Generate and download a PDF Security Audit Report from actual source scan results."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload. Run a source code scan first."}), 400

    file_summaries = payload.get("file_summaries")
    findings = payload.get("findings")
    if not isinstance(file_summaries, list) or len(file_summaries) == 0 or not isinstance(findings, list):
        return jsonify({"error": "No actual scan results provided. Scan at least one file before exporting PDF."}), 400

    pdf_bytes = build_security_audit_pdf(payload)
    timestamp_slug = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"ecdat-security-audit-{timestamp_slug}.pdf"

    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


def _findings_for_cbom(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = payload.get("findings")
    if not isinstance(findings, list):
        return []
    if findings and isinstance(findings[0], dict) and "mosca" in findings[0]:
        return findings
    return annotate_findings(findings)


@app.route("/api/export-cbom", methods=["POST"])
@api_login_required
def api_export_cbom():
    """Download a CycloneDX CBOM for the current scan or a stored scan id."""
    payload = request.get_json(silent=True) or {}
    scan_id = payload.get("scan_id")
    if scan_id and not payload.get("findings"):
        stored = load_scan(int(scan_id), _current_user_id())
        if not stored:
            return jsonify({"error": "Scan not found."}), 404
        document = build_cyclonedx_cbom(
            {"analyzed_at": stored["created_at"]},
            stored["findings"],
        )
    else:
        findings = payload.get("findings")
        if not isinstance(findings, list):
            return jsonify({"error": "Provide scan findings or a scan_id."}), 400
        document = build_cyclonedx_cbom(payload, _findings_for_cbom(payload))

    return jsonify(document)


@app.route("/api/inventory", methods=["GET"])
@api_login_required
def api_inventory():
    """List stored scans, or one scan when scan_id is provided."""
    scan_id = request.args.get("scan_id", type=int)
    user_id = _current_user_id()
    if scan_id:
        stored = load_scan(scan_id, user_id)
        if not stored:
            return jsonify({"error": "Scan not found."}), 404
        return jsonify(stored)
    return jsonify({"scans": list_scans(user_id)})


@app.route("/api/mosca", methods=["POST"])
@api_login_required
def api_mosca():
    """Evaluate Mosca's inequality x + y > z for caller-supplied years."""
    payload = request.get_json(silent=True) or {}
    try:
        shelf = float(payload.get("shelf_life_years"))
        migration = float(payload.get("migration_years"))
        crqc = float(payload.get("crqc_years", 10))
    except (TypeError, ValueError):
        return jsonify({"error": "shelf_life_years, migration_years, and crqc_years must be numbers."}), 400
    if min(shelf, migration, crqc) < 0 or max(shelf, migration, crqc) > 100:
        return jsonify({"error": "Years must be between 0 and 100."}), 400
    return jsonify(evaluate_mosca(shelf, migration, crqc))


@app.route("/api/discover-tls", methods=["POST"])
@api_login_required
def api_discover_tls():
    """Inventory the cipher and certificate presented by one hostname."""
    payload = request.get_json(silent=True) or {}
    host = str(payload.get("host") or "")
    try:
        port = int(payload.get("port") or 443)
    except (TypeError, ValueError):
        return jsonify({"error": "Port must be a number."}), 400
    try:
        discovered = inspect_tls_endpoint(host, port)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except (OSError, socket.timeout, socket.gaierror) as exc:
        return jsonify({"error": f"Could not connect to that host: {exc}"}), 502

    findings = analyze_crypto_input(discovered["content"])
    posture_score, severity_counts = compute_posture_summary([item.severity for item in findings])
    analyzed_at = datetime.now(timezone.utc).isoformat()
    stored = _store_classified_scan("tls-endpoint", analyzed_at, posture_score, [asdict(item) for item in findings])
    return jsonify(
        {
            "endpoint": {key: discovered[key] for key in ("host", "port", "protocol", "cipher", "subject", "issuer", "not_before", "not_after")},
            "analyzed_at": analyzed_at,
            "posture_score": posture_score,
            "severity_counts": severity_counts,
            "scan_id": stored["scan_id"],
            "inventory": stored["inventory"],
            "findings": stored["findings"],
        }
    )


@app.route("/health")
def health():
    """Health check endpoint."""
    return jsonify({"status": "ok", "service": "ECDAT"})


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
