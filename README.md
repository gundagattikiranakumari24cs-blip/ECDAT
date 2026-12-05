# ECDAT — Enterprise Cryptographic Discovery & Analysis Tool

A dark-themed cybersecurity web application built with **Python Flask**, **HTML5**, **CSS3**, and **JavaScript**.

## Features

- **Modern Cybersecurity Homepage (`/`)**: Overview, 3-step ECDAT pipeline, core capabilities, and live telemetry preview.
- **Cryptographic Quick Analyzer (`/scanner` & `/api/analyze`)**: Paste TLS configurations, cipher suites, or algorithm identifiers for instant posture scoring.
- **Source Code Cryptographic Scanner (`/code-scanner` & `/api/scan-code`)**: Upload `.py`, `.java`, `.js`, and `.txt` files to detect cryptographic algorithm references (`AES`, `DES`, `3DES`, `RSA`, `SHA`, `MD5`, `RC4`, `ML-KEM-768`, etc.) with exact file names, line numbers, severity levels, and remediation guidance.
- **PDF Security Audit Report Generator (`/api/export-pdf`)**: Generate and download a cybersecurity-themed PDF report using ReportLab directly from actual source scan results.
- **User Authentication (`/register`, `/login`, `/logout`)**: SQLite-backed user accounts (`ecdat.db`) with Werkzeug password hashing, secure HTTP-only sessions, and protected dashboard access.
- **Quantum Vulnerability Analysis Dashboard (`/quantum-dashboard`, `/api/quantum-analysis`, `/api/export-quantum-pdf`)**: Analyze actual uploaded source code findings against Shor's algorithm, Grover's search, NIST PQC (ML-KEM-768), and conventional weaknesses with interactive visual charts, comparison matrix, technical explanations, and Quantum PDF export.

## Project Structure

```text
ECDAT/
├── app.py
├── auth_db.py
├── ecdat.db
├── pdf_report.py
├── quantum_analysis.py
├── requirements.txt
├── README.md
├── static/
│   ├── css/
│   │   └── style.css
│   ├── images/
│   │   └── ecdat-logo.svg
│   └── js/
│       └── main.js
└── templates/
    ├── base.html
    ├── index.html
    ├── scanner.html
    ├── code_scanner.html
    └── quantum_dashboard.html
```

## Run Locally (Windows PowerShell)

```powershell
.\.venv\Scripts\Activate.ps1
python app.py
```

If setting up from scratch on another machine:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.
