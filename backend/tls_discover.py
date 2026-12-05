"""Read the negotiated TLS cipher and certificate key of one host the user names."""

from __future__ import annotations

import re
import socket
import ssl
from typing import Any, Dict

_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def inspect_tls_endpoint(host: str, port: int = 443, timeout: float = 6.0) -> Dict[str, Any]:
    """Connect to a single host:port and report the public cryptographic parameters.

    This records the cipher and certificate that the server presents. It does not
    scan port ranges or send exploit traffic.
    """
    cleaned = (host or "").strip().lower().rstrip(".")
    if not _HOST_RE.match(cleaned):
        raise ValueError("Enter a single hostname such as example.com.")
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    context = ssl.create_default_context()
    with socket.create_connection((cleaned, int(port)), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=cleaned) as tls:
            cipher_name, protocol, secret_bits = tls.cipher() or ("", "", 0)
            cert = tls.getpeercert() or {}

    subject = _dn(cert.get("subject"))
    issuer = _dn(cert.get("issuer"))
    pubkey_bits = secret_bits
    readable_protocol = str(protocol).replace("TLSv", "TLS ")
    readable_cipher = str(cipher_name).replace("_", " ").replace("-", " ")
    lines = [
        readable_protocol,
        readable_cipher,
        cipher_name,
        f"subject {subject}",
        f"issuer {issuer}",
    ]
    return {
        "host": cleaned,
        "port": int(port),
        "protocol": protocol,
        "cipher": cipher_name,
        "secret_bits": pubkey_bits,
        "subject": subject,
        "issuer": issuer,
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "content": "\n".join(lines),
    }


def _dn(parts: Any) -> str:
    if not parts:
        return ""
    chunks = []
    for item in parts:
        if isinstance(item, (list, tuple)):
            for pair in item:
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    chunks.append(f"{pair[0]}={pair[1]}")
    return ", ".join(chunks)
