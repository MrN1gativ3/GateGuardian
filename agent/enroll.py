#!/usr/bin/env python3
"""Create an endpoint identity and exchange a one-use enrollment token."""

import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import urllib.request


def validate_server_url(value: str) -> str:
    server = value.rstrip("/")
    if not server.startswith("https://"):
        raise ValueError("enrollment server must use https")
    return server


def generate_identity(key_path: Path, csr_path: Path, host_id: str) -> None:
    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    subprocess.run([
        "openssl", "req", "-new", "-newkey", "rsa:3072", "-nodes",
        "-subj", f"/CN={host_id}", "-keyout", str(key_path), "-out", str(csr_path),
    ], check=True, text=True, capture_output=True)
    os.chmod(key_path, 0o600)


def main() -> None:
    server = validate_server_url(os.environ["GG_SERVER"])
    token = os.environ["GG_ENROLLMENT_TOKEN"]
    host_id = os.environ.get("GG_HOST_ID") or Path("/etc/machine-id").read_text().strip()
    state = Path(os.environ.get("GG_IDENTITY_DIR", "/var/lib/gateguardian/agent/identity"))
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = state / "agent.key"
    csr = state / "agent.csr"
    certificate = state / "agent.crt"
    ca = state / "ca.crt"
    if key.exists() or certificate.exists():
        raise SystemExit("endpoint identity already exists")
    generate_identity(key, csr, host_id)
    payload = json.dumps({
        "token": token, "host_id": host_id, "hostname": socket.gethostname(),
        "csr": csr.read_text(),
    }).encode()
    context = ssl.create_default_context(cafile=os.environ.get("GG_SERVER_CA"))
    request = urllib.request.Request(
        f"{server}/api/v1/enroll", data=payload,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, context=context, timeout=15) as response:
            result = json.load(response)
        certificate.write_text(result["certificate"])
        ca.write_text(result["ca_certificate"])
        os.chmod(certificate, 0o600)
        os.chmod(ca, 0o600)
    except Exception:
        key.unlink(missing_ok=True)
        raise
    finally:
        csr.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
