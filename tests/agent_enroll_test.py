#!/usr/bin/env python3
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    spec = importlib.util.spec_from_file_location("gateguardian_enroll", ROOT / "agent/enroll.py")
    assert spec and spec.loader
    enroll = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(enroll)
    assert enroll.validate_server_url("https://edr.example") == "https://edr.example"
    try:
        enroll.validate_server_url("http://edr.example")
        raise AssertionError("insecure enrollment URL was accepted")
    except ValueError as error:
        assert "https" in str(error)
    with tempfile.TemporaryDirectory() as directory:
        key = Path(directory) / "agent.key"
        csr = Path(directory) / "agent.csr"
        enroll.generate_identity(key, csr, "host-test")
        assert os.stat(key).st_mode & 0o777 == 0o600
        checked = subprocess.run(
            ["openssl", "req", "-in", csr, "-noout", "-verify"],
            text=True, capture_output=True,
        )
        assert checked.returncode == 0, checked.stderr
    print("PASS: enrollment generates a private endpoint key and valid CSR")


if __name__ == "__main__":
    main()
