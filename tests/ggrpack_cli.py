#!/usr/bin/env python3
import pathlib
import subprocess
import tempfile


from builtin_rules import builtin_source

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "agent/rules/ggrpack"


def run(*arguments: object, success: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(TOOL), *(str(value) for value in arguments)],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert (result.returncode == 0) == success, result.stderr
    return result


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="gateguardian-pack-") as directory:
        directory = pathlib.Path(directory)
        private_key = directory / "private.key"
        public_key = directory / "public.key"
        pack = directory / "rules.ggp"
        source = directory / "builtin.ggr"
        source.write_text(builtin_source(), encoding="utf-8")
        run("keygen", private_key, public_key)
        run(
            "sign",
            source,
            pack,
            private_key,
            "default-rules",
            7,
            "GateGuardian",
            "2026-10-06",
        )
        output = run("verify", pack, public_key, 7).stdout
        assert "revision=7" in output
        run("verify", pack, public_key, 8, success=False)
        private_before = private_key.read_bytes()
        public_before = public_key.read_bytes()
        pack_before = pack.read_bytes()
        run("keygen", private_key, directory / "unused-public.key", success=False)
        run(
            "sign",
            source,
            pack,
            private_key,
            "default-rules",
            8,
            "GateGuardian",
            "2026-10-06",
            success=False,
        )
        assert private_key.read_bytes() == private_before
        assert public_key.read_bytes() == public_before
        assert pack.read_bytes() == pack_before
        data = bytearray(pack.read_bytes())
        data[-1] ^= 1
        pack.write_bytes(data)
        run("verify", pack, public_key, 7, success=False)
    print("PASS: offline key generation, signing, verification, and rollback rejection")


if __name__ == "__main__":
    main()
