"""Build a single test pack source from the shipped rules."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def builtin_source() -> str:
    files = sorted((ROOT / "rules/builtin").glob("*.ggr"))
    assert files, "No shipped rule files found"
    bodies = []
    for file in files:
        header, separator, body = file.read_text(encoding="utf-8").partition(";")
        assert separator and header.strip() == "version 1", file
        bodies.append(body.strip())
    return "version 1;\n\n" + "\n\n".join(bodies) + "\n"


if __name__ == "__main__":
    print(builtin_source(), end="")
