#!/usr/bin/env python3
"""Convert one rule source into a read-only C byte array."""

import json
import pathlib
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} INPUT OUTPUT", file=sys.stderr)
        return 2
    source = pathlib.Path(sys.argv[1]).read_bytes()
    source_name = json.dumps(sys.argv[1])
    rows = [source[index:index + 12] for index in range(0, len(source), 12)]
    body = "\n".join(
        "    " + ", ".join(f"0x{byte:02x}" for byte in row) + ","
        for row in rows
    )
    generated = (
        '#include "embedded_rules.h"\n\n'
        "const uint8_t gg_embedded_rules[] = {\n"
        f"{body}\n"
        "};\n"
        "const size_t gg_embedded_rules_size = sizeof(gg_embedded_rules);\n"
        f"const char gg_embedded_rules_name[] = {source_name};\n"
    )
    output = pathlib.Path(sys.argv[2])
    if not output.exists() or output.read_text() != generated:
        output.write_text(generated)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
