"""Generate the dashboard field and operation catalog from the compiler."""
import json
import re
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
schema = (root / "agent/rules/rule_schema.c").read_text()
compiler = (root / "agent/rules/rule_compile.c").read_text()
fields = re.findall(
    r'FIELD\("([^"]+)",\s*\w+,\s*GG_VALUE_(\w+),\s*GG_SOURCE_MASK_(\w+),', schema
)
catalog = {}
for event in ("file", "process", "network"):
    operations = re.search(rf"{event}_operations\[\] = \{{([^}}]+)\}}", compiler)[1]
    catalog[event] = {
        "fields": {name: kind for name, kind, mask in fields if mask in ("ALL", event.upper())},
        "operations": re.findall(r'"([^"]+)"', operations),
    }
output = json.dumps(catalog, indent=2) + "\n"
target = root / "server/src/ggr-schema.json"
if "--check" in sys.argv:
    if target.read_text() != output:
        sys.exit("GGR schema changed. Run python3 tools/gen_ggr_schema.py.")
else:
    target.write_text(output)
