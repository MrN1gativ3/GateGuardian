#!/usr/bin/env python3
"""Build the private GateGuardian rule-language review PDF."""

import html
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs/rule-language.md"
OUTPUT = ROOT / "notes/GateGuardian-Rule-Language-Guide.pdf"


def inline(text):
    text = html.escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)


def render(markdown):
    output, headings, paragraph, code = [], [], [], []
    in_code = in_table = False
    list_tag = None

    def flush():
        nonlocal paragraph
        if paragraph:
            output.append("<p>" + inline(" ".join(paragraph)) + "</p>")
            paragraph = []

    def close_list():
        nonlocal list_tag
        if list_tag:
            output.append(f"</{list_tag}>")
            list_tag = None

    def close_table():
        nonlocal in_table
        if in_table:
            output.append("</tbody></table>")
            in_table = False

    for number, line in enumerate(markdown.splitlines()):
        if line.startswith("```"):
            flush(); close_list(); close_table()
            if in_code:
                output.append("<pre>" + html.escape("\n".join(code)) + "</pre>")
                code, in_code = [], False
            else:
                in_code = True
            continue
        if in_code:
            code.append(line)
            continue
        match = re.match(r"^(#{1,4})\s+(.+)$", line)
        if match:
            flush(); close_list(); close_table()
            if number == 0:
                continue
            level, title = len(match.group(1)), match.group(2)
            anchor = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
            headings.append((level, title, anchor))
            output.append(f'<h{level} id="{anchor}">{inline(title)}</h{level}>')
            continue
        if line.startswith("|") and line.endswith("|"):
            flush(); close_list()
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
                continue
            if not in_table:
                output.append("<table><tbody>"); in_table = True; tag = "th"
            else:
                tag = "td"
            output.append("<tr>" + "".join(f"<{tag}>{inline(cell)}</{tag}>" for cell in cells) + "</tr>")
            continue
        close_table()
        item = re.match(r"^(-|\d+\.)\s+(.+)$", line)
        if item:
            flush()
            wanted = "ul" if item.group(1) == "-" else "ol"
            if list_tag != wanted:
                close_list(); output.append(f"<{wanted}>"); list_tag = wanted
            output.append("<li>" + inline(item.group(2)) + "</li>")
            continue
        close_list()
        if line.strip():
            paragraph.append(line.strip())
        else:
            flush()
    flush(); close_list(); close_table()
    return "\n".join(output), headings


def main():
    body, headings = render(SOURCE.read_text(encoding="utf-8"))
    toc = "".join(
        f'<div class="toc l{level}"><a href="#{anchor}">{inline(title)}</a></div>'
        for level, title, anchor in headings if level <= 3
    )
    css = """
@page { size:A4; margin:20mm 18mm; }
body { color:#18232d; font:10.5pt/1.48 'Liberation Sans',sans-serif; }
.cover { min-height:235mm; padding-top:45mm; border-top:8px solid #123b5d; }
.cover h1 { color:#123b5d; font-size:30pt; margin-bottom:8mm; }
.subtitle { color:#47718a; font-size:16pt; margin-bottom:25mm; }
.meta { border-left:4px solid #159b82; padding:4mm 6mm; }
.notice { margin-top:20mm; padding:5mm; background:#edf7f4; }
.contents { min-height:235mm; }
.toc { margin:2mm 0; border-bottom:1px dotted #abb9c1; }
.toc a { color:#244f69; text-decoration:none; }
.toc.l3 { margin-left:7mm; font-size:9pt; }
h2 { color:#123b5d; font-size:19pt; margin-top:9mm; border-bottom:2px solid #159b82; page-break-after:avoid; }
h3 { color:#28617e; font-size:14pt; margin-top:7mm; page-break-after:avoid; }
p { margin:2.5mm 0; orphans:3; widows:3; }
li { margin:1mm 0; }
code { font-family:'Liberation Mono',monospace; color:#7d2748; background:#f1f4f5; }
pre { background:#142530; color:#edf5f7; border-left:4px solid #159b82; padding:4mm; white-space:pre-wrap; font-size:8.3pt; page-break-inside:avoid; }
table { border-collapse:collapse; width:100%; margin:4mm 0; font-size:9.3pt; page-break-inside:avoid; }
th { background:#123b5d; color:white; text-align:left; } th,td { border:1px solid #adbac2; padding:2mm; }
tr:nth-child(even) td { background:#f2f6f7; }
"""
    document = f"""<!doctype html><html><head><meta charset="utf-8">
<title>GateGuardian Rule Language Guide</title><meta name="author" content="GateGuardian Project"><style>{css}</style></head><body>
<section class="cover"><h1>GateGuardian<br>Rule Language Guide</h1><div class="subtitle">Version 1 design and authoring reference</div>
<div class="meta"><b>Author:</b> GateGuardian Project<br><b>Created:</b> 2026-10-06<br><b>Modified:</b> 2026-10-06<br><b>Status:</b> V1 implementation reference</div>
<div class="notice"><b>Review purpose</b><br>This document describes the implemented GGR V1 language. Record corrections in the accompanying review-notes file.</div></section>
<section class="contents"><h2>Contents</h2>{toc}</section>{body}</body></html>"""
    with tempfile.TemporaryDirectory(prefix="gateguardian-rule-guide-") as temp:
        temp = Path(temp)
        profile = temp / "profile"
        config = temp / "config"
        runtime = temp / "runtime"
        profile.mkdir()
        config.mkdir()
        runtime.mkdir(mode=0o700)
        source = temp / "GateGuardian-Rule-Language-Guide.html"
        source.write_text(document, encoding="utf-8")
        environment = os.environ.copy()
        environment["XDG_CONFIG_HOME"] = str(config)
        environment["XDG_RUNTIME_DIR"] = str(runtime)
        subprocess.run([shutil.which("libreoffice") or "libreoffice", "--headless",
                        f"-env:UserInstallation=file://{profile}", "--convert-to", "pdf",
                        "--outdir", str(temp), str(source)], check=True, env=environment)
        shutil.copy2(temp / "GateGuardian-Rule-Language-Guide.pdf", OUTPUT)
    print(OUTPUT)


if __name__ == "__main__":
    main()
