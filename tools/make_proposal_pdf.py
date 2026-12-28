"""Render DESIGN.md to a one-page A4 PDF using Edge/Chrome headless.

Usage: python tools/make_proposal_pdf.py [out.pdf]
"""
import pathlib
import subprocess
import sys
import tempfile

import markdown

ROOT = pathlib.Path(__file__).resolve().parent.parent
BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"]
SIZE = sys.argv[2] if len(sys.argv) > 2 else "7.2pt"

CSS = f"""
@page {{ size: A4; margin: 8mm 9mm; }}
body {{ font: {SIZE}/1.28 'Segoe UI', Arial, sans-serif; color:#14161f; }}
h1 {{ font-size: 13pt; margin: 0 0 3px; color:#2457ff; }}
h2 {{ font-size: 8.6pt; margin: 6px 0 2px; text-transform: uppercase; letter-spacing:.03em; border-bottom:1px solid #dfe3ee; }}
p {{ margin: 2px 0 3px; }} ul, ol {{ margin: 2px 0 3px; padding-left: 14px; }} li {{ margin: 0; }}
table {{ border-collapse: collapse; width:100%; margin: 3px 0; }}
th, td {{ border:1px solid #dfe3ee; padding: 2px 4px; vertical-align: top; text-align:left; }}
th {{ background:#eef2ff; }} code {{ font: 6.8pt Consolas, monospace; background:#f3f4f8; padding:0 2px; }}
"""

def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "submission" / "AgentNet-proposal.pdf").resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    body = markdown.markdown((ROOT / "DESIGN.md").read_text(encoding="utf-8"), extensions=["tables"])
    html = f"<!doctype html><meta charset='utf-8'><style>{CSS}</style>{body}"
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "p.html"
        f.write_text(html, encoding="utf-8")
        exe = next(b for b in BROWSERS if pathlib.Path(b).exists())
        subprocess.run([exe, "--headless", "--disable-gpu", "--no-pdf-header-footer",
                        f"--print-to-pdf={out}", f.as_uri()], check=True, capture_output=True, timeout=120)
    pages = out.read_bytes().count(b"/Type /Page\n") + out.read_bytes().count(b"/Type/Page ") 
    import re
    pages = len(re.findall(rb"/Type\s*/Page[^s]", out.read_bytes()))
    print(f"wrote {out} ({pages} page(s))")

main()
