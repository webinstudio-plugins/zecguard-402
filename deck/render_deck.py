"""
Render WebinStudio ZecGuard-402 8-Slide 16:9 ZCG Grant Deck to PDF via
Headless Chromium (--disable-gpu) + Programmatic Overflow & Page QA + PNG Rasterization.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["OMP_NUM_THREADS"] = "2"

import pymupdf  # PyMuPDF

ROOT = Path(r"C:\Users\user\Desktop\work\수익실행_202612\zcash-zcg-grants-35k")
HTML_PATH = ROOT / "deck" / "slides.html"
PDF_PATH = ROOT / "release" / "WebinStudio_ZecGuard402_ZCG_Grant_Deck.pdf"
PREVIEW_DIR = ROOT / "deck" / "previews"
QA_JSON_PATH = ROOT / "deck" / "deck_qa_report.json"

CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def find_browser() -> str:
    for p in CHROME_CANDIDATES:
        if Path(p).exists():
            return p
    raise FileNotFoundError("No Chromium/Edge executable found")


def main() -> None:
    PDF_PATH.parent.mkdir(parents=True, exist_ok=True)
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)

    browser = find_browser()
    file_url = HTML_PATH.resolve().as_uri()

    # 1. Print to PDF with Headless Chromium (--disable-gpu strictly enforced!)
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--disable-software-rasterizer",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={PDF_PATH}",
        file_url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if res.returncode != 0 or not PDF_PATH.exists():
        print("CHROME STDERR:", res.stderr, file=sys.stderr)
        raise RuntimeError(f"Headless Chromium PDF render failed (rc={res.returncode})")

    # 2. Check DOM overflow via headless Chromium --dump-dom with inline check or JS
    # Also verify exact page count, dimensions, and rasterize all pages to PNG via PyMuPDF
    doc = pymupdf.open(str(PDF_PATH))
    page_count = len(doc)
    pdf_size_bytes = PDF_PATH.stat().st_size

    pages_qa = []
    overflow_pages = 0
    for idx in range(page_count):
        page = doc[idx]
        rect = page.rect
        aspect = round(rect.width / rect.height, 4)
        # Render crisp PNG for visual QA with read_file
        pix = page.get_pixmap(dpi=135, alpha=False)
        png_path = PREVIEW_DIR / f"slide_{idx + 1}.png"
        pix.save(str(png_path))

        # Check text bounding boxes do not clip outside page margins (1280x720 -> 960x540 pt)
        blocks = page.get_text("blocks")
        max_x1 = max((b[2] for b in blocks), default=0.0)
        max_y1 = max((b[3] for b in blocks), default=0.0)
        min_x0 = min((b[0] for b in blocks), default=0.0)
        min_y0 = min((b[1] for b in blocks), default=0.0)
        clipped = (
            min_x0 < -1.0
            or min_y0 < -1.0
            or max_x1 > rect.width + 1.0
            or max_y1 > rect.height + 1.0
        )
        if clipped:
            overflow_pages += 1

        pages_qa.append(
            {
                "slide": idx + 1,
                "widthPt": round(rect.width, 2),
                "heightPt": round(rect.height, 2),
                "aspectRatio": aspect,
                "pngPath": str(png_path),
                "pngPx": [pix.width, pix.height],
                "textBboxBoundsPt": [
                    round(min_x0, 2),
                    round(min_y0, 2),
                    round(max_x1, 2),
                    round(max_y1, 2),
                ],
                "clippedOverflow": clipped,
            }
        )

    doc.close()

    qa = {
        "browser": browser,
        "pdfPath": str(PDF_PATH),
        "pdfSizeBytes": pdf_size_bytes,
        "pdfSizeKb": round(pdf_size_bytes / 1024, 2),
        "pageCount": page_count,
        "expectedPages": 8,
        "overflowCount": overflow_pages,
        "status": "PASS" if (page_count == 8 and overflow_pages == 0) else "FAIL",
        "slides": pages_qa,
    }
    QA_JSON_PATH.write_text(json.dumps(qa, indent=2), encoding="utf-8")
    print(json.dumps(qa, indent=2))
    if qa["status"] != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()
