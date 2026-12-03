"""CyberSight V3 — Automated PDF Quality Assurance & Visual Render Verification."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import pymupdf


def validate_generated_pdf(
    pdf_path: Path,
    *,
    expected_report_id: str,
    required_keywords: List[str] | None = None,
    min_pages: int = 2,
    require_images: bool = True,
) -> Dict[str, Any]:
    """Open generated PDF with PyMuPDF and verify structural, text, and visual integrity."""
    if not pdf_path.is_file():
        return {"passed": False, "errors": [f"PDF does not exist: {pdf_path}"], "page_count": 0}

    errors: List[str] = []
    warnings: List[str] = []
    doc = pymupdf.open(str(pdf_path))
    try:
        page_count = len(doc)
        if page_count < min_pages:
            errors.append(f"Expected at least {min_pages} pages, found {page_count}.")

        all_text_parts: List[str] = []
        image_count = 0
        blank_pages: List[int] = []
        bad_dims: List[int] = []

        for idx in range(page_count):
            page = doc[idx]
            rect = page.rect
            # A4 width ~595pt, height ~842pt
            if rect.width < 550 or rect.height < 800:
                bad_dims.append(idx + 1)
            txt = page.get_text("text") or ""
            if not txt.strip():
                blank_pages.append(idx + 1)
            all_text_parts.append(txt)
            image_count += len(page.get_images(full=True))

        full_text = "\n".join(all_text_parts)

        if blank_pages:
            errors.append(f"Blank pages detected: {blank_pages}")
        if bad_dims:
            errors.append(f"Non-A4 page dimensions on pages: {bad_dims}")
        if expected_report_id and expected_report_id not in full_text:
            errors.append(f"Report ID '{expected_report_id}' not found in rendered PDF text.")
        if "CyberSight" not in full_text:
            errors.append("Missing 'CyberSight' branding in rendered PDF.")
        if require_images and image_count == 0:
            errors.append("Expected embedded chart/graph images, found 0.")

        for kw in (required_keywords or []):
            if kw.lower() not in full_text.lower():
                warnings.append(f"Expected keyword '{kw}' missing in PDF text.")

        if "VEYTRIX" in full_text:
            # Allow only explicit historical compatibility mentions
            for line in full_text.splitlines():
                if "VEYTRIX" in line and "legacy" not in line.lower() and "historical" not in line.lower() and "rebrand" not in line.lower() and "alias" not in line.lower():
                    warnings.append(f"Unexpected VEYTRIX text in PDF line: {line.strip()[:80]}")

        return {
            "passed": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
            "page_count": page_count,
            "image_count": image_count,
            "total_characters": len(full_text),
            "byte_size": pdf_path.stat().st_size,
        }
    finally:
        doc.close()


def render_pdf_pages_to_png(pdf_path: Path, out_dir: Path, pages: List[int] | None = None, zoom: float = 1.6) -> List[Path]:
    """Render selected 1-based PDF pages to PNG files for visual inspection."""
    out_dir.mkdir(parents=True, exist_ok=True)
    doc = pymupdf.open(str(pdf_path))
    rendered: List[Path] = []
    try:
        mat = pymupdf.Matrix(zoom, zoom)
        targets = pages if pages else list(range(1, len(doc) + 1))
        for pno in targets:
            if 1 <= pno <= len(doc):
                pix = doc[pno - 1].get_pixmap(matrix=mat, alpha=False)
                out_file = out_dir / f"{pdf_path.stem}_page_{pno}.png"
                pix.save(str(out_file))
                rendered.append(out_file)
    finally:
        doc.close()
    return rendered
