"""
Luminia AETHOS Deterministic Document & Container Spec-Linter (`doc_verify`)
============================================================================
Real multi-engine structural + semantic verification for:
  - PDF (ISO 32000-1):
      * pypdf(strict=True) full xref & indirect object load
      * MuPDF (`mutool show <file> grep`) strict parser
      * Poppler (`pdfinfo -js <file>`) parser & AcroForm/JS inspector
      * ISO 32000-1 Table 194/195/196 `/AA` trigger placement validator
        (Catalog vs Page vs Annotation/Widget vs Form Field — catches dead `/AA /O` on Widgets!)
      * `/Subtype /Widget` AcroForm integrity (`/FT` required, referenced in Catalog `/AcroForm /Fields`)
      * Raw stream `/Length` vs actual byte-length check (catches off-by-1 trailing newline)
      * Embedded `/S /JavaScript` `/JS` extraction + `node --check` JS syntax verification
        + Acrobat/PDFium JS API signature validation (`app.alert(cMsg, nIcon, nType, cTitle)`!)
  - OOXML (`DOCX`, `XLSX`, `PPTX`):
      * ZIP integrity (`zipfile.testzip()`), required `[Content_Types].xml` & `_rels/.rels`,
        and `lxml.etree` strict XML validation across all XML/rels members.
  - HTML / SVG / XML:
      * Well-formedness (`lxml` / `ElementTree`) + inline `<script>` syntax verification via `node --check`.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ISO 32000-1 Table 194 (Annotations), Table 195 (Page), Table 196 (Form Field), Table 197 (Catalog)
_PDF_AA_VALID_KEYS: Dict[str, set[str]] = {
    "Catalog": {"/WC", "/WS", "/DS", "/WP", "/DP"},
    "Page": {"/O", "/C"},
    "Annot": {"/E", "/X", "/D", "/U", "/Fo", "/Bl", "/PO", "/PC", "/PV", "/PI"},
    "Field": {"/K", "/F", "/V", "/C"},
}


def _check_js_snippet(js_code: str, label: str = "embedded.js") -> Tuple[List[str], List[str]]:
    """Validate JS syntax via `node --check` AND check Acrobat/PDFium JS API signatures."""
    errors: List[str] = []
    warnings: List[str] = []
    code = (js_code or "").strip()
    if not code:
        return errors, warnings

    node_bin = shutil.which("node")
    if node_bin:
        tf_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
                tf.write(code + "\n")
                tf_path = Path(tf.name)
            r = subprocess.run([node_bin, "--check", str(tf_path)], capture_output=True, text=True, timeout=3.0)
            if r.returncode != 0:
                err_lns = [ln.strip() for ln in (r.stderr or r.stdout).splitlines() if ln.strip()]
                errors.append(f"JS syntax error ({label}): " + " | ".join(err_lns[:4])[:320])
        except Exception:
            pass
        finally:
            if tf_path and tf_path.exists():
                try:
                    tf_path.unlink()
                except Exception:
                    pass

    # Acrobat / PDFium JS API signature checks:
    # 1. app.alert(cMsg, nIcon=0..3, nType=0..3, cTitle="", oDoc=null, oCheckbox=null)
    for m in re.finditer(r"\bapp\.alert\s*\(([^)]{1,400})\)", code):
        raw_args = m.group(1).strip()
        if raw_args.startswith("{"):
            # Object-form app.alert({cMsg: ..., nIcon: ..., nType: ..., cTitle: ...}) is valid in Acrobat JS
            continue
        # Split top-level positional args respecting quotes
        args: List[str] = []
        buf: List[str] = []
        qch: Optional[str] = None
        esc = False
        depth = 0
        for ch in raw_args:
            if esc:
                buf.append(ch)
                esc = False
                continue
            if ch == "\\":
                buf.append(ch)
                esc = True
                continue
            if qch:
                buf.append(ch)
                if ch == qch:
                    qch = None
                continue
            if ch in ('"', "'"):
                qch = ch
                buf.append(ch)
            elif ch in "([{":
                depth += 1
                buf.append(ch)
            elif ch in ")]}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        if buf:
            args.append("".join(buf).strip())

        if len(args) >= 2:
            arg0, arg1 = args[0], args[1]
            # First arg cMsg is normally a string; second arg nIcon MUST be integer 0..3!
            if re.fullmatch(r"\d+", arg0) and (arg1.startswith(('"', "'"))):
                errors.append(
                    f"Acrobat/PDFium JS API error ({label}): `app.alert({raw_args[:80]})` has wrong parameter order! "
                    "Signature is `app.alert(cMsg, nIcon, nType, cTitle)` — cMsg (string) is arg 1, "
                    "nIcon (int 0..3) is arg 2, nType (int 0..3) is arg 3, cTitle (string) is arg 4."
                )
            elif arg1.startswith(('"', "'")):
                errors.append(
                    f"Acrobat/PDFium JS API error ({label}): `app.alert` arg 2 (`nIcon={arg1}`) must be an integer 0..3, not a string."
                )
            if len(args) >= 3 and args[2].startswith(('"', "'")):
                errors.append(
                    f"Acrobat/PDFium JS API error ({label}): `app.alert` arg 3 (`nType={args[2]}`) must be an integer 0..3, not a string."
                )

    return errors, warnings


def verify_pdf(path: Path, render_check: bool = False) -> Dict[str, Any]:
    """Run full 4-layer ISO 32000-1 + multi-parser + Acrobat JS audit on a PDF file."""
    errors: List[str] = []
    warnings: List[str] = []
    parsers_run: List[str] = []
    js_blocks: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {"path": str(path), "format": "pdf", "bytes": path.stat().st_size}

    raw_bytes = path.read_bytes()
    if not raw_bytes.startswith(b"%PDF-"):
        errors.append("Missing %PDF- header at byte 0.")

    # 1. Exact stream /Length vs raw stream bytes check (ISO 32000-1 §7.3.8.2)
    stream_pat = re.compile(
        rb"/Length\s+(\d+)\b[^\n]{0,200}?>>\s*stream(\r\n|\n)(.*?)endstream",
        re.DOTALL,
    )
    for idx_s, sm in enumerate(stream_pat.finditer(raw_bytes), 1):
        declared_len = int(sm.group(1))
        body = sm.group(3)
        # Per ISO 32000-1 §7.3.8.2, EOL immediately preceding `endstream` is NOT part of stream data
        actual_no_eol = len(body[:-2]) if body.endswith(b"\r\n") else (len(body[:-1]) if body.endswith((b"\n", b"\r")) else len(body))
        if declared_len != actual_no_eol and declared_len != len(body):
            errors.append(
                f"ISO 32000-1 §7.3.8.2 stream #{idx_s} /Length mismatch: declared={declared_len}, actual={actual_no_eol} bytes."
            )
        elif declared_len == len(body) and actual_no_eol != len(body):
            warnings.append(
                f"ISO 32000-1 §7.3.8.2 stream #{idx_s} /Length off-by-{len(body) - actual_no_eol}: "
                f"declared={declared_len} counts EOL before endstream (spec content length is {actual_no_eol})."
            )

    # 2. pypdf strict=True parser + ISO 32000-1 semantic object-graph audit
    try:
        from pypdf import PdfReader  # type: ignore
        from pypdf.generic import DictionaryObject, IndirectObject  # type: ignore

        parsers_run.append("pypdf(strict=True)")
        reader = PdfReader(str(path), strict=True)
        summary["pages"] = len(reader.pages)
        trailer = reader.trailer
        catalog = trailer.get("/Root")
        if hasattr(catalog, "get_object"):
            catalog = catalog.get_object()
        has_acroform = isinstance(catalog, DictionaryObject) and ("/AcroForm" in catalog)
        acroform_fields: set[int] = set()
        if has_acroform:
            af = catalog["/AcroForm"]
            if hasattr(af, "get_object"):
                af = af.get_object()
            if isinstance(af, DictionaryObject) and "/Fields" in af:
                f_arr = af["/Fields"]
                if hasattr(f_arr, "get_object"):
                    f_arr = f_arr.get_object()
                for ref in (f_arr or []):
                    if isinstance(ref, IndirectObject):
                        acroform_fields.add(ref.idnum)

        xref_tbl = getattr(reader, "xref", {}) or {}
        seen_ids: set[int] = set()
        for gen_map in xref_tbl.values():
            if not isinstance(gen_map, dict):
                continue
            for obj_num in sorted(gen_map.keys()):
                if obj_num in seen_ids:
                    continue
                seen_ids.add(obj_num)
                try:
                    obj = reader.get_object(IndirectObject(obj_num, 0, reader))
                except Exception as exc:
                    errors.append(f"pypdf(strict) object {obj_num} corrupt: {exc}")
                    continue
                if not isinstance(obj, DictionaryObject):
                    continue

                otype = str(obj.get("/Type") or "")
                subtype = str(obj.get("/Subtype") or "")

                # Widget / AcroForm semantic check
                if subtype == "/Widget":
                    if "/FT" not in obj:
                        errors.append(
                            f"ISO 32000-1 Widget defect (obj {obj_num}): `/Subtype /Widget` is missing Field Type `/FT` (e.g. `/Btn`, `/Tx`)."
                        )
                    if not has_acroform:
                        errors.append(
                            f"ISO 32000-1 AcroForm defect (obj {obj_num}): Widget annotation exists but Catalog lacks `/AcroForm`."
                        )
                    elif obj_num not in acroform_fields:
                        warnings.append(
                            f"ISO 32000-1 AcroForm warning (obj {obj_num}): Widget is not listed in Catalog `/AcroForm /Fields`."
                        )

                # /AA trigger placement check (ISO 32000-1 Tables 194-197)
                if "/AA" in obj:
                    aa = obj["/AA"]
                    if hasattr(aa, "get_object"):
                        aa = aa.get_object()
                    if isinstance(aa, DictionaryObject):
                        allowed_keys: set[str] = set()
                        role_label = "Unknown"
                        if otype == "/Catalog":
                            allowed_keys = _PDF_AA_VALID_KEYS["Catalog"]
                            role_label = "Catalog"
                        elif otype == "/Page":
                            allowed_keys = _PDF_AA_VALID_KEYS["Page"]
                            role_label = "Page"
                        elif otype == "/Annot" or subtype == "/Widget":
                            allowed_keys = _PDF_AA_VALID_KEYS["Annot"] | (_PDF_AA_VALID_KEYS["Field"] if "/FT" in obj else set())
                            role_label = "Annot/Widget"
                        elif "/FT" in obj:
                            allowed_keys = _PDF_AA_VALID_KEYS["Field"]
                            role_label = "FormField"
                        if allowed_keys:
                            for k in aa.keys():
                                ks = str(k)
                                if ks not in allowed_keys:
                                    errors.append(
                                        f"ISO 32000-1 Table 194-197 invalid `/AA` key `{ks}` on {role_label} (obj {obj_num}): "
                                        f"valid keys for {role_label} are {sorted(allowed_keys)}."
                                    )

                # Embedded JavaScript action extraction & validation
                if str(obj.get("/S") or "") == "/JavaScript" and "/JS" in obj:
                    js_obj = obj["/JS"]
                    if hasattr(js_obj, "get_object"):
                        js_obj = js_obj.get_object()
                    if hasattr(js_obj, "get_data"):
                        js_txt = js_obj.get_data().decode("utf-8", errors="replace")
                    else:
                        js_txt = str(js_obj)
                    js_errs, js_warns = _check_js_snippet(js_txt, label=f"obj_{obj_num}_JS")
                    errors.extend(js_errs)
                    warnings.extend(js_warns)
                    js_blocks.append({"obj": obj_num, "length": len(js_txt), "preview": js_txt[:160]})
    except ImportError:
        warnings.append("pypdf not installed; skipped strict Python PDF AST check.")
    except Exception as exc:
        errors.append(f"pypdf(strict) fatal parse error: {exc}")

    # 3. MuPDF (`mutool`) strict validation
    mutool_bin = shutil.which("mutool")
    if mutool_bin:
        parsers_run.append("mutool")
        try:
            r_mu = subprocess.run([mutool_bin, "show", str(path), "grep"], capture_output=True, text=True, timeout=5.0)
            for ln in (r_mu.stderr or "").splitlines():
                ls = ln.strip()
                if not ls:
                    continue
                low = ls.lower()
                if any(k in low for k in ("syntax error", "error:", "cannot load object")):
                    errors.append(f"mutool: {ls}")
                elif "warning:" in low:
                    warnings.append(f"mutool: {ls}")
            if r_mu.returncode != 0 and not any(e.startswith("mutool:") for e in errors):
                errors.append(f"mutool exited {r_mu.returncode}: {(r_mu.stderr or r_mu.stdout)[:240]}")
        except Exception as exc:
            warnings.append(f"mutool execution error: {exc}")

    # 4. Poppler (`pdfinfo -js`) validation
    pdfinfo_bin = shutil.which("pdfinfo")
    if pdfinfo_bin:
        parsers_run.append("pdfinfo -js")
        try:
            r_pi = subprocess.run([pdfinfo_bin, "-js", str(path)], capture_output=True, text=True, timeout=5.0)
            for ln in (r_pi.stderr or "").splitlines():
                ls = ln.strip()
                if not ls:
                    continue
                if "Syntax Error" in ls or "Error" in ls:
                    errors.append(f"pdfinfo: {ls}")
                elif "Syntax Warning" in ls or "Warning" in ls:
                    warnings.append(f"pdfinfo: {ls}")
            for ln in (r_pi.stdout or "").splitlines():
                if ln.startswith(("Pages:", "Form:", "JavaScript:", "PDF version:")):
                    k, _, v = ln.partition(":")
                    summary[k.strip().lower().replace(" ", "_")] = v.strip()
        except Exception as exc:
            warnings.append(f"pdfinfo execution error: {exc}")

    # 5. Optional raster render check via pdftoppm
    if render_check:
        ppm_bin = shutil.which("pdftoppm")
        if ppm_bin:
            parsers_run.append("pdftoppm")
            try:
                with tempfile.TemporaryDirectory(prefix="aethos_pdf_render_") as td:
                    out_pref = str(Path(td) / "page")
                    r_pm = subprocess.run(
                        [ppm_bin, "-png", "-f", "1", "-l", "1", "-r", "72", str(path), out_pref],
                        capture_output=True,
                        text=True,
                        timeout=8.0,
                    )
                    rendered = list(Path(td).glob("page*.png"))
                    summary["rendered_page1_ok"] = (r_pm.returncode == 0 and bool(rendered))
                    if r_pm.returncode != 0 or not rendered:
                        errors.append(f"pdftoppm render failed (rc={r_pm.returncode}): {(r_pm.stderr or '')[:200]}")
            except Exception as exc:
                warnings.append(f"pdftoppm render error: {exc}")

    # Also scan raw PDF text for any embedded `/JS (...)` that pypdf failed to load (balanced-parens PDF literal string)
    if not js_blocks:
        for jm in re.finditer(rb"/JS\s*\(", raw_bytes):
            i = jm.end()
            depth = 1
            buf = bytearray()
            while i < len(raw_bytes) and depth > 0 and len(buf) < 4000:
                ch = raw_bytes[i]
                if ch == 0x5C and i + 1 < len(raw_bytes):
                    buf.append(raw_bytes[i + 1])
                    i += 2
                    continue
                if ch == 0x28:
                    depth += 1
                    buf.append(ch)
                elif ch == 0x29:
                    depth -= 1
                    if depth > 0:
                        buf.append(ch)
                else:
                    buf.append(ch)
                i += 1
            raw_js = buf.decode("latin-1", errors="replace")
            if raw_js.strip():
                js_errs, js_warns = _check_js_snippet(raw_js, label="raw_JS_fallback")
                errors.extend(js_errs)
                warnings.extend(js_warns)

    dedup_err = list(dict.fromkeys(errors))
    dedup_warn = list(dict.fromkeys(warnings))
    return {
        "success": True,
        "valid": len(dedup_err) == 0,
        "verdict": "PASS" if (not dedup_err and not dedup_warn) else ("PASS_WITH_WARNINGS" if not dedup_err else "FAIL"),
        "parsers_run": parsers_run,
        "summary": summary,
        "js_blocks": js_blocks,
        "errors": dedup_err,
        "warnings": dedup_warn,
    }


def verify_ooxml(path: Path) -> Dict[str, Any]:
    """Validate DOCX / XLSX / PPTX ZIP container, required OOXML parts, and strict XML."""
    errors: List[str] = []
    warnings: List[str] = []
    parsers_run = ["zipfile", "xml"]
    try:
        from lxml import etree as ET  # type: ignore
        parsers_run[1] = "lxml"
    except ImportError:
        import xml.etree.ElementTree as ET  # type: ignore

    if not zipfile.is_zipfile(path):
        return {
            "success": True,
            "valid": False,
            "verdict": "FAIL",
            "parsers_run": parsers_run,
            "errors": [f"{path.name} is not a valid ZIP/OOXML container."],
            "warnings": [],
        }

    xml_checked = 0
    with zipfile.ZipFile(path, "r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            errors.append(f"Corrupt ZIP member CRC: {bad_member}")
        names = set(zf.namelist())
        for req in ("[Content_Types].xml", "_rels/.rels"):
            if req not in names:
                errors.append(f"Missing required OOXML part: {req}")
        ext = path.suffix.lower()
        if ext == ".docx" and "word/document.xml" not in names:
            errors.append("Missing required DOCX part: word/document.xml")
        elif ext == ".xlsx" and "xl/workbook.xml" not in names:
            errors.append("Missing required XLSX part: xl/workbook.xml")
        elif ext == ".pptx" and "ppt/presentation.xml" not in names:
            errors.append("Missing required PPTX part: ppt/presentation.xml")

        for member in sorted(names):
            if member.endswith((".xml", ".rels")):
                try:
                    data = zf.read(member)
                    ET.fromstring(data)
                    xml_checked += 1
                except Exception as exc:
                    errors.append(f"XML parse error in {member}: {exc}")

    return {
        "success": True,
        "valid": len(errors) == 0,
        "verdict": "PASS" if not errors else "FAIL",
        "parsers_run": parsers_run,
        "summary": {"path": str(path), "format": path.suffix.lower().lstrip("."), "bytes": path.stat().st_size, "xml_parts_verified": xml_checked},
        "errors": errors,
        "warnings": warnings,
    }


def verify_markup(path: Path) -> Dict[str, Any]:
    """Validate HTML, SVG, or XML structure + any inline `<script>` JS blocks via `node --check`."""
    errors: List[str] = []
    warnings: List[str] = []
    ext = path.suffix.lower()
    raw = path.read_text(encoding="utf-8", errors="replace")
    parsers_run: List[str] = []

    if ext in (".xml", ".svg"):
        parsers_run.append("xml")
        try:
            import xml.etree.ElementTree as ET
            ET.fromstring(raw)
        except Exception as exc:
            errors.append(f"{ext.upper()} parse error: {exc}")
    else:
        parsers_run.append("html_script_audit")

    # Validate inline <script> blocks (without external src=) via node --check
    for idx_sc, sm in enumerate(re.finditer(r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", raw, flags=re.DOTALL | re.IGNORECASE), 1):
        sc_body = sm.group(1).strip()
        if sc_body:
            if "node --check" not in parsers_run and shutil.which("node"):
                parsers_run.append("node --check")
            je, jw = _check_js_snippet(sc_body, label=f"inline_script_{idx_sc}")
            errors.extend(je)
            warnings.extend(jw)

    return {
        "success": True,
        "valid": len(errors) == 0,
        "verdict": "PASS" if (not errors and not warnings) else ("PASS_WITH_WARNINGS" if not errors else "FAIL"),
        "parsers_run": parsers_run,
        "summary": {"path": str(path), "format": ext.lstrip("."), "bytes": path.stat().st_size},
        "errors": errors,
        "warnings": warnings,
    }


def verify_document(path: str | Path, render_check: bool = False) -> Dict[str, Any]:
    """Unified entry point for deterministic document & container spec verification."""
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        return {"success": False, "error": f"Document does not exist: {path}"}
    ext = p.suffix.lower()
    if ext == ".pdf":
        return verify_pdf(p, render_check=render_check)
    if ext in (".docx", ".xlsx", ".pptx"):
        return verify_ooxml(p)
    if ext in (".html", ".htm", ".svg", ".xml"):
        return verify_markup(p)
    return {
        "success": False,
        "error": f"Unsupported document format '{ext}'. Supported: .pdf, .docx, .xlsx, .pptx, .html, .svg, .xml",
    }
