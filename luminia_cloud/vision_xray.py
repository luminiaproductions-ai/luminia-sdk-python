"""
Luminia Vision X-Ray — Deterministic Pixel-per-Pixel, Byte-Level & Signal Forensics Engine
==========================================================================================
Pure local Python (PIL + NumPy + stdlib) deterministic forensics toolkit for AETHOS aethos-palamedes
and LuminiaCode. Zero cloud egress, zero prompt-injection side effects.

All untrusted strings extracted from files (EXIF, PNG chunks, binary ASCII, PCAP payloads)
are strictly sanitized (control chars stripped, bounded length) and isolated under
`untrusted_artifact_bytes` so adversarial file payloads can never prompt-inject AETHOS.

Supported modes:
  - fovea       : 1:1 pixel-exact zoom crop with coordinate grid PNG + (x,y)->(R,G,B,A,#HEX) table
  - diff        : |A - B| pixel-exact diff heatmap PNG, changed pixel stats, PSNR & tight bboxes
  - stego       : LSB bit-plane slicing PNGs (bit 0..7), Chi-Square PoV test, PNG/JPEG chunk &
                  polyglot trailing-byte scanner (IEND/FFD9 + embedded ZIP/ELF/PDF/PE signatures)
  - forensics   : ELA (Error Level Analysis) PNG, high-pass noise residual PNG, 2D FFT spectrum PNG
  - binvis      : 2D Hilbert-curve + Shannon entropy byte-vision map PNG of ANY binary + top regions
  - bin_offset  : Exact 1-to-1 reverse mapping from binvis (x,y) pixel OR raw offset -> 0xHEX + dump
  - signal_xray : Tier 2 omni-spectral X-Ray — STFT Spectrogram + FFT peaks (.wav / raw .iq) and
                  2D Packet-Timing x Payload-Entropy matrix + beaconing detector (.pcap / .pcapng)
"""

from __future__ import annotations

import hashlib
import io
import math
import os
import re
import struct
import wave
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from PIL import Image, ImageDraw, ImageFilter


EMBEDDED_SIGNATURES: List[Tuple[bytes, str]] = [
    (b"PK\x03\x04", "ZIP/OOXML/APK"),
    (b"\x7fELF", "ELF binary"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"\x1f\x8b\x08", "GZIP stream"),
    (b"MZ\x90\x00", "PE/MZ executable"),
    (b"OggS", "OGG container"),
]


def _safe_ascii_fence(raw: bytes, max_len: int = 240) -> str:
    """Sanitize untrusted file bytes into safe single-line printable ASCII (anti-prompt-injection)."""
    if not raw:
        return ""
    clipped = raw[:max_len]
    out = []
    for b in clipped:
        if 32 <= b <= 126:
            out.append(chr(b))
        elif b in (9, 10, 13):
            out.append(" ")
        else:
            out.append(".")
    s = re.sub(r"\s+", " ", "".join(out)).strip()
    if len(raw) > max_len:
        s += f" ...[+{len(raw) - max_len} bytes]"
    return s


def _sha256_short(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:12]


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    probs = counts[counts > 0] / float(arr.size)
    return float(-np.sum(probs * np.log2(probs)))


# ---------------------------------------------------------------------------
# Hilbert curve exact bijection (d <-> (x, y)) for 2D binary byte-vision
# ---------------------------------------------------------------------------

def _hilbert_rot(n: int, x: int, y: int, rx: int, ry: int) -> Tuple[int, int]:
    if ry == 0:
        if rx == 1:
            x = n - 1 - x
            y = n - 1 - y
        return y, x
    return x, y


def hilbert_d2xy(n: int, d: int) -> Tuple[int, int]:
    """Convert Hilbert curve index `d` in [0, n*n) to (x, y) for power-of-2 `n`."""
    x = y = 0
    t = d
    s = 1
    while s < n:
        rx = 1 & (t // 2)
        ry = 1 & (t ^ rx)
        x, y = _hilbert_rot(s, x, y, rx, ry)
        x += s * rx
        y += s * ry
        t //= 4
        s *= 2
    return x, y


def hilbert_xy2d(n: int, x: int, y: int) -> int:
    """Convert (x, y) in [0, n) x [0, n) back to exact Hilbert curve index `d`."""
    d = 0
    s = n // 2
    while s > 0:
        rx = 1 if (x & s) > 0 else 0
        ry = 1 if (y & s) > 0 else 0
        d += s * s * ((3 * rx) ^ ry)
        x, y = _hilbert_rot(s, x, y, rx, ry)
        s //= 2
    return d


def _hilbert_coords_vec(n: int) -> Tuple[np.ndarray, np.ndarray]:
    """Vectorized Hilbert d -> (x, y) table for fast 2D rendering."""
    total = n * n
    t = np.arange(total, dtype=np.int64)
    x = np.zeros(total, dtype=np.int64)
    y = np.zeros(total, dtype=np.int64)
    s = 1
    while s < n:
        rx = (t >> 1) & 1
        ry = (t ^ rx) & 1
        mask_rot = ry == 0
        mask_flip = mask_rot & (rx == 1)
        x_new = np.where(mask_flip, s - 1 - x, x)
        y_new = np.where(mask_flip, s - 1 - y, y)
        x, y = np.where(mask_rot, y_new, x_new), np.where(mask_rot, x_new, y_new)
        x += s * rx
        y += s * ry
        t >>= 2
        s <<= 1
    return x, y


def _ensure_out_dir(out_dir: Optional[Path]) -> Path:
    d = Path(out_dir) if out_dir else Path("/tmp/luminia_vision_xray")
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------------------------------------------------------
# Mode 1: Fovea 1:1 Pixel-Exact Zoom + Hex Matrix
# ---------------------------------------------------------------------------

def xray_fovea(
    path: Path,
    out_dir: Path,
    x: Optional[int] = None,
    y: Optional[int] = None,
    bbox: Optional[List[int]] = None,
    radius: int = 16,
    zoom: int = 16,
) -> Dict[str, Any]:
    with Image.open(path) as im:
        rgba = im.convert("RGBA")
        w, h = rgba.size

    if bbox and len(bbox) == 4:
        x1, y1, x2, y2 = [int(v) for v in bbox]
    else:
        cx = w // 2 if x is None else int(x)
        cy = h // 2 if y is None else int(y)
        r = max(2, min(int(radius), 64))
        x1, y1, x2, y2 = cx - r, cy - r, cx + r, cy + r

    x1 = max(0, min(x1, w - 1))
    y1 = max(0, min(y1, h - 1))
    x2 = max(x1 + 1, min(x2, w))
    y2 = max(y1 + 1, min(y2, h))
    # Cap crop to 128x128 so nearest-neighbor grid stays readable & fast
    if (x2 - x1) > 128:
        x2 = x1 + 128
    if (y2 - y1) > 128:
        y2 = y1 + 128

    crop = rgba.crop((x1, y1, x2, y2))
    cw, ch = crop.size
    arr = np.array(crop, dtype=np.uint8)

    # Render crisp pixel-grid overlay with top/left coordinate ruler
    eff_zoom = max(4, min(int(zoom), 24)) if max(cw, ch) <= 48 else max(4, min(int(zoom), 10))
    pad_l, pad_t = 44, 24
    canvas = Image.new("RGB", (pad_l + cw * eff_zoom + 1, pad_t + ch * eff_zoom + 1), (18, 22, 30))
    scaled = crop.convert("RGB").resize((cw * eff_zoom, ch * eff_zoom), Image.Resampling.NEAREST)
    canvas.paste(scaled, (pad_l, pad_t))
    draw = ImageDraw.Draw(canvas)
    step = 1 if max(cw, ch) <= 24 else (4 if max(cw, ch) <= 64 else 8)
    for gx in range(cw + 1):
        px = pad_l + gx * eff_zoom
        col = (90, 140, 210) if (gx % step == 0) else (45, 55, 70)
        draw.line([(px, pad_t), (px, pad_t + ch * eff_zoom)], fill=col, width=1)
        if gx < cw and gx % step == 0:
            draw.text((px + 2, 4), str(x1 + gx), fill=(200, 225, 255))
    for gy in range(ch + 1):
        py = pad_t + gy * eff_zoom
        col = (90, 140, 210) if (gy % step == 0) else (45, 55, 70)
        draw.line([(pad_l, py), (pad_l + cw * eff_zoom, py)], fill=col, width=1)
        if gy < ch and gy % step == 0:
            draw.text((4, py + 1), str(y1 + gy), fill=(200, 225, 255))

    tag = _sha256_short(f"{path}:{x1},{y1},{x2},{y2}".encode())
    out_png = out_dir / f"fovea_{path.stem}_{tag}.png"
    canvas.save(out_png)

    # Exact pixel sample table (center + corners + evenly sampled grid up to 49 pixels)
    samples: List[Dict[str, Any]] = []
    if cw * ch <= 64:
        pts = [(ix, iy) for iy in range(ch) for ix in range(cw)]
    else:
        sx = np.unique(np.linspace(0, cw - 1, 7, dtype=int))
        sy = np.unique(np.linspace(0, ch - 1, 7, dtype=int))
        pts = [(int(ix), int(iy)) for iy in sy for ix in sx]
    for ix, iy in pts:
        r_v, g_v, b_v, a_v = [int(v) for v in arr[iy, ix]]
        samples.append({
            "x": x1 + ix,
            "y": y1 + iy,
            "rgba": [r_v, g_v, b_v, a_v],
            "hex": f"#{r_v:02X}{g_v:02X}{b_v:02X}",
        })

    flat_rgb = arr[:, :, :3].reshape(-1, 3)
    uniq_colors, counts = np.unique(flat_rgb, axis=0, return_counts=True)
    top_idx = np.argsort(-counts)[:8]
    dominant_colors = [
        {"hex": f"#{int(uniq_colors[i][0]):02X}{int(uniq_colors[i][1]):02X}{int(uniq_colors[i][2]):02X}", "pixels": int(counts[i])}
        for i in top_idx
    ]
    center_px = arr[ch // 2, cw // 2]
    return {
        "success": True,
        "mode": "fovea",
        "source_path": str(path),
        "image_size": [w, h],
        "crop_bbox": [x1, y1, x2, y2],
        "crop_size": [cw, ch],
        "artifact_png": str(out_png),
        "center_pixel": {
            "x": x1 + cw // 2,
            "y": y1 + ch // 2,
            "rgba": [int(v) for v in center_px],
            "hex": f"#{int(center_px[0]):02X}{int(center_px[1]):02X}{int(center_px[2]):02X}",
        },
        "unique_rgb_colors": int(len(uniq_colors)),
        "dominant_colors": dominant_colors,
        "pixel_samples": samples,
    }


# ---------------------------------------------------------------------------
# Mode 2: Pixel-Exact Visual Diff (|A - B|)
# ---------------------------------------------------------------------------

def xray_diff(path_a: Path, path_b: Path, out_dir: Path, threshold: int = 0) -> Dict[str, Any]:
    with Image.open(path_a) as ia, Image.open(path_b) as ib:
        ra = ia.convert("RGBA")
        rb = ib.convert("RGBA")
        wa, ha = ra.size
        wb, hb = rb.size

    size_match = (wa == wb) and (ha == hb)
    w, h = min(wa, wb), min(ha, hb)
    aa = np.array(ra.crop((0, 0, w, h)), dtype=np.int16)
    ab = np.array(rb.crop((0, 0, w, h)), dtype=np.int16)
    delta = np.abs(aa - ab)
    max_per_px = delta.max(axis=2)
    mask = max_per_px > int(threshold)
    changed_pixels = int(np.count_nonzero(mask))
    total_pixels = int(w * h)
    diff_rgb_f = aa[:, :, :3].astype(np.float64) - ab[:, :, :3].astype(np.float64)
    mse = float(np.mean(diff_rgb_f * diff_rgb_f))
    psnr_db = float("inf") if mse == 0.0 else round(10.0 * math.log10((255.0 ** 2) / mse), 3)

    # Find overall tight bbox + coarse tile bboxes for changed regions
    bboxes: List[Dict[str, Any]] = []
    if changed_pixels > 0:
        ys, xs = np.where(mask)
        overall_bbox = [int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1]
        tile = max(16, min(w, h) // 16)
        for ty in range(0, h, tile):
            for tx in range(0, w, tile):
                sub = mask[ty : ty + tile, tx : tx + tile]
                cnt = int(np.count_nonzero(sub))
                if cnt > 0:
                    sy, sx = np.where(sub)
                    bboxes.append({
                        "bbox": [tx + int(sx.min()), ty + int(sy.min()), tx + int(sx.max()) + 1, ty + int(sy.max()) + 1],
                        "changed_pixels": cnt,
                        "max_delta": int(max_per_px[ty : ty + tile, tx : tx + tile].max()),
                    })
        bboxes.sort(key=lambda d: d["changed_pixels"], reverse=True)
    else:
        overall_bbox = None

    # Render high-visibility diff heatmap PNG (dimmed base + hot magenta/yellow diffs)
    base_rgb = (aa[:, :, :3].astype(np.float32) * 0.35).astype(np.uint8)
    heat = base_rgb.copy()
    if changed_pixels > 0:
        boost = np.clip(max_per_px.astype(np.float32) * 8.0, 110.0, 255.0).astype(np.uint8)
        heat[mask, 0] = 255
        heat[mask, 1] = np.where(max_per_px[mask] > 32, 220, 40)
        heat[mask, 2] = boost[mask]
    out_img = Image.fromarray(heat, mode="RGB")
    if overall_bbox:
        dr = ImageDraw.Draw(out_img)
        dr.rectangle(overall_bbox, outline=(0, 255, 180), width=1)
    tag = _sha256_short(f"{path_a}:{path_b}:{changed_pixels}".encode())
    out_png = out_dir / f"diff_{path_a.stem}_vs_{path_b.stem}_{tag}.png"
    out_img.save(out_png)

    return {
        "success": True,
        "mode": "diff",
        "path_a": str(path_a),
        "path_b": str(path_b),
        "size_a": [wa, ha],
        "size_b": [wb, hb],
        "size_match": size_match,
        "identical_pixels": bool(size_match and changed_pixels == 0),
        "changed_pixels": changed_pixels,
        "total_pixels": total_pixels,
        "changed_pct": round(100.0 * changed_pixels / max(1, total_pixels), 5),
        "max_channel_delta": int(max_per_px.max()) if total_pixels else 0,
        "mse": round(mse, 6),
        "psnr_db": psnr_db if math.isfinite(psnr_db) else "INF",
        "overall_changed_bbox": overall_bbox,
        "top_changed_regions": bboxes[:16],
        "artifact_png": str(out_png),
    }


# ---------------------------------------------------------------------------
# Mode 3: LSB Bit-Plane Slicing, Chi-Square Steganalysis & Polyglot Scanner
# ---------------------------------------------------------------------------

def _chi_square_lsb(channel_vals: np.ndarray) -> Dict[str, Any]:
    """Pairs-of-Values (PoV) Chi-Square test for sequential/dense LSB replacement steganography."""
    hist = np.bincount(channel_vals.ravel(), minlength=256).astype(np.float64)
    even = hist[0::2]
    odd = hist[1::2]
    expected = (even + odd) / 2.0
    valid = expected >= 5.0
    if not np.any(valid):
        return {"chi2": 0.0, "dof": 0, "lsb_ones_ratio": round(float(np.mean(channel_vals & 1)), 5), "suspicion": "insufficient_data"}
    chi2 = float(np.sum(((even[valid] - expected[valid]) ** 2 + (odd[valid] - expected[valid]) ** 2) / expected[valid]))
    dof = int(np.count_nonzero(valid)) - 1
    reduced = chi2 / max(1, dof)
    ones_ratio = float(np.mean(channel_vals & 1))
    # Very low reduced chi2 (< 0.45) with near 0.50 LSB ratio indicates PoV equalization (classic LSB replacement)
    if dof >= 20 and reduced < 0.45 and abs(ones_ratio - 0.5) < 0.02:
        susp = "high"
    elif dof >= 20 and reduced < 0.80 and abs(ones_ratio - 0.5) < 0.03:
        susp = "medium"
    else:
        susp = "low"
    return {
        "chi2": round(chi2, 3),
        "dof": max(0, dof),
        "reduced_chi2": round(reduced, 4),
        "lsb_ones_ratio": round(ones_ratio, 5),
        "suspicion": susp,
    }


def _scan_raw_container_bytes(raw: bytes) -> Dict[str, Any]:
    """Inspect PNG chunks / JPEG markers / trailing bytes after EOF / embedded magic signatures."""
    info: Dict[str, Any] = {
        "file_size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "magic_hex": raw[:16].hex(),
        "container": "unknown",
        "trailing_bytes_after_eof": 0,
        "trailing_hex_preview": "",
        "embedded_signatures": [],
        "untrusted_artifact_bytes": {},
    }
    # PNG chunk parser
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        info["container"] = "PNG"
        pos = 8
        chunks = []
        text_chunks = []
        iend_end = None
        while pos + 8 <= len(raw):
            clen = struct.unpack(">I", raw[pos : pos + 4])[0]
            ctype = raw[pos + 4 : pos + 8]
            cdata_start = pos + 8
            cdata_end = cdata_start + clen
            if cdata_end + 4 > len(raw):
                chunks.append({"type": _safe_ascii_fence(ctype, 8), "offset": pos, "length": clen, "truncated": True})
                break
            ctype_s = _safe_ascii_fence(ctype, 8)
            chunks.append({"type": ctype_s, "offset": pos, "length": clen})
            if ctype in (b"tEXt", b"iTXt", b"zTXt"):
                payload = raw[cdata_start:cdata_end]
                if ctype == b"zTXt" and b"\x00" in payload:
                    k, rest = payload.split(b"\x00", 1)
                    try:
                        dec = zlib.decompress(rest[1:])
                        text_chunks.append({"chunk": "zTXt", "key": _safe_ascii_fence(k, 64), "value": _safe_ascii_fence(dec, 240)})
                    except Exception:
                        text_chunks.append({"chunk": "zTXt", "key": _safe_ascii_fence(k, 64), "value": "<zlib_error>"})
                else:
                    text_chunks.append({"chunk": ctype_s, "value": _safe_ascii_fence(payload, 240)})
            pos = cdata_end + 4
            if ctype == b"IEND":
                iend_end = pos
                break
        info["png_chunks"] = chunks[:40]
        if text_chunks:
            info["untrusted_artifact_bytes"]["png_text_chunks"] = text_chunks[:16]
        if iend_end is not None and iend_end < len(raw):
            trail = raw[iend_end:]
            info["trailing_bytes_after_eof"] = len(trail)
            info["trailing_offset_hex"] = hex(iend_end)
            info["trailing_hex_preview"] = trail[:64].hex()
            info["untrusted_artifact_bytes"]["trailing_ascii"] = _safe_ascii_fence(trail, 240)

    # JPEG marker / EOI parser
    elif raw.startswith(b"\xff\xd8"):
        info["container"] = "JPEG"
        eoi_idx = raw.rfind(b"\xff\xd9")
        if eoi_idx != -1 and (eoi_idx + 2) < len(raw):
            trail = raw[eoi_idx + 2 :]
            info["trailing_bytes_after_eof"] = len(trail)
            info["trailing_offset_hex"] = hex(eoi_idx + 2)
            info["trailing_hex_preview"] = trail[:64].hex()
            info["untrusted_artifact_bytes"]["trailing_ascii"] = _safe_ascii_fence(trail, 240)
        # Extract COM (0xFFFE) and APP1 (0xFFE1) headers safely
        comments = []
        pos = 2
        while pos + 4 <= len(raw):
            if raw[pos] != 0xFF:
                break
            marker = raw[pos + 1]
            if marker in (0xDA, 0xD9):  # SOS / EOI
                break
            if 0xD0 <= marker <= 0xD8 or marker == 0x01:
                pos += 2
                continue
            seg_len = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
            seg_data = raw[pos + 4 : pos + 2 + seg_len]
            if marker == 0xFE:
                comments.append({"marker": "COM", "offset": hex(pos), "value": _safe_ascii_fence(seg_data, 240)})
            elif marker == 0xE1:
                comments.append({"marker": "APP1/EXIF_XMP", "offset": hex(pos), "length": seg_len, "preview": _safe_ascii_fence(seg_data, 180)})
            pos += 2 + max(2, seg_len)
        if comments:
            info["untrusted_artifact_bytes"]["jpeg_segments"] = comments[:12]

    # Embedded magic signatures anywhere past byte 0
    found_sigs = []
    for sig, label in EMBEDDED_SIGNATURES:
        start = 1
        hits = 0
        while hits < 4:
            idx = raw.find(sig, start)
            if idx == -1:
                break
            found_sigs.append({"signature": label, "offset": idx, "offset_hex": hex(idx)})
            start = idx + len(sig)
            hits += 1
    info["embedded_signatures"] = found_sigs
    return info


def xray_stego(path: Path, out_dir: Path, bit: int = 0, channel: str = "ALL") -> Dict[str, Any]:
    raw = path.read_bytes()
    container_info = _scan_raw_container_bytes(raw)
    bit_i = max(0, min(int(bit), 7))
    ch_req = str(channel or "ALL").upper()

    with Image.open(path) as im:
        rgba = im.convert("RGBA")
        arr = np.array(rgba, dtype=np.uint8)
        w, h = rgba.size

    planes = {}
    chi_stats = {}
    for idx, ch_name in enumerate(("R", "G", "B", "A")):
        ch_arr = arr[:, :, idx]
        planes[ch_name] = (((ch_arr >> bit_i) & 1) * 255).astype(np.uint8)
        if ch_name != "A" or np.any(ch_arr != 255):
            chi_stats[ch_name] = _chi_square_lsb(ch_arr)

    # Extract ASCII preview from RGB LSB bitstream (first 256 bytes, strictly fenced!)
    rgb_lsb_bits = (arr[:, :, :3] & 1).ravel()[: 256 * 8]
    lsb_bytes = np.packbits(rgb_lsb_bits).tobytes()
    printable_ratio = sum(1 for b in lsb_bytes if 32 <= b <= 126 or b in (9, 10, 13)) / max(1, len(lsb_bytes))
    container_info["untrusted_artifact_bytes"]["rgb_lsb_leading_ascii"] = _safe_ascii_fence(lsb_bytes, 160)

    tag = _sha256_short(f"{path}:b{bit_i}:{ch_req}".encode())
    if ch_req in ("R", "G", "B", "A"):
        out_png = out_dir / f"stego_bit{bit_i}_{ch_req}_{path.stem}_{tag}.png"
        Image.fromarray(planes[ch_req], mode="L").save(out_png)
    else:
        # 2x2 composite: R-bit, G-bit, B-bit, and RGB combined bit-plane
        rgb_comb = np.stack([planes["R"], planes["G"], planes["B"]], axis=2)
        comp = Image.new("RGB", (w * 2, h * 2), (0, 0, 0))
        comp.paste(Image.fromarray(planes["R"], mode="L").convert("RGB"), (0, 0))
        comp.paste(Image.fromarray(planes["G"], mode="L").convert("RGB"), (w, 0))
        comp.paste(Image.fromarray(planes["B"], mode="L").convert("RGB"), (0, h))
        comp.paste(Image.fromarray(rgb_comb, mode="RGB"), (w, h))
        dr = ImageDraw.Draw(comp)
        for lx, ly, lbl in ((6, 6, f"R bit {bit_i}"), (w + 6, 6, f"G bit {bit_i}"), (6, h + 6, f"B bit {bit_i}"), (w + 6, h + 6, f"RGB bit {bit_i}")):
            dr.rectangle([lx - 2, ly - 2, lx + 74, ly + 14], fill=(0, 0, 0))
            dr.text((lx, ly), lbl, fill=(0, 255, 180))
        out_png = out_dir / f"stego_bit{bit_i}_quad_{path.stem}_{tag}.png"
        comp.save(out_png)

    return {
        "success": True,
        "mode": "stego",
        "source_path": str(path),
        "image_size": [w, h],
        "bit_plane": bit_i,
        "channel": ch_req,
        "artifact_png": str(out_png),
        "lsb_chi_square": chi_stats,
        "rgb_lsb_leading_printable_ratio": round(printable_ratio, 4),
        "container_forensics": container_info,
    }


# ---------------------------------------------------------------------------
# Mode 4: Image Forensics (ELA + Noise Residual + 2D FFT Spectrum)
# ---------------------------------------------------------------------------

def xray_forensics(path: Path, out_dir: Path, ela_quality: int = 90, ela_scale: float = 15.0) -> Dict[str, Any]:
    raw = path.read_bytes()
    container_info = _scan_raw_container_bytes(raw)
    with Image.open(path) as im:
        rgb = im.convert("RGB")
        w, h = rgb.size
        orig = np.array(rgb, dtype=np.float32)

    # 1. Error Level Analysis (ELA)
    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=int(ela_quality))
    buf.seek(0)
    with Image.open(buf) as recomp_im:
        recomp = np.array(recomp_im.convert("RGB"), dtype=np.float32)
    ela_diff = np.abs(orig - recomp)
    ela_vis = np.clip(ela_diff * float(ela_scale), 0, 255).astype(np.uint8)

    # Compute 4x4 grid ELA stats to spot localized splices
    gh, gw = max(1, h // 4), max(1, w // 4)
    tile_ela_means = []
    for gy in range(4):
        for gx in range(4):
            sub = ela_diff[gy * gh : min(h, (gy + 1) * gh), gx * gw : min(w, (gx + 1) * gw)]
            if sub.size:
                tile_ela_means.append(float(sub.mean()))
    ela_mean = float(ela_diff.mean())
    ela_max = float(ela_diff.max())
    ela_tile_ratio = round(max(tile_ela_means) / max(1e-4, min(tile_ela_means)), 3) if tile_ela_means else 1.0

    # 2. High-Pass Noise Residual (orig - median3x3)
    med = np.array(rgb.filter(ImageFilter.MedianFilter(size=3)), dtype=np.float32)
    noise = np.abs(orig - med)
    noise_vis = np.clip(noise * 12.0, 0, 255).astype(np.uint8)
    tile_noise_stds = []
    for gy in range(4):
        for gx in range(4):
            sub = noise[gy * gh : min(h, (gy + 1) * gh), gx * gw : min(w, (gx + 1) * gw)]
            if sub.size:
                tile_noise_stds.append(float(sub.std()))
    noise_tile_ratio = round(max(tile_noise_stds) / max(1e-4, min(tile_noise_stds)), 3) if tile_noise_stds else 1.0

    # 3. 2D FFT Magnitude Spectrum (on grayscale, resized to <=512 for speed)
    gray_im = rgb.convert("L")
    fft_im = gray_im.resize((min(w, 512), min(h, 512)), Image.Resampling.BILINEAR)
    g_arr = np.array(fft_im, dtype=np.float32)
    f2 = np.fft.fftshift(np.fft.fft2(g_arr))
    mag = np.log1p(np.abs(f2))
    mag_norm = (255.0 * (mag - mag.min()) / max(1e-6, (mag.max() - mag.min()))).astype(np.uint8)
    fh, fw = mag.shape
    cy, cx = fh // 2, fw // 2
    yy, xx = np.ogrid[:fh, :fw]
    rr = np.sqrt((yy - cy) ** 2 + (xx - cx) ** 2)
    hf_energy_ratio = round(float(mag[rr > min(fh, fw) * 0.25].mean() / max(1e-6, mag.mean())), 4)

    tag = _sha256_short(f"{path}:ela{ela_quality}".encode())
    ela_png = out_dir / f"forensics_ela_{path.stem}_{tag}.png"
    noise_png = out_dir / f"forensics_noise_{path.stem}_{tag}.png"
    fft_png = out_dir / f"forensics_fft2d_{path.stem}_{tag}.png"
    Image.fromarray(ela_vis, mode="RGB").save(ela_png)
    Image.fromarray(noise_vis, mode="RGB").save(noise_png)
    Image.fromarray(mag_norm, mode="L").save(fft_png)

    return {
        "success": True,
        "mode": "forensics",
        "source_path": str(path),
        "image_size": [w, h],
        "ela_quality": int(ela_quality),
        "ela_stats": {
            "mean_diff": round(ela_mean, 4),
            "max_diff": round(ela_max, 2),
            "grid4x4_max_to_min_ratio": ela_tile_ratio,
        },
        "noise_residual_stats": {
            "mean_residual": round(float(noise.mean()), 4),
            "grid4x4_std_max_to_min_ratio": noise_tile_ratio,
        },
        "fft2d_stats": {
            "high_freq_energy_ratio": hf_energy_ratio,
        },
        "artifacts": {
            "ela_png": str(ela_png),
            "noise_residual_png": str(noise_png),
            "fft2d_png": str(fft_png),
        },
        "container_forensics": container_info,
    }


# ---------------------------------------------------------------------------
# Mode 5 & 6: 2D Binary Byte-Vision (Hilbert + Entropy) & Exact Offset Reverse-Map
# ---------------------------------------------------------------------------

def xray_binvis(path: Path, out_dir: Path, grid_size: int = 256) -> Dict[str, Any]:
    raw = path.read_bytes()
    file_size = len(raw)
    # Power-of-2 grid size (64, 128, 256, 512)
    n = 256
    for cand in (64, 128, 256, 512):
        if abs(int(grid_size) - cand) < abs(int(grid_size) - n):
            n = cand
    total_cells = n * n

    if file_size == 0:
        return {"success": False, "error": "Binary file is empty (0 bytes)."}

    arr = np.frombuffer(raw, dtype=np.uint8)
    # Map each Hilbert cell d in [0, n*n) to byte range [start, end)
    cell_starts = (np.arange(total_cells, dtype=np.int64) * file_size) // total_cells
    cell_ends = np.maximum(cell_starts + 1, ((np.arange(total_cells, dtype=np.int64) + 1) * file_size) // total_cells)
    cell_ends = np.minimum(cell_ends, file_size)

    # Compute byte class + sliding-window Shannon entropy per block (256-byte chunks)
    block_sz = max(256, file_size // 512)
    n_blocks = max(1, (file_size + block_sz - 1) // block_sz)
    block_ent = np.zeros(n_blocks, dtype=np.float32)
    for bi in range(n_blocks):
        b0 = bi * block_sz
        b1 = min(file_size, b0 + block_sz)
        block_ent[bi] = _shannon_entropy(raw[b0:b1])

    sample_bytes = arr[cell_starts]
    cell_ent = block_ent[np.minimum(n_blocks - 1, cell_starts // block_sz)]

    # Color palette:
    # - 0x00 null -> obsidian black (10,12,18)
    # - 0xFF -> bright white-gray (220,220,235)
    # - high entropy (>= 7.2) -> orange/crimson heat proportional to entropy
    # - printable ASCII (0x20..0x7E) -> cyan/blue (40,175,255)
    # - other code/structured bytes -> emerald/green (40,210,130)
    rgb = np.zeros((total_cells, 3), dtype=np.uint8)
    is_null = sample_bytes == 0
    is_ff = sample_bytes == 255
    is_ascii = (sample_bytes >= 32) & (sample_bytes <= 126)
    is_high_ent = cell_ent >= 7.2

    # Base structured code green
    rgb[:, 0] = 32
    rgb[:, 1] = 175
    rgb[:, 2] = 115
    # ASCII cyan-blue
    rgb[is_ascii] = np.array([45, 170, 255], dtype=np.uint8)
    # High-entropy red/orange (overrides code/ascii when region is encrypted/packed)
    he_scale = np.clip((cell_ent[is_high_ent] - 7.0) / 1.0, 0.0, 1.0)
    rgb[is_high_ent, 0] = 255
    rgb[is_high_ent, 1] = (150 * (1.0 - he_scale)).astype(np.uint8)
    rgb[is_high_ent, 2] = 35
    # Null & 0xFF
    rgb[is_null] = np.array([10, 12, 18], dtype=np.uint8)
    rgb[is_ff] = np.array([225, 225, 240], dtype=np.uint8)

    hx, hy = _hilbert_coords_vec(n)
    img_arr = np.zeros((n + 28, n, 3), dtype=np.uint8)
    img_arr[hy, hx] = rgb

    # Bottom 24px 1D linear entropy bar (left=0x0, right=EOF)
    img_arr[n : n + 4, :] = np.array([40, 50, 65], dtype=np.uint8)
    for px in range(n):
        bi = min(n_blocks - 1, int(px * n_blocks / n))
        e_val = float(block_ent[bi])
        bar_h = max(1, int((e_val / 8.0) * 22))
        col = (255, 65, 45) if e_val >= 7.2 else ((240, 185, 50) if e_val >= 6.0 else (45, 185, 245))
        img_arr[n + 27 - bar_h : n + 27, px] = col

    tag = _sha256_short(raw[:65536] + str(file_size).encode())
    out_png = out_dir / f"binvis_hilbert_{n}_{path.stem}_{tag}.png"
    Image.fromarray(img_arr, mode="RGB").save(out_png)

    # Top anomalous / high-entropy blocks with exact 0xOFFSET & Hilbert (x, y)
    top_blocks = np.argsort(-block_ent)[:8]
    anomalous_regions = []
    for bi in top_blocks:
        b0 = int(bi) * block_sz
        b1 = min(file_size, b0 + block_sz)
        d_mid = min(total_cells - 1, int(((b0 + b1) // 2) * total_cells // max(1, file_size)))
        px_x, px_y = hilbert_d2xy(n, d_mid)
        anomalous_regions.append({
            "offset_start_hex": hex(b0),
            "offset_end_hex": hex(b1),
            "hilbert_xy": [px_x, px_y],
            "entropy_bits": round(float(block_ent[bi]), 4),
            "hex_head": raw[b0 : b0 + 16].hex(),
            "untrusted_ascii_preview": _safe_ascii_fence(raw[b0 : b0 + 64], 64),
        })

    return {
        "success": True,
        "mode": "binvis",
        "source_path": str(path),
        "file_size_bytes": file_size,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "magic_hex": raw[:16].hex(),
        "overall_shannon_entropy": round(_shannon_entropy(raw), 4),
        "grid_size": n,
        "bytes_per_pixel_avg": round(file_size / float(total_cells), 3),
        "legend": {
            "black": "0x00 null padding",
            "blue_cyan": "printable ASCII / strings",
            "green": "structured code / low-mid entropy data",
            "orange_red": "high entropy (>=7.2 bits/byte: encrypted/packed/compressed/shellcode)",
            "bottom_bar": "linear 1D Shannon entropy profile from 0x0 to EOF",
        },
        "top_entropy_regions": anomalous_regions,
        "artifact_png": str(out_png),
    }


def xray_bin_offset(
    path: Path,
    x: Optional[int] = None,
    y: Optional[int] = None,
    grid_size: int = 256,
    offset: Optional[int] = None,
    window: int = 256,
) -> Dict[str, Any]:
    raw = path.read_bytes()
    file_size = len(raw)
    if file_size == 0:
        return {"success": False, "error": "Binary file is empty (0 bytes)."}

    n = 256
    for cand in (64, 128, 256, 512):
        if abs(int(grid_size) - cand) < abs(int(grid_size) - n):
            n = cand

    if offset is not None:
        byte_off = max(0, min(int(offset), file_size - 1))
        d_idx = min(n * n - 1, int(byte_off * (n * n) // file_size))
        hx, hy = hilbert_d2xy(n, d_idx)
    elif x is not None and y is not None:
        hx = max(0, min(int(x), n - 1))
        hy = max(0, min(int(y), n - 1))
        d_idx = hilbert_xy2d(n, hx, hy)
        byte_off = int(d_idx * file_size // (n * n))
    else:
        return {"success": False, "error": "bin_offset requires either (x, y) pixel coords or an integer 'offset'."}

    win = max(16, min(int(window), 4096))
    start = max(0, byte_off)
    end = min(file_size, start + win)
    chunk = raw[start:end]

    # Classic 16-byte/line hex+ASCII dump (fenced)
    hex_lines = []
    for rel in range(0, len(chunk), 16):
        sub = chunk[rel : rel + 16]
        hexs = " ".join(f"{b:02x}" for b in sub).ljust(47)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in sub)
        hex_lines.append(f"{start + rel:08x}  {hexs}  |{asc}|")

    # Extract printable strings >= 4 chars inside window (fenced)
    found_strs = [
        _safe_ascii_fence(m.group(0), 120)
        for m in re.finditer(rb"[\x20-\x7e]{4,}", chunk)
    ][:20]

    return {
        "success": True,
        "mode": "bin_offset",
        "source_path": str(path),
        "file_size_bytes": file_size,
        "grid_size": n,
        "hilbert_xy": [hx, hy],
        "hilbert_index": d_idx,
        "offset_dec": start,
        "offset_hex": hex(start),
        "window_bytes": len(chunk),
        "window_shannon_entropy": round(_shannon_entropy(chunk), 4),
        "hex_dump": "\n".join(hex_lines[:32]),
        "untrusted_artifact_bytes": {"strings_in_window": found_strs},
    }


# ---------------------------------------------------------------------------
# Mode 7 (Tier 2): Omni-Spectral Signal X-Ray (WAV/IQ Spectrogram + PCAP Matrix)
# ---------------------------------------------------------------------------

def _inferno_lut(norm_u8: np.ndarray) -> np.ndarray:
    """Fast pure-NumPy inferno-like colormap (black -> purple -> orange -> yellow)."""
    x = norm_u8.astype(np.float32) / 255.0
    r = np.clip(255.0 * np.power(x, 0.65) * 1.15, 0, 255)
    g = np.clip(255.0 * np.power(np.maximum(0.0, x - 0.25) / 0.75, 1.3), 0, 255)
    b = np.clip(255.0 * np.sin(x * math.pi) * 0.85, 0, 255)
    return np.stack([r, g, b], axis=-1).astype(np.uint8)


def _xray_pcap(path: Path, out_dir: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if len(raw) < 24:
        return {"success": False, "error": "PCAP file too small (<24 bytes)."}
    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
        ts_div = 1e9 if magic == b"\x4d\x3c\xb2\xa1" else 1e6
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
        ts_div = 1e9 if magic == b"\xa1\xb2\x3c\x4d" else 1e6
    else:
        return {"success": False, "error": f"Unsupported capture magic {magic.hex()} (expected libpcap .pcap)."}

    pos = 24
    pkts: List[Dict[str, Any]] = []
    flow_counts: Dict[str, int] = {}
    while pos + 16 <= len(raw) and len(pkts) < 20000:
        ts_s, ts_u, incl_len, orig_len = struct.unpack(endian + "IIII", raw[pos : pos + 16])
        pos += 16
        pdata = raw[pos : pos + incl_len]
        pos += incl_len
        t_sec = ts_s + ts_u / ts_div
        ent = _shannon_entropy(pdata)
        flow_key = "non-ip"
        # Ethernet (14 bytes) + IPv4 (0x0800) quick parse
        if len(pdata) >= 34 and pdata[12:14] == b"\x08\x00":
            ihl = (pdata[14] & 0x0F) * 4
            proto = pdata[23]
            src_ip = ".".join(str(b) for b in pdata[26:30])
            dst_ip = ".".join(str(b) for b in pdata[30:34])
            sport = dport = 0
            if proto in (6, 17) and len(pdata) >= 14 + ihl + 4:
                sport, dport = struct.unpack("!HH", pdata[14 + ihl : 14 + ihl + 4])
            p_name = "TCP" if proto == 6 else ("UDP" if proto == 17 else f"P{proto}")
            flow_key = f"{src_ip}:{sport}->{dst_ip}:{dport}/{p_name}"
        flow_counts[flow_key] = flow_counts.get(flow_key, 0) + 1
        pkts.append({"t": t_sec, "len": orig_len, "ent": ent, "flow": flow_key})

    if not pkts:
        return {"success": False, "error": "No packets decoded from PCAP."}

    ts = np.array([p["t"] for p in pkts], dtype=np.float64)
    ts -= ts[0]
    dur = float(ts[-1]) if len(ts) > 1 else 0.0
    iats = np.diff(ts) if len(ts) > 2 else np.array([0.0])
    iat_mean = float(np.mean(iats))
    iat_std = float(np.std(iats))
    iat_cv = round(iat_std / max(1e-9, iat_mean), 4) if iat_mean > 0 else 0.0
    beacon_suspect = bool(len(pkts) >= 8 and iat_mean >= 0.05 and iat_cv < 0.15)

    # Render 2D Packet-Timeline (X=time, Y=entropy 0..8) heatmap PNG (512 x 256)
    W, H = 512, 256
    canvas = np.full((H, W, 3), (12, 16, 24), dtype=np.uint8)
    for i, p in enumerate(pkts):
        px = int((p["t"] / max(1e-9, dur)) * (W - 1)) if dur > 0 else int(i * (W - 1) / max(1, len(pkts) - 1))
        py = H - 1 - int(min(7.99, p["ent"]) / 8.0 * (H - 1))
        col = (255, 70, 50) if p["ent"] >= 7.0 else ((250, 200, 60) if p["ent"] >= 5.5 else (60, 195, 255))
        y0, y1 = max(0, py - 2), min(H, py + 3)
        x0, x1 = max(0, px - 1), min(W, px + 2)
        canvas[y0:y1, x0:x1] = col

    tag = _sha256_short(raw[:65536])
    out_png = out_dir / f"pcap_xray_{path.stem}_{tag}.png"
    Image.fromarray(canvas, mode="RGB").save(out_png)

    top_flows = sorted(flow_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
    high_ent_pkts = sum(1 for p in pkts if p["ent"] >= 7.0)
    return {
        "success": True,
        "mode": "signal_xray",
        "signal_type": "pcap",
        "source_path": str(path),
        "packet_count": len(pkts),
        "duration_sec": round(dur, 4),
        "inter_arrival_mean_sec": round(iat_mean, 5),
        "inter_arrival_cv": iat_cv,
        "beaconing_periodicity_flag": beacon_suspect,
        "high_entropy_packets": high_ent_pkts,
        "top_flows": [{"flow": k, "packets": v} for k, v in top_flows],
        "artifact_png": str(out_png),
    }


def xray_signal(path: Path, out_dir: Path, sample_rate: int = 48000, iq_format: str = "auto") -> Dict[str, Any]:
    ext = path.suffix.lower()
    raw_head = path.read_bytes()[:8]
    if ext in (".pcap", ".cap") or raw_head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return _xray_pcap(path, out_dir)

    # Audio WAV or Raw SDR IQ -> STFT Spectrogram + FFT Peak Table
    sr = int(sample_rate)
    is_complex = False
    if ext == ".wav" or raw_head[:4] == b"RIFF":
        with wave.open(str(path), "rb") as wf:
            sr = wf.getframerate()
            n_ch = wf.getnchannels()
            sw = wf.getsampwidth()
            frames = wf.readframes(min(wf.getnframes(), sr * 20))
        if sw == 2:
            sig = np.frombuffer(frames, dtype=np.int16).astype(np.float32) / 32768.0
        elif sw == 1:
            sig = (np.frombuffer(frames, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
        else:
            sig = np.frombuffer(frames, dtype=np.int32).astype(np.float32) / 2147483648.0
        if n_ch > 1:
            sig = sig.reshape(-1, n_ch).mean(axis=1)
        sig_type = "wav_audio"
    else:
        raw = path.read_bytes()[: 4 * 1024 * 1024]
        fmt = str(iq_format or "auto").lower()
        if fmt == "cf32" or (fmt == "auto" and ext in (".cf32", ".cfile")):
            sig = np.frombuffer(raw[: (len(raw) // 8) * 8], dtype=np.complex64)
            is_complex = True
        else:
            # Default uint8 interleaved IQ (RTL-SDR / HackRF style)
            u8 = np.frombuffer(raw[: (len(raw) // 2) * 2], dtype=np.uint8).astype(np.float32) - 127.5
            sig = (u8[0::2] + 1j * u8[1::2]) / 127.5
            is_complex = True
        sig_type = "rf_iq"

    if sig.size < 256:
        return {"success": False, "error": f"Signal too short ({sig.size} samples)."}

    n_fft = 512
    hop = max(64, min(256, sig.size // 256))
    win = np.hanning(n_fft).astype(np.float32)
    frames_spec = []
    for pos in range(0, sig.size - n_fft + 1, hop):
        seg = sig[pos : pos + n_fft] * win
        if is_complex:
            sp = np.abs(np.fft.fftshift(np.fft.fft(seg)))
        else:
            sp = np.abs(np.fft.rfft(seg))
        frames_spec.append(sp)
        if len(frames_spec) >= 512:
            break

    S = np.stack(frames_spec, axis=1)  # (freq_bins, time_frames)
    S_db = 20.0 * np.log10(S + 1e-7)
    s_min, s_max = float(np.percentile(S_db, 5)), float(np.max(S_db))
    norm = np.clip((S_db - s_min) / max(1e-6, s_max - s_min) * 255.0, 0, 255).astype(np.uint8)
    # Flip vertically so low freq at bottom, high freq at top
    rgb_spec = _inferno_lut(np.flipud(norm))
    out_im = Image.fromarray(rgb_spec, mode="RGB").resize((max(384, rgb_spec.shape[1]), max(256, rgb_spec.shape[0])), Image.Resampling.BILINEAR)

    tag = _sha256_short(f"{path}:{sr}:{sig.size}".encode())
    out_png = out_dir / f"spectrogram_{path.stem}_{tag}.png"
    out_im.save(out_png)

    # Top FFT dominant frequency peaks
    mean_sp = S.mean(axis=1)
    freqs = np.fft.fftshift(np.fft.fftfreq(n_fft, d=1.0 / sr)) if is_complex else np.fft.rfftfreq(n_fft, d=1.0 / sr)
    peak_idx = np.argsort(-mean_sp)[:10]
    peaks = [
        {"freq_hz": round(float(freqs[i]), 2), "magnitude_db": round(float(20.0 * math.log10(mean_sp[i] + 1e-7)), 2)}
        for i in peak_idx
    ]
    return {
        "success": True,
        "mode": "signal_xray",
        "signal_type": sig_type,
        "source_path": str(path),
        "sample_rate_hz": sr,
        "samples_analyzed": int(sig.size),
        "duration_sec": round(float(sig.size) / max(1, sr), 4),
        "top_fft_peaks": peaks,
        "artifact_png": str(out_png),
    }


# ---------------------------------------------------------------------------
# Unified Dispatcher
# ---------------------------------------------------------------------------

def run_vision_xray(
    mode: str,
    path: Path,
    out_dir: Optional[Path] = None,
    path_b: Optional[Path] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    m = str(mode or "fovea").strip().lower()
    if not path.is_file():
        return {"success": False, "error": f"File not found: {path}"}
    od = _ensure_out_dir(out_dir)

    if m == "fovea":
        return xray_fovea(
            path=path,
            out_dir=od,
            x=kwargs.get("x"),
            y=kwargs.get("y"),
            bbox=kwargs.get("bbox"),
            radius=int(kwargs.get("radius") or 16),
            zoom=int(kwargs.get("zoom") or 16),
        )
    if m == "diff":
        if not path_b or not path_b.is_file():
            return {"success": False, "error": f"diff mode requires a valid second file 'path_b' (got: {path_b})."}
        return xray_diff(path_a=path, path_b=path_b, out_dir=od, threshold=int(kwargs.get("threshold") or 0))
    if m == "stego":
        return xray_stego(path=path, out_dir=od, bit=int(kwargs.get("bit") or 0), channel=str(kwargs.get("channel") or "ALL"))
    if m == "forensics":
        return xray_forensics(
            path=path,
            out_dir=od,
            ela_quality=int(kwargs.get("ela_quality") or 90),
            ela_scale=float(kwargs.get("ela_scale") or 15.0),
        )
    if m == "binvis":
        return xray_binvis(path=path, out_dir=od, grid_size=int(kwargs.get("grid_size") or 256))
    if m == "bin_offset":
        return xray_bin_offset(
            path=path,
            x=kwargs.get("x"),
            y=kwargs.get("y"),
            grid_size=int(kwargs.get("grid_size") or 256),
            offset=kwargs.get("offset"),
            window=int(kwargs.get("window") or 256),
        )
    if m in ("signal_xray", "signal", "spectrogram", "pcap"):
        return xray_signal(
            path=path,
            out_dir=od,
            sample_rate=int(kwargs.get("sample_rate") or 48000),
            iq_format=str(kwargs.get("iq_format") or "auto"),
        )
    return {
        "success": False,
        "error": f"Unknown vision_xray mode '{m}'. Supported: fovea, diff, stego, forensics, binvis, bin_offset, signal_xray.",
    }
