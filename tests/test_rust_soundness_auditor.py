"""Tests for ALPHA LIGER RUST SOUNDNESS AUDITOR v2 (Mini-Hyenas Beast Mode).
Laag 1: Cargo.lock parsing. Laag 2: 8 structural UB rules on real snippets."""
from __future__ import annotations
import json, sqlite3, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from luminia_cloud.rust_soundness_auditor import (
    ENGINE_NAME, RULE_BUILD_RS_SUPPLY_CHAIN, RULE_DROPCK_DANGLE_RISK,
    RULE_FFI_PANIC_UNWIND_UB, RULE_LIFETIME_ALIASING_UB,
    RULE_PIN_PROJECTION_UNSOUND, RULE_PANIC_UNWIND_UB,
    RULE_SEND_SYNC_UNSOUND, RULE_TRUNCATION_BEFORE_LEN, RustFinding,
    export_dossier, generate_miri_harness, parse_cargo_lock,
    persist_findings, push_to_godseye, scan_repo)

LOCK = 'version = 4\n[[package]]\nname = "libc"\nversion = "0.2.155"\n[[package]]\nname = "oldcrate"\nversion = "0.9.3"\ndependencies = ["libc"]\n'

def test_parse_cargo_lock_string():
    names = {p["name"]: p.get("version") for p in parse_cargo_lock(LOCK)}
    assert names == {"libc": "0.2.155", "oldcrate": "0.9.3"}

def test_parse_cargo_lock_accepts_path(tmp_path):
    lock = tmp_path / "Cargo.lock"
    lock.write_text(LOCK, encoding="utf-8")
    pkgs = parse_cargo_lock(lock)
    assert any(p["name"] == "libc" and p["version"] == "0.2.155" for p in pkgs)

def _mkrepo(tmp_path, name, src):
    d = tmp_path / name
    (d / "src").mkdir(parents=True)
    (d / "src" / "lib.rs").write_text(src, encoding="utf-8")
    return d

VULN_UNWIND = 'fn grow(buf: &mut Vec<u8>, n: usize) {\n unsafe {\n  (*buf).set_len(buf.len() + n);\n  let _x = vec![1u8].first().unwrap();\n }\n}\n'
SAFE_GUARD = 'fn grow(buf: &mut Vec<u8>, n: usize) {\n unsafe {\n  let _r = std::panic::catch_unwind(|| {\n    (*buf).set_len(buf.len() + n);\n    buf.len().checked_mul(2).unwrap();\n  });\n }\n}\n'
FFI_VULN = 'extern "C" fn c_entry(s: &str) -> u32 { s.parse::<u32>().unwrap() }\n'
LIFE_VULN = "pub fn ref_from_raw<'a>(p: *const u8) -> &'a u8 { &*p }\n"
SEND_VULN = 'struct Foo;\nunsafe impl Send for Foo {}\n'
TRUNC_VULN = 'fn f(b: &mut Vec<u8>) { b.truncate(3); unsafe { (*b).set_len(5); } }\n'
PIN_VULN = 'use std::pin::Pin;\nfn g(x: &mut u8) { let p = Pin::new_unchecked(x); let _ = p; }\n'
DROPCK_VULN = 'use std::mem::ManuallyDrop;\nfn take_it(m: &mut ManuallyDrop<u8>) { let _v = ManuallyDrop::take(m); }\n'

def test_panic_unwind_ub_detected(tmp_path):
    r = scan_repo(_mkrepo(tmp_path, "vu", VULN_UNWIND))
    assert any(f["rule_id"] == RULE_PANIC_UNWIND_UB and f["severity"] == "HIGH" for f in r["findings"])

def test_drop_guard_suppresses_finding(tmp_path):
    r = scan_repo(_mkrepo(tmp_path, "sg", SAFE_GUARD))
    assert not any(f["rule_id"] == RULE_PANIC_UNWIND_UB for f in r["findings"])

def test_ffi_panic_unwind_ub(tmp_path):
    d = _mkrepo(tmp_path, "ffi", FFI_VULN)
    r = scan_repo(d)
    assert any(f["rule_id"] == RULE_FFI_PANIC_UNWIND_UB for f in r["findings"])

def test_lifetime_aliasing_ub(tmp_path):
    r = scan_repo(_mkrepo(tmp_path, "li", LIFE_VULN))
    assert any(f["rule_id"] == RULE_LIFETIME_ALIASING_UB and f["severity"] == "CRITICAL" for f in r["findings"])

def test_send_sync_unsound(tmp_path):
    r = scan_repo(_mkrepo(tmp_path, "se", SEND_VULN))
    assert any(f["rule_id"] == RULE_SEND_SYNC_UNSOUND for f in r["findings"])

def test_truncation_before_len(tmp_path):
    r = scan_repo(_mkrepo(tmp_path, "tr", TRUNC_VULN))
    assert any(f["rule_id"] == RULE_TRUNCATION_BEFORE_LEN for f in r["findings"])

def test_pin_projection_unsound(tmp_path):
    r = scan_repo(_mkrepo(tmp_path, "pi", PIN_VULN))
    assert any(f["rule_id"] == RULE_PIN_PROJECTION_UNSOUND for f in r["findings"])

def test_dropck_dangle_risk(tmp_path):
    r = scan_repo(_mkrepo(tmp_path, "dc", DROPCK_VULN))
    assert any(f["rule_id"] == RULE_DROPCK_DANGLE_RISK for f in r["findings"])

def test_build_rs_supply_chain(tmp_path):
    d = tmp_path / "bs"
    d.mkdir()
    (d / "build.rs").write_text('fn main() { println!("cargo:rustc-link-lib=foo"); }\n', encoding="utf-8")
    r = scan_repo(d)
    assert any(f["rule_id"] == RULE_BUILD_RS_SUPPLY_CHAIN and f["severity"] == "CRITICAL" for f in r["findings"])

def test_persist_and_dossier_roundtrip(tmp_path):
    d = tmp_path / "repo"
    d.mkdir()
    (d / "main.rs").write_text(VULN_UNWIND, encoding="utf-8")
    scan_result = scan_repo(d)
    assert any(f["rule_id"] == RULE_PANIC_UNWIND_UB for f in scan_result["findings"])
    db = tmp_path / "t.db"
    rec = persist_findings(scan_result["findings"], db_path=db)
    assert rec["inserted"] >= 1
    row = sqlite3.connect(db).execute(
        "SELECT payload FROM rust_findings WHERE rule_id=? ORDER BY id DESC LIMIT 1",
        (RULE_PANIC_UNWIND_UB,),
    ).fetchone()
    assert json.loads(row[0])["rule_id"] == RULE_PANIC_UNWIND_UB
    out = export_dossier(scan_result, tmp_path / "d.md")
    assert out["success"] and Path(out["path"]).exists()
    assert Path(str(out["path"])).with_suffix(".json").exists()

def test_push_to_godseye():
    res = push_to_godseye([{"rule_id": RULE_PANIC_UNWIND_UB, "severity": "HIGH", "file": "a.rs", "line": 1}])
    assert res["count"] == 1 and res["objects"][0]["type"] == "cve"

def test_generate_miri_harness():
    f = RustFinding(rule_id=RULE_FFI_PANIC_UNWIND_UB, severity="HIGH", file="src/lib.rs", line=3, snippet='extern "C" fn x()', detail="panic across FFI")
    src = generate_miri_harness(f)
    assert "fn main" in src and RULE_FFI_PANIC_UNWIND_UB in src

def test_engine_name_mini_hyenas():
    assert "mini_hyenas" in ENGINE_NAME.lower().replace("-", "_")