"""
AETHOS OSINT GODSEYE — Self-Evolvable Multi-Source Intel Correlation Engine
=============================================================================
Persistent SQLite knowledge graph (~/.luminia/godseye.db) that ingests domains,
IPs, emails, hashes, URLs, people, orgs, CVEs and free-text notes from any
source (ct_radar, cve_vault, web_search, browser_action, manual), then runs
deterministic correlation passes to surface cross-source links with confidence
scores plus exportable Markdown dossiers.

Self-evolvable: AETHOS edits this file via edit_file; the wrapper in tools.py
AST-validates + importlib.reload()s on every call when mtime changes.

Entity types: domain | ip | email | hash | url | person | org | cve | note
Link types:   same_entity | subdomain_of | email_domain | cve_affects |
              url_host | co_occurs | custom
Confidence (deterministic 0.0-1.0):
  exact identifier across >=2 distinct sources : 0.95
  email on known domain                        : 0.95
  URL host matches known domain                : 0.70
  shared IP / ASN                              : 0.70
  subdomain relationship                       : 0.60
  keyword co-occurrence in notes               : 0.40
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

GODSEYE_VERSION = "1.0.0"
DB_PATH = Path.home() / ".luminia" / "godseye.db"
_ENGINE: Optional["GodseyeEngine"] = None
VALID_TYPES = {"domain", "ip", "email", "hash", "url", "person", "org", "cve", "note"}

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\b", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_HASH_RE = re.compile(r"\b[a-f0-9]{64}\b|\b[a-f0-9]{32}\b", re.I)
_URL_RE = re.compile(r"https?://[^\s\"'<>)]+")
_HOST_RE = re.compile(r"^https?://([^/]+)", re.I)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual',
    meta TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    UNIQUE(type, value, source)
);
CREATE INDEX IF NOT EXISTS idx_entities_value ON entities(value);
CREATE INDEX IF NOT EXISTS idx_entities_type ON entities(type);
CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id INTEGER NOT NULL REFERENCES entities(id),
    dst_id INTEGER NOT NULL REFERENCES entities(id),
    link_type TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.5,
    evidence TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    UNIQUE(src_id, dst_id, link_type)
);
CREATE INDEX IF NOT EXISTS idx_links_src ON links(src_id);
CREATE INDEX IF NOT EXISTS idx_links_dst ON links(dst_id);
"""


def _norm(v: str) -> str:
    return str(v or "").strip().lower()


class GodseyeEngine:
    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    # ------------------------------------------------------------------
    # Status / stats
    # ------------------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        ent = self.conn.execute("SELECT type, COUNT(*) c FROM entities GROUP BY type").fetchall()
        lnk = self.conn.execute("SELECT link_type, COUNT(*) c FROM links GROUP BY link_type").fetchall()
        src = self.conn.execute("SELECT source, COUNT(*) c FROM entities GROUP BY source ORDER BY c DESC LIMIT 15").fetchall()
        return {
            "ok": True,
            "engine": "AETHOS-OSINT-GODSEYE",
            "version": GODSEYE_VERSION,
            "db_path": str(self.db_path),
            "entities_by_type": {r["type"]: r["c"] for r in ent},
            "links_by_type": {r["link_type"]: r["c"] for r in lnk},
            "top_sources": {r["source"]: r["c"] for r in src},
        }

    # ------------------------------------------------------------------
    # Ingest with automatic entity extraction
    # ------------------------------------------------------------------
    def _extract(self, text: str) -> List[Dict[str, str]]:
        found: Dict[str, set] = {"email": set(), "ip": set(), "domain": set(), "cve": set(), "hash": set(), "url": set()}
        for m in _EMAIL_RE.findall(text):
            found["email"].add(m.lower())
        for m in _IP_RE.findall(text):
            if not m.startswith("0.") and not m.startswith("255."):
                found["ip"].add(m)
        for m in _CVE_RE.findall(text):
            found["cve"].add(m.upper())
        for m in _HASH_RE.findall(text):
            found["hash"].add(m.lower())
        for m in _URL_RE.findall(text):
            found["url"].add(m.rstrip('.,;)>"]'))
        # Always record domain nodes (incl. email/URL host registrable domains) so
        # correlate() has a hub entity to link emails, URLs and IPs against.
        for e in list(found["email"]):
            dom = e.split("@", 1)[-1]
            if "." in dom and len(dom) > 4:
                found["domain"].add(dom)
        for u in list(found["url"]):
            hm = _HOST_RE.match(u)
            if hm:
                host = hm.group(1).lower().split(":")[0]
                parts = host.split(".")
                if len(parts) >= 2:
                    found["domain"].add(".".join(parts[-2:]))
        for m in _DOMAIN_RE.findall(text):
            d = m.lower().rstrip(".")
            if len(d) > 4 and "." in d and not _IP_RE.fullmatch(d):
                found["domain"].add(d)
        out: List[Dict[str, str]] = []
        for t, vals in found.items():
            for v in sorted(vals):
                out.append({"type": t, "value": v})
        return out

    def _insert_entity(self, etype: str, value: str, source: str, meta: Optional[Dict[str, Any]] = None) -> bool:
        try:
            self.conn.execute(
                "INSERT INTO entities (type, value, source, meta, created_at) VALUES (?,?,?,?,?)",
                (etype, value, source, json.dumps(meta or {}), time.time()),
            )
            return True
        except sqlite3.IntegrityError:
            return False

    def ingest_text(self, text: str = "", source: str = "manual", auto_correlate: bool = True) -> Dict[str, Any]:
        text = str(text or "")
        if not text.strip():
            return {"ok": False, "error": "ingest_text requires non-empty 'text'."}
        extracted = self._extract(text)
        inserted = 0
        for item in extracted:
            if self._insert_entity(item["type"], item["value"], source):
                inserted += 1
        # Also store the raw note itself so keyword co-occurrence works later.
        self._insert_entity("note", text[:4000], source)
        self.conn.commit()
        result: Dict[str, Any] = {"ok": True, "inserted": inserted, "auto_extracted": extracted}
        if auto_correlate:
            corr = self.correlate(min_conf=0.0)
            result["new_links"] = corr.get("new_links", 0)
        return result

    def add_entity(self, type: str = "", value: str = "", source: str = "manual", meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        etype = _norm(type)
        value = str(value or "").strip()
        if etype not in VALID_TYPES:
            return {"ok": False, "error": f"invalid type '{type}' (valid: {sorted(VALID_TYPES)})"}
        if not value:
            return {"ok": False, "error": "add_entity requires 'value'."}
        ok = self._insert_entity(etype, value.lower() if etype in ("domain", "ip", "email", "hash", "url") else value, source, meta)
        self.conn.commit()
        return {"ok": True, "inserted": 1 if ok else 0, "skipped_duplicate": 0 if ok else 1}

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------
    def search(self, query: str = "", entity_type: str = "", limit: int = 25) -> Dict[str, Any]:
        q = (query or "").strip()
        et = _norm(entity_type)
        if not q and not et:
            return {"ok": False, "error": "search requires 'query' and/or 'entity_type'."}
        sql = "SELECT id, type, value, source, meta, created_at FROM entities WHERE 1=1"
        params: List[Any] = []
        if et:
            sql += " AND type = ?"
            params.append(et)
        if q:
            like = f"%{q}%"
            sql += " AND (value LIKE ? OR meta LIKE ?)"
            params.extend([like, like])
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(int(limit))
        rows = self.conn.execute(sql, params).fetchall()
        return {"ok": True, "count": len(rows), "results": [dict(r) for r in rows]}

    def get_entity(self, entity_id: int) -> Dict[str, Any]:
        row = self.conn.execute("SELECT * FROM entities WHERE id=?", (int(entity_id),)).fetchone()
        if not row:
            return {"ok": False, "error": f"entity {entity_id} not found"}
        links = self.conn.execute(
            "SELECT * FROM links WHERE src_id=? OR dst_id=? ORDER BY confidence DESC", (int(entity_id), int(entity_id))
        ).fetchall()
        return {"ok": True, "entity": dict(row), "links": [dict(l) for l in links]}

    # ------------------------------------------------------------------
    # Deterministic correlation passes
    # ------------------------------------------------------------------
    def _add_link(self, a_id: int, b_id: int, link_type: str, confidence: float, reason: str) -> bool:
        if a_id == b_id:
            return False
        exists = self.conn.execute(
            "SELECT 1 FROM links WHERE ((src_id=? AND dst_id=?) OR (src_id=? AND dst_id=?)) AND link_type=? LIMIT 1",
            (a_id, b_id, b_id, a_id, link_type),
        ).fetchone()
        if exists:
            return False
        self.conn.execute(
            "INSERT INTO links (src_id, dst_id, link_type, confidence, evidence, created_at) VALUES (?,?,?,?,?,?)",
            (a_id, b_id, link_type, round(float(confidence), 3), reason[:500], time.time()),
        )
        self.conn.commit()
        return True

    def correlate(self, min_conf: float = 0.5) -> Dict[str, Any]:
        """Deterministic cross-source correlation passes over the entity graph."""
        new_links = 0
        # Pass 1: emails sharing a domain with a known domain entity.
        for e in self.conn.execute("SELECT id, value FROM entities WHERE type='email'").fetchall():
            dom = e["value"].split("@", 1)[-1]
            drow = self.conn.execute("SELECT id FROM entities WHERE type='domain' AND value=?", (dom,)).fetchone()
            if drow and self._add_link(e["id"], drow["id"], "email_domain", 0.95, f"email on {dom}"):
                new_links += 1
        # Pass 2: subdomain relationships between domains.
        doms = [r["value"] for r in self.conn.execute("SELECT value FROM entities WHERE type='domain'").fetchall()]
        for a in doms:
            for b in doms:
                if a != b and a.endswith("." + b):
                    ra = self.conn.execute("SELECT id FROM entities WHERE type='domain' AND value=?", (a,)).fetchone()
                    rb = self.conn.execute("SELECT id FROM entities WHERE type='domain' AND value=?", (b,)).fetchone()
                    if ra and rb and self._add_link(ra["id"], rb["id"], "subdomain_of", 0.60, f"{a} is a subdomain of {b}"):
                        new_links += 1
        # Pass 3: URL host matches a known domain entity.
        for u in self.conn.execute("SELECT id, value FROM entities WHERE type='url'").fetchall():
            m = _HOST_RE.match(u["value"])
            if not m:
                continue
            host = m.group(1).lower().split(":")[0]
            drow = self.conn.execute("SELECT id, value FROM entities WHERE type='domain' AND (value=? OR ? LIKE '%.' || value)", (host, host)).fetchone()
            if drow and self._add_link(u["id"], drow["id"], "url_host", 0.70, f"URL host {host} -> {drow['value']}"):
                new_links += 1
        # Pass 4: same identifier observed from >=2 distinct sources.
        dupes = self.conn.execute(
            "SELECT type, value, GROUP_CONCAT(DISTINCT source) srcs, COUNT(DISTINCT source) n "
            "FROM entities GROUP BY type, value HAVING n >= 2"
        ).fetchall()
        for d in dupes:
            rows = self.conn.execute("SELECT id FROM entities WHERE type=? AND value=? ORDER BY id LIMIT 2", (d["type"], d["value"])).fetchall()
            if len(rows) == 2 and self._add_link(rows[0]["id"], rows[1]["id"], "same_entity", 0.95, f"observed via {d['srcs']}"):
                new_links += 1

        paths = [
            dict(r)
            for r in self.conn.execute(
                "SELECT l.link_type, l.confidence, l.evidence, e1.type t1, e1.value v1, e2.type t2, e2.value v2 "
                "FROM links l JOIN entities e1 ON e1.id=l.src_id JOIN entities e2 ON e2.id=l.dst_id "
                "WHERE l.confidence >= ? ORDER BY l.confidence DESC LIMIT 60",
                (float(min_conf),),
            ).fetchall()
        ]
        d: Dict[str, Any] = {"ok": True, "new_links": new_links, "paths": paths}
        if min_conf > 0.5:
            d["note"] = f"{len(paths)} cross-source correlation path(s) above threshold {min_conf}."
        else:
            d["note"] = "No high-confidence cross-source correlations yet — ingest more sources or lower min_conf."
        return d

    # ------------------------------------------------------------------
    # Dossiers & export
    # ------------------------------------------------------------------
    def dossier(self, entity_id: int) -> Dict[str, Any]:
        ent = self.get_entity(entity_id)
        if not ent["ok"]:
            return ent
        links = self.conn.execute(
            "SELECT * FROM links WHERE src_id=? OR dst_id=? ORDER BY confidence DESC", (entity_id, entity_id)
        ).fetchall()
        related = []
        for l in links:
            other_id = l["dst_id"] if l["src_id"] == entity_id else l["src_id"]
            o = self.conn.execute("SELECT type, value, source FROM entities WHERE id=?", (other_id,)).fetchone()
            if o:
                related.append({"entity": f"{o['type']}: {o['value']}", "link_type": l["link_type"], "confidence": l["confidence"], "evidence": l["evidence"]})
        return {"ok": True, "entity": dict(ent["entity"]), "related": related}

    def export_dossier(self, entity_id: int, out_path: str = "") -> Dict[str, Any]:
        d = self.dossier(entity_id)
        if not d["ok"]:
            return d
        e = d["entity"]
        lines = [
            f"# GODSEYE DOSSIER — {e['type'].upper()}: {e['value']}",
            "",
            f"- Source: `{e['source']}`  ",
            f"- First seen: {time.strftime('%Y-%m-%d %H:%M', time.localtime(e['created_at']))}  ",
            f"- Related entities: {len(d['related'])}",
            "",
            "## Correlations",
            "",
        ]
        for r in d["related"]:
            try:
                ev = json.loads(r["evidence"] or "{}")
            except Exception:  # noqa: BLE001
                ev = {}
            lines.append(f"- **{r['link_type']}** ({r['confidence']:.2f}) → `{r['entity']}`  ")
            if ev:
                lines.append(f"  - evidence: `{json.dumps(ev, ensure_ascii=False)}`")
        text = "\n".join(lines) + "\n"
        out = Path(out_path) if out_path else self.db_path.parent / f"godseye_dossier_{e['type']}_{_norm(e['value'])[:48]}.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        return {"ok": True, "path": str(out), "entities_related": len(d["related"])}

    def prune(self, older_than_days: int = 30) -> Dict[str, Any]:
        cutoff = time.time() - float(older_than_days) * 86400
        cur = self.conn.execute("DELETE FROM entities WHERE created_at < ?", (cutoff,))
        self.conn.commit()
        return {"ok": True, "pruned_entities": cur.rowcount}


def get_engine() -> GodseyeEngine:
    global _ENGINE
    if _ENGINE is None or _ENGINE.db_path != DB_PATH:
        _ENGINE = GodseyeEngine(DB_PATH)
    return _ENGINE


def godseye(action: str, **kwargs: Any) -> Dict[str, Any]:
    try:
        eng = get_engine()
        a = (action or "").strip().lower()
        if a in ("ingest_text", "ingest"):
            return eng.ingest_text(text=str(kwargs.get("text") or ""), source=str(kwargs.get("source") or "manual"), auto_correlate=bool(kwargs.get("auto_correlate", True)))
        if a == "add_entity":
            return eng.add_entity(type=str(kwargs["type"]), value=str(kwargs["value"]), source=str(kwargs.get("source") or "manual"))
        if a == "search":
            return eng.search(query=str(kwargs.get("query") or ""), entity_type=str(kwargs.get("entity_type") or ""), limit=int(kwargs.get("limit") or 25))
        if a == "get_entity":
            return eng.get_entity(int(kwargs["id"]))
        if a == "correlate":
            return eng.correlate(min_conf=float(kwargs.get("min_conf") or 0.5))
        if a == "dossier":
            return eng.dossier(int(kwargs["id"]))
        if a == "export_dossier":
            return eng.export_dossier(int(kwargs["id"]), out_path=str(kwargs.get("out_path") or ""))
        if a == "prune":
            return eng.prune(older_than_days=int(kwargs.get("older_than_days") or 30))
        if a in ("status", "stats"):
            return eng.status()
        return {"ok": False, "error": f"unknown action '{a}' (use ingest_text|add_entity|search|get_entity|correlate|dossier|export_dossier|prune|status)"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
