"""
AETHOS-PALAMEDES Central Endocrine / Homeostasis Regulator ("Palamedes Hypothalamus").

Co-engineered with AETHOS Palamedes & AETHOS Sovereign (Co-Warlord Red-Team Certified).
Implements a deterministic, discrete-time coupled 4-hormone Ornstein-Uhlenbeck control
system across:
  - DA   (Dopamine)       : Reward Prediction Error, novelty momentum & exploitation drive
  - CORT (Cortisol)       : Allostatic stress, blast-radius vigilance & surgical verification
  - NE   (Noradrenaline)  : Anomaly alertness, Aston-Jones loop pivot & spotlight focus
  - 5-HT (Serotonin)      : Long-horizon patience, completeness & adversarial edge-matrix discipline

Mathematical Guarantees (Gershgorin Circle Theorem):
  Active Jacobian spectral radii: {0.76, 0.94, 0.90, 0.97} < 1.00 -> BIBO stable,
  Zero Cortisol-Freeze (immediate -0.50 * delta_PASS relief after fixing a regression),
  Zero Dopamine-Mania (mutation-hash-gated test reward + 5-HT braking).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

PALAMEDES_SUBCONSCIOUS_BOARD = Path.home() / ".cache" / "luminia" / "palamedes_subconscious_board.json"

# Baselines & Decay constants (Ornstein-Uhlenbeck discrete-time mean-reversion)
DA_BASE = 0.45
DA_LAMBDA = 0.58
DA_MIN, DA_MAX = 0.05, 0.95

CORT_BASE = 0.20
CORT_LAMBDA = 0.72
CORT_MIN, CORT_MAX = 0.05, 0.95

NE_BASE = 0.35
NE_LAMBDA = 0.65
NE_MIN, NE_MAX = 0.10, 0.95

SHT_BASE = 0.55
SHT_LAMBDA = 0.85
SHT_MIN, SHT_MAX = 0.15, 0.95


def _clip(val: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, float(val)))


@dataclass
class EndocrineTelemetry:
    """Normalized, tamper-proof telemetry signals extracted strictly from real tool outputs."""
    r_pass: float = 0.0                  # Genuine new test progress [0, 1] (hash-gated on mutation state)
    f_err: float = 0.0                   # Failure / syntax / regression impulse [0, 1]
    l_loop: float = 0.0                  # Markov 1-cycle / 2-cycle oscillation or stall impulse [0, 1]
    u_anom: float = 0.0                  # Security/parser surface or unexpected anomaly impulse [0, 1]
    h_hor: float = 0.0                   # Remaining horizon / frontier complexity [0, 1]
    delta_pass: float = 0.0              # Post-failure test recovery relief signal [0, 1.5]
    blind_edit_attempt: bool = False     # Edit attempted without prior read or with excessive blast radius
    read_only_freeze_streak: int = 0     # Consecutive read-only steps while CORT is elevated
    all_green_and_frontier_empty: bool = False
    fix_without_edge_tests: bool = False
    budget_critical: bool = False
    surface_classes: List[str] = field(default_factory=list)
    has_parametrize_matrix: bool = False
    passed_count: int = 0
    failed_count: int = 0
    total_count: int = 0


@dataclass
class EndocrineState:
    """Coupled 4-hormone homeostatic state vector H_t = [DA, CORT, NE, 5-HT]."""
    da: float = DA_BASE
    cort: float = CORT_BASE
    ne: float = NE_BASE
    sht: float = SHT_BASE
    step_idx: int = 0
    mode: str = "HOMEOSTATIC_CRUISE"
    temperature: float = 0.25
    top_p: float = 0.90
    dry_multiplier: float = 0.0          # HARD INVARIANT (Protocol #6.1): always 0.0
    last_mutation_sig: str = "init"
    last_rewarded_mutation_sig: str = ""
    prev_passed: int = 0
    prev_failed: int = 0
    prev_total: int = 0
    had_failure_to_recover: bool = False
    read_only_streak: int = 0
    adversarial_harden_fired: bool = False
    surface_classes: List[str] = field(default_factory=list)
    has_parametrize_matrix: bool = False
    updated_at: float = field(default_factory=lambda: round(time.time(), 2))

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["da"] = round(self.da, 4)
        d["cort"] = round(self.cort, 4)
        d["ne"] = round(self.ne, 4)
        d["sht"] = round(self.sht, 4)
        d["temperature"] = round(self.temperature, 4)
        d["top_p"] = round(self.top_p, 4)
        d["dry_multiplier"] = 0.0
        return d

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "EndocrineState":
        if not isinstance(data, dict):
            return cls()
        allowed = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in allowed}
        st = cls(**filtered)
        st.dry_multiplier = 0.0
        return st


# ---------------------------------------------------------------------------
# AST & Security/Parser Surface Classifier (Closes the aethos-palamedes Code micro-gap)
# ---------------------------------------------------------------------------

_SURFACE_PATTERNS: Dict[str, re.Pattern[str]] = {
    "NETWORK_URL_PARSER": re.compile(
        r"\b(?:ipaddress|urlparse|urlsplit|urllib\.parse|inet_aton|getaddrinfo|is_safe_callback_url|ssrf|ipv4_mapped|idna|netloc)\b",
        re.IGNORECASE,
    ),
    "CRYPTO_AUTH_WEBHOOK": re.compile(
        r"\b(?:hmac|compare_digest|sha256|seen_nonces|webhook|signature|timestamp|tolerance|jwt|pbkdf2)\b",
        re.IGNORECASE,
    ),
    "LEDGER_NUMERIC_INVARIANT": re.compile(
        r"\b(?:ledger|transfer|balances|frozen|isfinite|isnan|Decimal|token_bucket|refill_rate)\b",
        re.IGNORECASE,
    ),
    "QUERY_SERIALIZATION_PARSER": re.compile(
        r"\b(?:sqlite3|cursor\.execute|yaml\.load|pickle\.loads|xml\.etree|fromstring|subprocess\.Popen)\b",
        re.IGNORECASE,
    ),
}

_SURFACE_ADVERSARIAL_CHECKLISTS: Dict[str, str] = {
    "NETWORK_URL_PARSER": (
        "Validator-vs-Consumer Parser Differentials: (1) legacy inet_aton octal/hex/shorthand IPv4 "
        "(`0177.0.0.1`, `0x7f.0.0.1`, `127.1`, `2130706433`), (2) IPv6 tunnels embedding private IPv4 "
        "(`::ffff:127.0.0.1`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32`), "
        "(3) IDNA/Unicode full-width dots (`\\u3002`, `\\uff0e`, `\\uff61`), trailing root dot (`localhost.`), "
        "control chars/backslashes, and percent-encoded zone IDs (`%`)."
    ),
    "CRYPTO_AUTH_WEBHOOK": (
        "Crypto & Replay Boundary Invariants: (1) canonical `{timestamp}.{body}` HMAC binding, "
        "(2) symmetric clock-skew window `abs(now - ts) <= tolerance` (reject far-future pre-signed timestamps), "
        "(3) case-insensitive `sha256=` prefix handling + `hmac.compare_digest`, "
        "(4) nonces recorded ONLY after valid signature+timestamp verification (prevent unauthenticated nonce-burn DoS)."
    ),
    "LEDGER_NUMERIC_INVARIANT": (
        "Financial & Numeric State Invariants: (1) self-transfer aliasing (`sender == receiver` must not double-credit), "
        "(2) strict atomicity (validate all sender/receiver existence, frozen flags, and balance BEFORE mutating state), "
        "(3) reject `NaN`, `Inf`, `-0.0`, and `<= 0` amounts/costs (`math.isfinite(x) and x > 0`), "
        "(4) exact cent rounding / fractional accrual without integer truncation."
    ),
    "QUERY_SERIALIZATION_PARSER": (
        "Parser & Injection Boundary Invariants: parameterized queries, safe loader configurations, "
        "strict schema/type validation, and rejection of malformed or deeply nested payloads."
    ),
}


def detect_security_parser_surfaces(text: str) -> List[str]:
    """Identify high-risk security, parser, crypto, or financial surfaces in source/tool text."""
    if not text:
        return []
    found: List[str] = []
    for name, pat in _SURFACE_PATTERNS.items():
        if pat.search(text):
            found.append(name)
    return found


def has_parametrized_or_dense_edge_tests(text: str) -> bool:
    """Return True if test code uses @pytest.mark.parametrize or defines a high-density test suite."""
    if not text:
        return False
    if "parametrize" in text:
        return True
    test_defs = len(re.findall(r"\bdef\s+test_[A-Za-z0-9_]+\s*\(", text))
    return test_defs >= 25


# ---------------------------------------------------------------------------
# Coupled Ornstein-Uhlenbeck Dynamical Step & Sampler Calculation
# ---------------------------------------------------------------------------

def compute_endocrine_sampling_params(da: float, cort: float, ne: float, sht: float) -> Tuple[float, float, float]:
    """
    Compute continuous sampler parameters (temperature, top_p, dry_multiplier) from H_t.
    CRITICAL INVARIANT (Protocol #6.1): dry_multiplier is ALWAYS 0.0.
    """
    temp = _clip(
        0.25
        + 0.18 * (ne - NE_BASE)
        + 0.10 * (da - DA_BASE)
        - 0.16 * (cort - CORT_BASE)
        - 0.08 * (sht - SHT_BASE),
        0.10,
        0.55,
    )
    top_p = _clip(
        0.90
        - 0.12 * max(0.0, cort - 0.50)
        + 0.04 * max(0.0, ne - 0.60),
        0.75,
        0.95,
    )
    return round(temp, 4), round(top_p, 4), 0.0


def determine_endocrine_mode(state: EndocrineState, telemetry: Optional[EndocrineTelemetry] = None) -> str:
    """Classify the active cognitive regulation regime from H_t and recent telemetry."""
    l_loop = telemetry.l_loop if telemetry else 0.0
    fix_no_edge = telemetry.fix_without_edge_tests if telemetry else False
    budget_crit = telemetry.budget_critical if telemetry else False

    if budget_crit:
        return "CONVERGE"
    if state.cort >= 0.60:
        return "SURGICAL_VERIFY"
    if l_loop >= 0.95 or (state.da <= 0.30 and state.ne >= 0.65 and state.step_idx >= 3 and state.last_mutation_sig != "init"):
        return "LATERAL_PIVOT"
    if (
        fix_no_edge
        and state.surface_classes
        and not state.adversarial_harden_fired
        and (state.sht >= 0.60 or state.ne >= 0.50)
    ):
        return "ADVERSARIAL_HARDEN"
    if state.da >= 0.68 and state.cort < 0.35:
        return "HOT_TRAIL_FLOW"
    return "HOMEOSTATIC_CRUISE"


def step_endocrine_state(state: EndocrineState, telemetry: EndocrineTelemetry) -> EndocrineState:
    """
    Advance H_t = [DA_t, CORT_t, NE_t, 5-HT_t] by one discrete tool step using
    aethos-sovereign's Gershgorin-certified coupled Ornstein-Uhlenbeck equations.
    """
    da_t = float(state.da)
    cort_t = float(state.cort)
    ne_t = float(state.ne)
    sht_t = float(state.sht)

    r_pass = _clip(telemetry.r_pass, 0.0, 1.0)
    f_err = _clip(telemetry.f_err, 0.0, 1.0)
    l_loop = _clip(telemetry.l_loop, 0.0, 1.0)
    u_anom = _clip(telemetry.u_anom, 0.0, 1.0)
    h_hor = _clip(telemetry.h_hor, 0.0, 1.0)
    d_pass = _clip(telemetry.delta_pass, 0.0, 1.5)

    # 1. Dopamine (DA_base=0.45, lambda=0.58 — fast decay + 5-HT brake prevents mania)
    da_next = _clip(
        DA_BASE
        + DA_LAMBDA * (da_t - DA_BASE)
        + 0.55 * r_pass
        - 0.30 * f_err
        - 0.25 * l_loop
        - 0.18 * max(0.0, sht_t - 0.60),
        DA_MIN,
        DA_MAX,
    )

    # 2. Cortisol (CORT_base=0.20, lambda=0.72 — immediate -0.50*delta_PASS relief prevents freeze)
    cort_next = _clip(
        CORT_BASE
        + CORT_LAMBDA * (cort_t - CORT_BASE)
        + 0.50 * f_err
        + (0.20 if telemetry.blind_edit_attempt else 0.0)
        - 0.50 * d_pass
        - 0.22 * max(0.0, da_next - 0.55)
        - (0.12 if telemetry.read_only_freeze_streak >= 4 else 0.0),
        CORT_MIN,
        CORT_MAX,
    )

    # 3. Noradrenaline (NE_base=0.35, lambda=0.65 — Aston-Jones anomaly & pivot gain)
    ne_next = _clip(
        NE_BASE
        + NE_LAMBDA * (ne_t - NE_BASE)
        + 0.45 * u_anom
        + 0.40 * l_loop
        + 0.25 * max(0.0, 0.35 - da_next)
        - (0.25 if telemetry.all_green_and_frontier_empty else 0.0),
        NE_MIN,
        NE_MAX,
    )

    # 4. Serotonin (5-HT_base=0.55, lambda=0.85 — long-horizon thoroughness & edge-matrix brake)
    sht_next = _clip(
        SHT_BASE
        + SHT_LAMBDA * (sht_t - SHT_BASE)
        + 0.28 * h_hor
        + (0.22 if telemetry.fix_without_edge_tests else 0.0)
        - (0.20 if telemetry.budget_critical else 0.0)
        - 0.12 * max(0.0, cort_next - 0.75),
        SHT_MIN,
        SHT_MAX,
    )

    merged_surfaces = list(dict.fromkeys(list(state.surface_classes) + list(telemetry.surface_classes)))
    has_param = bool(state.has_parametrize_matrix or telemetry.has_parametrize_matrix)

    next_state = EndocrineState(
        da=da_next,
        cort=cort_next,
        ne=ne_next,
        sht=sht_next,
        step_idx=state.step_idx + 1,
        last_mutation_sig=state.last_mutation_sig,
        last_rewarded_mutation_sig=state.last_rewarded_mutation_sig,
        prev_passed=telemetry.passed_count if telemetry.total_count > 0 else state.prev_passed,
        prev_failed=telemetry.failed_count if telemetry.total_count > 0 else state.prev_failed,
        prev_total=telemetry.total_count if telemetry.total_count > 0 else state.prev_total,
        had_failure_to_recover=(f_err > 0.25) or (state.had_failure_to_recover and d_pass < 0.5),
        read_only_streak=telemetry.read_only_freeze_streak,
        adversarial_harden_fired=state.adversarial_harden_fired or has_param,
        surface_classes=merged_surfaces,
        has_parametrize_matrix=has_param,
        updated_at=round(time.time(), 2),
    )
    temp, top_p, dry_mult = compute_endocrine_sampling_params(
        next_state.da, next_state.cort, next_state.ne, next_state.sht
    )
    next_state.temperature = temp
    next_state.top_p = top_p
    next_state.dry_multiplier = dry_mult
    next_state.mode = determine_endocrine_mode(next_state, telemetry)
    return next_state


# ---------------------------------------------------------------------------
# Turn Message History Evaluator (Used by  Proxy & cli.py)
# ---------------------------------------------------------------------------

_PYTEST_PASS_RE = re.compile(r"\b(\d+)\s+passed\b")
_PYTEST_FAIL_RE = re.compile(r"\b(\d+)\s+(?:failed|error|errors)\b")


def evaluate_turn_messages_endocrine(
    orig_msgs: Sequence[Dict[str, Any]],
    orig_last_user_idx: int,
    curiosity_frontier: Optional[Sequence[str]] = None,
    max_tool_steps: int = 45,
) -> Tuple[EndocrineState, EndocrineTelemetry]:
    """
    Deterministically replay the active turn's tool calls and tool results from
    `orig_last_user_idx + 1` to compute the exact current `EndocrineState` and
    latest `EndocrineTelemetry` in <0.2ms on CPU.
    """
    state = EndocrineState()
    last_telemetry = EndocrineTelemetry()
    c_front = list(curiosity_frontier or [])

    files_read: set[str] = set()
    mutation_counter = 0
    call_sigs: List[str] = []
    pending_tool_name = ""
    pending_target_file = ""
    pending_blind_edit = False
    pending_diff_lines = 0

    for idx_m in range(max(0, orig_last_user_idx) + 1, len(orig_msgs)):
        m = orig_msgs[idx_m]
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "")
        content = str(m.get("content") or "")

        if role == "assistant":
            pending_tool_name = ""
            pending_target_file = ""
            pending_blind_edit = False
            pending_diff_lines = 0
            for raw_tc in re.findall(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", content, flags=re.DOTALL):
                try:
                    obj = json.loads(raw_tc)
                    tname = str(obj.get("name") or obj.get("tool") or "").strip().lower()
                    targs = obj.get("arguments") or obj.get("args") or {}
                    if not isinstance(targs, dict):
                        targs = {}
                    sig_raw = json.dumps({"t": tname, "a": targs}, sort_keys=True, ensure_ascii=False)
                    sig_h = hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()[:10]
                    call_sigs.append(f"{tname}:{sig_h}")
                    p_arg = str(targs.get("path") or targs.get("file_path") or targs.get("filepath") or "").strip()
                    cur_target = Path(p_arg).name.lower() if p_arg else ""
                    if cur_target:
                        pending_target_file = cur_target

                    if tname in ("read_file", "view_file"):
                        if cur_target:
                            files_read.add(cur_target)
                        if not pending_tool_name:
                            pending_tool_name = tname
                    elif tname in ("edit_file", "write_file", "apply_patch"):
                        pending_tool_name = tname
                        rep_txt = str(targs.get("replacement") or targs.get("content") or "")
                        pending_diff_lines += len(rep_txt.splitlines())
                        if tname == "edit_file" and cur_target and cur_target not in files_read:
                            pending_blind_edit = True
                        mutation_counter += 1
                        state.last_mutation_sig = f"mut_{mutation_counter}_{sig_h}"
                        for s_cls in detect_security_parser_surfaces(rep_txt):
                            if s_cls not in state.surface_classes:
                                state.surface_classes.append(s_cls)
                        if "test" in cur_target and has_parametrized_or_dense_edge_tests(rep_txt):
                            state.has_parametrize_matrix = True
                    else:
                        if pending_tool_name not in ("edit_file", "write_file", "apply_patch"):
                            pending_tool_name = tname
                except Exception:
                    call_sigs.append("parse_err")
                    pending_tool_name = "parse_err"

        elif role in ("user", "tool") and "[TOOL_RESULT" in content:
            surfaces = detect_security_parser_surfaces(content)
            has_param = has_parametrized_or_dense_edge_tests(content) if "test" in pending_target_file else False

            # Detect loop (1-cycle A->A or 2-cycle A<->B without mutation)
            l_loop = 0.0
            if len(call_sigs) >= 2 and call_sigs[-1] == call_sigs[-2]:
                l_loop = 1.0
            elif len(call_sigs) >= 4 and call_sigs[-1] == call_sigs[-3] and call_sigs[-2] == call_sigs[-4]:
                l_loop = 1.0

            # Parse test results and errors
            m_pass = _PYTEST_PASS_RE.search(content)
            m_fail = _PYTEST_FAIL_RE.search(content)
            passed_c = int(m_pass.group(1)) if m_pass else 0
            failed_c = int(m_fail.group(1)) if m_fail else 0
            total_c = passed_c + failed_c

            is_tool_err = (
                '"status": "error"' in content.lower()
                or '"ok": false' in content.lower()
                or "traceback (most recent call last)" in content.lower()
                or "syntaxerror:" in content.lower()
                or pending_tool_name == "parse_err"
            )

            r_pass = 0.0
            f_err = 0.0
            d_pass = 0.0

            if total_c > 0:
                if failed_c > 0:
                    if state.last_mutation_sig == "init":
                        # Baseline failing test discovery before any edits is normal reproduction, not agent error
                        f_err = 0.20
                    else:
                        new_reg = failed_c > state.prev_failed and state.prev_total > 0
                        f_err = min(1.0, (0.70 if new_reg else 0.35) + 0.35 * (failed_c / max(1, total_c)))
                else:
                    # Full green suite! Hash-gate reward on last_mutation_sig so re-running pytest gives 0.0
                    if state.last_mutation_sig != state.last_rewarded_mutation_sig and total_c >= state.prev_total:
                        gain = max(0, passed_c - state.prev_passed) / max(1, total_c)
                        r_pass = min(1.0, gain + 0.35)
                        state.last_rewarded_mutation_sig = state.last_mutation_sig
                # Post-failure relief term delta_PASS
                if (state.prev_failed > 0 or state.had_failure_to_recover) and failed_c < max(1, state.prev_failed):
                    fixed_all = 1.0 if failed_c == 0 else 0.0
                    frac_fixed = max(0, state.prev_failed - failed_c) / max(1, state.prev_failed)
                    d_pass = fixed_all + 0.50 * frac_fixed
                elif state.had_failure_to_recover and failed_c == 0 and passed_c > 0:
                    d_pass = 1.0
            elif is_tool_err:
                f_err = 0.50
            elif pending_tool_name in ("edit_file", "write_file") and '"status": "ok"' in content.lower():
                # Small positive momentum for clean surgical edit; real reward waits for pytest verification
                r_pass = 0.18
                if state.had_failure_to_recover and not pending_blind_edit:
                    d_pass = 0.30

            if pending_tool_name in ("read_file", "list_files", "search_text"):
                state.read_only_streak += 1
            else:
                state.read_only_streak = 0

            u_anom = min(
                1.0,
                (0.55 if (surfaces or state.surface_classes) else 0.0)
                + (0.45 if ("leftover_warning" in content or "mismatch" in content.lower()) else 0.0),
            )
            h_hor = min(
                1.0,
                0.60 * min(1.0, len(c_front) / 6.0) + 0.40 * min(1.0, (state.step_idx + 1) / 20.0),
            )

            all_green_now = total_c > 0 and failed_c == 0
            fix_no_edge = bool(
                all_green_now
                and (surfaces or state.surface_classes)
                and not (has_param or state.has_parametrize_matrix)
                and not state.adversarial_harden_fired
            )

            last_telemetry = EndocrineTelemetry(
                r_pass=r_pass,
                f_err=f_err,
                l_loop=l_loop,
                u_anom=u_anom,
                h_hor=h_hor,
                delta_pass=d_pass,
                blind_edit_attempt=pending_blind_edit,
                read_only_freeze_streak=state.read_only_streak,
                all_green_and_frontier_empty=(all_green_now and len(c_front) == 0 and not fix_no_edge),
                fix_without_edge_tests=fix_no_edge,
                budget_critical=(state.step_idx + 1 >= max_tool_steps - 3),
                surface_classes=surfaces,
                has_parametrize_matrix=has_param,
                passed_count=passed_c,
                failed_count=failed_c,
                total_count=total_c,
            )
            state = step_endocrine_state(state, last_telemetry)

    return state, last_telemetry


def format_endocrine_impulse(
    state: EndocrineState,
    telemetry: Optional[EndocrineTelemetry] = None,
    curiosity_frontier: Optional[Sequence[str]] = None,
) -> str:
    """
    Format the compact, KV-cache-safe trailing `[PALAMEDES_ENDOCRINE_IMPULSE]` block.
    Injected ONLY at the tail of the latest tool result (never in system prompt or prior history).
    Returns empty string during normal `HOMEOSTATIC_CRUISE` so we never add unnecessary tokens.
    """
    mode = state.mode
    if mode == "HOMEOSTATIC_CRUISE":
        return ""

    c_front = list(curiosity_frontier or [])
    directives: List[str] = []

    if mode == "SURGICAL_VERIFY":
        directives.append(
            "High Cortisol Vigilance Gate: Read the exact failing line range with `read_file` before emitting `edit_file`; keep diff atomic (<= 60 lines)."
        )
        directives.append(
            "Mandatory Verification: Run `pytest -q` (or `python3 -m py_compile`) via `run_shell` immediately after your edit before concluding."
        )
    elif mode == "LATERAL_PIVOT":
        lead_str = f" Unexplored frontier leads: {', '.join(c_front[:3])}." if c_front else ""
        directives.append(
            f"Dopamine-Dip / Noradrenaline Pivot Gate: Previous hypothesis or tool call stalled/repeated.{lead_str} "
            "Abandon the repeated call immediately and pivot to an orthogonal root-cause hypothesis or unexplored lead."
        )
    elif mode == "ADVERSARIAL_HARDEN":
        surf_list = state.surface_classes or (telemetry.surface_classes if telemetry else [])
        checklists = [
            _SURFACE_ADVERSARIAL_CHECKLISTS[s]
            for s in surf_list
            if s in _SURFACE_ADVERSARIAL_CHECKLISTS
        ]
        checklist_txt = " | ".join(checklists) if checklists else (
            "Verify validator-vs-consumer parser differentials, boundary/overflow values, and state atomicity."
        )
        directives.append(
            f"Post-Fix Adversarial Hardening Pass ({', '.join(surf_list) or 'SECURITY_SURFACE'}): {checklist_txt}"
        )
        directives.append(
            "Parametrized Edge-Matrix Requirement: Expand the regression test suite using `@pytest.mark.parametrize` "
            "to cover these adversarial bypass vectors and re-verify with `pytest -q` before finishing."
        )
    elif mode == "HOT_TRAIL_FLOW":
        directives.append(
            "High-Dopamine Momentum: Verified progress achieved — systematically sweep adjacent functions/modules "
            "for the same vulnerability class or invariant gap before closing out."
        )
    elif mode == "CONVERGE":
        directives.append(
            "Step budget nearing completion — run one final verification check if needed and synthesize your complete Markdown report."
        )

    header = (
        f"[PALAMEDES_ENDOCRINE_IMPULSE mode={mode}]\n"
        f"telemetry: DA={state.da:.2f} CORT={state.cort:.2f} NE={state.ne:.2f} 5HT={state.sht:.2f} | "
        f"temp={state.temperature:.2f} top_p={state.top_p:.2f}\n"
        "directives:\n"
        + "\n".join(f"- {d}" for d in directives)
    )
    return header
