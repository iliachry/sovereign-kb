"""Pure-stdlib Recursive Agent Harnessing (`skb harness`, F-26).

Borrows the core ideas of Harness² (Google Cloud AI Research / Northwestern)
without external dependencies or weight updates:

1. 8-component typed Harness Manifest (`<vault>/.kb/harness.json`):
   ``system_prompt``, ``guardrails``, ``memory``, ``tool_guidance``,
   ``subagents``, ``skills``, ``scripts``, ``plugins``.
2. Task-level contrastive **Propose -> Probe -> Compose** loop
   (`<vault>/.kb/harness_probes.json`), supporting both trace-file comparison
   and live command-backed probing (`SKB_HARNESS_FILE`), with ground-truth-free
   behavioral contrast scoring and monotonic non-regression.
3. Harnessing-level SHA-256-chained Contrastive Experience Library
   (`<vault>/.kb/harness_experience.jsonl`) with `recall` retrieval and
   compact `context` export.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sovereign_kb.cli.config_db import resolve_vault_dir

HARNESS_SCHEMA = "sovereign-kb.harness.v1"
HARNESS_PROBES_SCHEMA = "sovereign-kb.harness-probes.v1"
HARNESS_EXPERIENCE_SCHEMA = "sovereign-kb.harness-experience.v1"

HARNESS_COMPONENTS: tuple[str, ...] = (
    "system_prompt",
    "guardrails",
    "memory",
    "tool_guidance",
    "subagents",
    "skills",
    "scripts",
    "plugins",
)
HARNESS_STATUSES: tuple[str, ...] = ("active", "candidate", "retired")

_COMPONENT_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("tool_guidance", ("tool", "api", "mcp", "cli", "argument", "schema", "flag", "invocation", "timeout", "retry")),
    ("guardrails", ("guardrail", "safety", "regression", "lint", "bloat", "leak", "secret", "veto", "gate", "rule")),
    ("subagents", ("subagent", "delegate", "delegation", "parallel", "swarm", "worker", "handoff", "coordinator")),
    ("memory", ("memory", "recall", "search", "retrieval", "context", "episodic", "index", "cache", "stale")),
    ("scripts", ("script", "build", "compile", "test", "ci", "pipeline", "shell", "command", "pytest", "ruff")),
    ("skills", ("skill", "workflow", "procedure", "playbook", "template", "checklist")),
    ("plugins", ("plugin", "hook", "extension", "mcp_server", "sidecar")),
    ("system_prompt", ("prompt", "persona", "tone", "instruction", "system", "plan", "reasoning")),
)

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_ERROR_RE = re.compile(r"\b(?:error|exception|traceback|failed|fatal|panic|errno)\b", re.IGNORECASE)
_RETRY_RE = re.compile(r"\b(?:retry|retrying|retried|timeout|timed out|backoff)\b", re.IGNORECASE)
_PASS_RE = re.compile(r"\b(?:pass|passed|ok|success|succeeded|green|approved)\b", re.IGNORECASE)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def harness_manifest_path(vault_dir: Path) -> Path:
    return Path(vault_dir).expanduser().resolve() / ".kb" / "harness.json"


def harness_probes_path(vault_dir: Path) -> Path:
    return Path(vault_dir).expanduser().resolve() / ".kb" / "harness_probes.json"


def harness_experience_path(vault_dir: Path) -> Path:
    return Path(vault_dir).expanduser().resolve() / ".kb" / "harness_experience.jsonl"


def _empty_manifest() -> dict[str, Any]:
    return {
        "schema": HARNESS_SCHEMA,
        "updated_at": _now_iso(),
        "components": {comp: [] for comp in HARNESS_COMPONENTS},
    }


def harness_fingerprint(manifest: dict[str, Any]) -> str:
    raw_comps = manifest.get("components")
    components: dict[str, Any] = raw_comps if isinstance(raw_comps, dict) else {}
    normalized = {comp: components.get(comp, []) for comp in HARNESS_COMPONENTS}
    return hashlib.sha256(_canonical_json(normalized).encode("utf-8")).hexdigest()[:16]


def load_harness(vault_dir: Path) -> dict[str, Any]:
    """Load `<vault>/.kb/harness.json`, returning a normalized manifest dict."""
    path = harness_manifest_path(vault_dir)
    if not path.is_file():
        manifest = _empty_manifest()
        manifest["fingerprint"] = harness_fingerprint(manifest)
        return manifest
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        loaded = {}
    raw: dict[str, Any] = loaded if isinstance(loaded, dict) else {}
    raw_comps_val = raw.get("components")
    raw_comps: dict[str, Any] = raw_comps_val if isinstance(raw_comps_val, dict) else {}
    components: dict[str, list[dict[str, Any]]] = {}
    for comp in HARNESS_COMPONENTS:
        entries = raw_comps.get(comp)
        if isinstance(entries, list):
            components[comp] = [copy.deepcopy(e) for e in entries if isinstance(e, dict)]
        else:
            components[comp] = []
    out: dict[str, Any] = {
        "schema": str(raw.get("schema") or HARNESS_SCHEMA),
        "updated_at": str(raw.get("updated_at") or _now_iso()),
        "components": components,
    }
    out["fingerprint"] = harness_fingerprint(out)
    return out


def save_harness(vault_dir: Path, manifest: dict[str, Any]) -> Path:
    """Persist `<vault>/.kb/harness.json` atomically and return its path."""
    path = harness_manifest_path(vault_dir)
    normalized = {
        "schema": HARNESS_SCHEMA,
        "updated_at": _now_iso(),
        "components": {comp: list(manifest.get("components", {}).get(comp, [])) for comp in HARNESS_COMPONENTS},
    }
    normalized["fingerprint"] = harness_fingerprint(normalized)
    _atomic_write_text(path, json.dumps(normalized, indent=2, ensure_ascii=False) + "\n")
    return path


def _make_entry_id(component: str, title: str, scope: str) -> str:
    digest = hashlib.sha256(f"{component}:{scope}:{title.strip().lower()}".encode()).hexdigest()[:8]
    return f"h-{component[:4]}-{digest}"


def _upsert_entry_in_manifest(
    manifest: dict[str, Any],
    *,
    component: str,
    title: str,
    content: str,
    scope: str = "global",
    origin: str = "manual",
    evidence_ids: list[str] | None = None,
    status: str = "active",
) -> tuple[dict[str, Any], bool]:
    """Insert or update an entry in-place. Returns (entry, created_new)."""
    if component not in HARNESS_COMPONENTS:
        raise ValueError(f"Unknown harness component '{component}'. Expected one of: {', '.join(HARNESS_COMPONENTS)}")
    if status not in HARNESS_STATUSES:
        raise ValueError(f"Unknown harness status '{status}'. Expected one of: {', '.join(HARNESS_STATUSES)}")
    clean_title = title.strip()
    clean_content = content.strip()
    if not clean_title or not clean_content:
        raise ValueError("Harness entry title and content must be non-empty.")
    clean_scope = (scope or "global").strip() or "global"
    entry_id = _make_entry_id(component, clean_title, clean_scope)
    bucket = manifest.setdefault("components", {}).setdefault(component, [])
    content_hash = hashlib.sha256(clean_content.encode("utf-8")).hexdigest()[:12]
    now = _now_iso()

    for existing in bucket:
        if existing.get("id") == entry_id or (
            str(existing.get("title", "")).strip().lower() == clean_title.lower()
            and str(existing.get("scope", "global")).strip() == clean_scope
        ):
            changed = existing.get("content") != clean_content or existing.get("status") != status
            existing["title"] = clean_title
            existing["content"] = clean_content
            existing["content_hash"] = content_hash
            existing["scope"] = clean_scope
            existing["status"] = status
            existing["origin"] = origin or existing.get("origin", "manual")
            if evidence_ids:
                prev_ev = [str(x) for x in existing.get("evidence_ids", [])]
                for eid in evidence_ids:
                    if str(eid) not in prev_ev:
                        prev_ev.append(str(eid))
                existing["evidence_ids"] = prev_ev
            if changed:
                existing["version"] = int(existing.get("version", 1)) + 1
                existing["updated_at"] = now
            return existing, False

    entry: dict[str, Any] = {
        "id": entry_id,
        "component": component,
        "title": clean_title,
        "content": clean_content,
        "content_hash": content_hash,
        "scope": clean_scope,
        "status": status,
        "version": 1,
        "origin": origin,
        "evidence_ids": [str(x) for x in (evidence_ids or [])],
        "created_at": now,
        "updated_at": now,
    }
    bucket.append(entry)
    return entry, True


def add_harness_entry(
    vault_dir: Path,
    *,
    component: str,
    title: str,
    content: str,
    scope: str = "global",
    origin: str = "manual",
    evidence_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Add or update an entry in `<vault>/.kb/harness.json`."""
    manifest = load_harness(vault_dir)
    entry, created = _upsert_entry_in_manifest(
        manifest,
        component=component,
        title=title,
        content=content,
        scope=scope,
        origin=origin,
        evidence_ids=evidence_ids,
        status="active",
    )
    path = save_harness(vault_dir, manifest)
    return {
        "entry": entry,
        "created": created,
        "manifest_path": str(path),
        "fingerprint": harness_fingerprint(manifest),
    }


def retire_harness_entry(vault_dir: Path, entry_id: str, *, reason: str = "") -> dict[str, Any] | None:
    """Mark an existing harness entry as `retired` while preserving its audit trail."""
    manifest = load_harness(vault_dir)
    target_id = entry_id.strip()
    now = _now_iso()
    for comp in HARNESS_COMPONENTS:
        for entry in manifest["components"][comp]:
            if entry.get("id") == target_id:
                entry["status"] = "retired"
                entry["retired_at"] = now
                entry["retired_reason"] = reason.strip() or "superseded"
                entry["updated_at"] = now
                path = save_harness(vault_dir, manifest)
                return {
                    "entry": entry,
                    "manifest_path": str(path),
                    "fingerprint": harness_fingerprint(manifest),
                }
    return None


def _extract_agents_rules(agents_path: Path, limit: int = 8) -> list[tuple[str, str]]:
    """Extract numbered or bulleted rules from an AGENTS.md file."""
    if not agents_path.is_file():
        return []
    rules: list[tuple[str, str]] = []
    try:
        lines = agents_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    for line in lines:
        stripped = line.strip()
        m = re.match(r"^(?:[-*]|\d+\.)\s+\*\*([^*]+)\*\*[:\s-]*(.+)$", stripped)
        if m:
            title = m.group(1).strip(" :-")
            body = m.group(2).strip()
            if len(body) >= 12:
                rules.append((title[:80], body[:280]))
                if len(rules) >= limit:
                    break
    return rules


def init_harness(vault_dir: Path, repo_dir: Path | None = None) -> dict[str, Any]:
    """Initialize `<vault>/.kb/harness.json` and discover existing rules idempotently."""
    vdir = Path(vault_dir).expanduser().resolve()
    manifest = load_harness(vdir)
    discovered = 0

    search_roots: list[Path] = [vdir]
    if repo_dir is not None:
        rdir = Path(repo_dir).expanduser().resolve()
        if rdir not in search_roots:
            search_roots.insert(0, rdir)

    for root in search_roots:
        agents_file = root / "AGENTS.md"
        for title, body in _extract_agents_rules(agents_file):
            _, created = _upsert_entry_in_manifest(
                manifest,
                component="guardrails",
                title=title,
                content=body,
                scope=f"repo:{root.name}" if repo_dir and root == Path(repo_dir).resolve() else "global",
                origin=f"discovered:{agents_file.name}",
            )
            if created:
                discovered += 1

    compiled_prompts = vdir / ".kb" / "compiled_organon_prompts.json"
    if compiled_prompts.is_file():
        try:
            cp = json.loads(compiled_prompts.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cp = {}
        stages = cp.get("stages") if isinstance(cp, dict) else None
        if isinstance(stages, dict):
            s3 = stages.get("stage3_implement")
            if isinstance(s3, dict):
                guardrails = s3.get("anti_regression_guardrails")
                if isinstance(guardrails, list):
                    for idx, g in enumerate(guardrails[:5]):
                        g_text = str(g).strip()
                        if g_text:
                            _, created = _upsert_entry_in_manifest(
                                manifest,
                                component="guardrails",
                                title=f"Compiled Guardrail {idx + 1}",
                                content=g_text[:280],
                                scope="global",
                                origin="discovered:compiled_organon_prompts",
                            )
                            if created:
                                discovered += 1

    path = save_harness(vdir, manifest)
    total_active = sum(1 for c in HARNESS_COMPONENTS for e in manifest["components"][c] if e.get("status") == "active")
    return {
        "manifest_path": str(path),
        "discovered": discovered,
        "total_active": total_active,
        "fingerprint": harness_fingerprint(manifest),
        "components": {c: len(manifest["components"][c]) for c in HARNESS_COMPONENTS},
    }


def _load_probes(vault_dir: Path) -> dict[str, Any]:
    path = harness_probes_path(vault_dir)
    if not path.is_file():
        return {"schema": HARNESS_PROBES_SCHEMA, "updated_at": _now_iso(), "proposals": []}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    props = raw.get("proposals")
    return {
        "schema": HARNESS_PROBES_SCHEMA,
        "updated_at": str(raw.get("updated_at") or _now_iso()),
        "proposals": [p for p in props if isinstance(p, dict)] if isinstance(props, list) else [],
    }


def _save_probes(vault_dir: Path, store: dict[str, Any]) -> Path:
    path = harness_probes_path(vault_dir)
    payload = {
        "schema": HARNESS_PROBES_SCHEMA,
        "updated_at": _now_iso(),
        "proposals": list(store.get("proposals", [])),
    }
    _atomic_write_text(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return path


def _infer_component(symptom: str) -> str:
    low = symptom.lower()
    best_comp = "system_prompt"
    best_hits = 0
    for comp, words in _COMPONENT_KEYWORDS:
        hits = sum(1 for w in words if w in low)
        if hits > best_hits:
            best_hits = hits
            best_comp = comp
    return best_comp


def _tokenize(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


def _try_llm_proposal(symptom: str, component: str, scope: str) -> str | None:
    """Optionally ask a local OpenAI-compatible/Ollama endpoint for a concise patch."""
    endpoints = [
        os.environ.get("KB_CHAT_URL", "").strip(),
        os.environ.get("KB_OLLAMA_URL", "").strip(),
        "http://127.0.0.1:11434/v1/chat/completions",
    ]
    model = os.environ.get("KB_CHAT_MODEL", "qwen2.5-coder:7b")
    prompt = (
        f"You are tuning an AI coding agent's `{component}` harness component (scope={scope}).\n"
        f"Observed failure symptom: {symptom}\n"
        "Write one concrete, actionable, 1-2 sentence harness rule that prevents this failure."
    )
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
            "max_tokens": 120,
        }
    ).encode("utf-8")
    for url in endpoints:
        if not url:
            continue
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            choices = data.get("choices")
            if isinstance(choices, list) and choices:
                msg = choices[0].get("message", {})
                text = str(msg.get("content") or "").strip()
                if text:
                    return text[:320]
        except (OSError, urllib.error.URLError, ValueError, TimeoutError):
            continue
    return None


def _safe_vault_hint(vault_dir: Path, symptom: str) -> str:
    """Look up a relevant vault note title/snippet if an index DB already exists."""
    db_path = Path(vault_dir) / ".kb" / "index.db"
    if not db_path.is_file():
        return ""
    import sqlite3

    conn: sqlite3.Connection | None = None
    try:
        from sovereign_kb.cli.retrieval_notes import hybrid_retrieve

        conn = sqlite3.connect(str(db_path))
        hits = hybrid_retrieve(conn, Path(vault_dir), symptom, top_k=1, engine="fts")
        if hits:
            top = hits[0]
            return f" (see `{top.get('rel_path', '')}`)"
    except Exception:
        return ""
    finally:
        if conn is not None:
            conn.close()
    return ""


def propose_harness_candidates(
    vault_dir: Path,
    *,
    symptom: str,
    component: str | None = None,
    scope: str = "global",
    k: int = 2,
    use_llm: bool = False,
) -> dict[str, Any]:
    """Generate `k` candidate harness edits (general + domain tracks) for a symptom."""
    clean_symptom = symptom.strip()
    if not clean_symptom:
        raise ValueError("Symptom description must be non-empty.")
    target_comp = component.strip() if component else _infer_component(clean_symptom)
    if target_comp not in HARNESS_COMPONENTS:
        raise ValueError(f"Unknown harness component '{target_comp}'.")
    clean_scope = (scope or "global").strip() or "global"
    k_clamped = max(1, min(int(k), 6))

    past = recall_experiences(vault_dir, clean_symptom, component=target_comp, adopted_only=True, limit=2)
    vault_hint = _safe_vault_hint(vault_dir, clean_symptom)

    candidates_spec: list[tuple[str, str, str]] = []
    # Track 1: General behavioral / verification refinement
    general_title = f"Verify Before Acting ({target_comp})"
    general_content = (
        f"Before finalizing any action prone to '{clean_symptom[:100]}', run a pre-flight validation "
        f"check on `{target_comp}` inputs and abort early with diagnostics on mismatch."
    )
    if use_llm:
        llm_text = _try_llm_proposal(clean_symptom, target_comp, clean_scope)
        if llm_text:
            general_content = llm_text
    candidates_spec.append(("general", general_title, general_content))

    # Track 2: Domain-specific refinement anchored in experience library / vault
    if past:
        top_exp = past[0]
        domain_title = f"Domain Fix: {top_exp.get('title', clean_symptom[:48])}"
        domain_content = (
            f"Apply proven pattern from experience `{top_exp.get('id', '')}`: "
            f"{top_exp.get('patch_summary', '')}{vault_hint}".strip()
        )
    else:
        domain_title = f"Scoped Rule ({clean_scope}): {clean_symptom[:48]}"
        domain_content = (
            f"When operating in scope `{clean_scope}` and encountering '{clean_symptom[:100]}', "
            f"enforce deterministic fallback and record contrast evidence{vault_hint}."
        )
    candidates_spec.append(("domain", domain_title, domain_content))

    # Additional variations if k > 2
    for idx in range(2, k_clamped):
        track = "general" if idx % 2 == 0 else "domain"
        candidates_spec.append(
            (
                track,
                f"Targeted Guard #{idx + 1} ({target_comp})",
                f"Isolate failure mode '{clean_symptom[:90]}' with bounded retries (max=1) and explicit error surfacing.",
            )
        )

    store = _load_probes(vault_dir)
    created_proposals: list[dict[str, Any]] = []
    now = _now_iso()

    for idx, (track, title, content) in enumerate(candidates_spec[:k_clamped]):
        pid_seed = f"{now}:{clean_symptom}:{target_comp}:{track}:{idx}:{title}"
        pid = "prop-" + hashlib.sha256(pid_seed.encode("utf-8")).hexdigest()[:10]
        proposal = {
            "id": pid,
            "created_at": now,
            "status": "proposed",
            "track": track,
            "symptom": clean_symptom,
            "component": target_comp,
            "scope": clean_scope,
            "patch": {
                "action": "upsert",
                "component": target_comp,
                "title": title,
                "content": content,
                "scope": clean_scope,
            },
            "probe": None,
        }
        store["proposals"].append(proposal)
        created_proposals.append(proposal)

    probes_file = _save_probes(vault_dir, store)
    return {
        "probes_path": str(probes_file),
        "component": target_comp,
        "scope": clean_scope,
        "count": len(created_proposals),
        "proposals": created_proposals,
    }


def analyze_trajectory(trace: str | dict[str, Any]) -> dict[str, Any]:
    """Extract normalized behavioral signals from a JSON trajectory dict or plain-text log."""
    if isinstance(trace, dict):
        exit_code = int(trace.get("exit_code", 0 if trace.get("completed", True) else 1))
        tool_errors = max(0, int(trace.get("tool_errors", 0)))
        retries = max(0, int(trace.get("retries", 0)))
        steps = max(0, int(trace.get("steps", 0)))
        checks_passed = max(0, int(trace.get("checks_passed", 0)))
        checks_failed = max(0, int(trace.get("checks_failed", 0)))
        completed = bool(trace.get("completed", exit_code == 0 and checks_failed == 0))
        return {
            "exit_code": exit_code,
            "tool_errors": tool_errors,
            "retries": retries,
            "steps": steps,
            "checks_passed": checks_passed,
            "checks_failed": checks_failed,
            "completed": completed,
        }

    text = str(trace or "")
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return analyze_trajectory(parsed)
        except ValueError:
            pass

    lines = [ln for ln in text.splitlines() if ln.strip()]
    error_hits = len(_ERROR_RE.findall(text))
    retry_hits = len(_RETRY_RE.findall(text))
    pass_hits = len(_PASS_RE.findall(text))
    completed = error_hits == 0 and (pass_hits > 0 or len(lines) > 0)
    return {
        "exit_code": 0 if error_hits == 0 else 1,
        "tool_errors": error_hits,
        "retries": retry_hits,
        "steps": len(lines),
        "checks_passed": pass_hits,
        "checks_failed": error_hits,
        "completed": completed,
    }


def score_trajectory_contrast(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    """Compute a ground-truth-free behavioral contrast score in [-1.0, 1.0]."""
    contrasts: list[str] = []
    delta = 0.0
    hard_regression = False

    b_exit = int(baseline.get("exit_code", 0))
    c_exit = int(candidate.get("exit_code", 0))
    if b_exit != c_exit:
        contrasts.append(f"exit_code: {b_exit} -> {c_exit}")
    if b_exit != 0 and c_exit == 0:
        delta += 0.45
    elif b_exit == 0 and c_exit != 0:
        delta -= 0.55
        hard_regression = True

    b_err = int(baseline.get("tool_errors", 0))
    c_err = int(candidate.get("tool_errors", 0))
    if b_err != c_err:
        contrasts.append(f"tool_errors: {b_err} -> {c_err}")
        delta += max(-0.30, min(0.30, 0.12 * (b_err - c_err)))

    b_cfail = int(baseline.get("checks_failed", 0))
    c_cfail = int(candidate.get("checks_failed", 0))
    if b_cfail != c_cfail:
        contrasts.append(f"checks_failed: {b_cfail} -> {c_cfail}")
        if c_cfail > b_cfail:
            hard_regression = True
        delta += max(-0.30, min(0.30, 0.12 * (b_cfail - c_cfail)))

    b_cpass = int(baseline.get("checks_passed", 0))
    c_cpass = int(candidate.get("checks_passed", 0))
    if b_cpass != c_cpass:
        contrasts.append(f"checks_passed: {b_cpass} -> {c_cpass}")
        delta += max(-0.20, min(0.20, 0.08 * (c_cpass - b_cpass)))

    b_ret = int(baseline.get("retries", 0))
    c_ret = int(candidate.get("retries", 0))
    if b_ret != c_ret:
        contrasts.append(f"retries: {b_ret} -> {c_ret}")
        delta += max(-0.15, min(0.15, 0.05 * (b_ret - c_ret)))

    b_steps = int(baseline.get("steps", 0))
    c_steps = int(candidate.get("steps", 0))
    if b_steps > 0 and c_steps > 0 and b_steps != c_steps:
        contrasts.append(f"steps: {b_steps} -> {c_steps}")
        ratio = (b_steps - c_steps) / max(1, b_steps)
        delta += max(-0.10, min(0.10, 0.10 * ratio))

    b_comp = bool(baseline.get("completed", True))
    c_comp = bool(candidate.get("completed", True))
    if b_comp != c_comp:
        contrasts.append(f"completed: {b_comp} -> {c_comp}")
        delta += 0.25 if c_comp and not b_comp else -0.35
        if b_comp and not c_comp:
            hard_regression = True

    score = round(max(-1.0, min(1.0, delta)), 4)
    if hard_regression or score < 0.0:
        verdict = "regressed"
    elif score > 0.0:
        verdict = "improved"
    else:
        verdict = "neutral"

    return {
        "contrast_score": score,
        "behavioral_contrasts": contrasts,
        "hard_regression": hard_regression,
        "verdict": verdict,
    }


def _run_probe_command(cmd: str, manifest_snapshot: dict[str, Any], timeout_sec: int) -> dict[str, Any]:
    """Execute a probe command with `SKB_HARNESS_FILE` pointing to a temp manifest."""
    fd, tmp_name = tempfile.mkstemp(prefix="skb_harness_", suffix=".json")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(manifest_snapshot, handle, indent=2, ensure_ascii=False)
        env = dict(os.environ)
        env["SKB_HARNESS_FILE"] = str(tmp_path)
        proc = subprocess.run(
            shlex.split(cmd),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            env=env,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        metrics = analyze_trajectory(combined)
        # Preserve actual process exit code as authoritative
        metrics["exit_code"] = int(proc.returncode)
        if proc.returncode != 0:
            metrics["completed"] = False
        return metrics
    finally:
        tmp_path.unlink(missing_ok=True)


def _apply_patch_to_manifest(manifest: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    patched = copy.deepcopy(manifest)
    _upsert_entry_in_manifest(
        patched,
        component=str(patch.get("component", "system_prompt")),
        title=str(patch.get("title", "Candidate Rule")),
        content=str(patch.get("content", "")),
        scope=str(patch.get("scope", "global")),
        origin=str(patch.get("origin", "probe")),
        evidence_ids=patch.get("evidence_ids") if isinstance(patch.get("evidence_ids"), list) else None,
        status="active",
    )
    retire_id = patch.get("retire_id")
    if retire_id:
        for comp in HARNESS_COMPONENTS:
            for entry in patched["components"][comp]:
                if entry.get("id") == str(retire_id):
                    entry["status"] = "retired"
    patched["fingerprint"] = harness_fingerprint(patched)
    return patched


def probe_harness_candidate(
    vault_dir: Path,
    proposal_id: str,
    *,
    baseline_trace: Path | None = None,
    candidate_trace: Path | None = None,
    baseline_cmd: str | None = None,
    candidate_cmd: str | None = None,
    timeout_sec: int = 60,
) -> dict[str, Any]:
    """Probe a proposed harness edit against baseline via trace files or live commands."""
    store = _load_probes(vault_dir)
    target_prop: dict[str, Any] | None = None
    for prop in store["proposals"]:
        if prop.get("id") == proposal_id:
            target_prop = prop
            break
    if target_prop is None:
        raise ValueError(f"Proposal '{proposal_id}' not found in harness_probes.json.")

    if baseline_trace is not None and candidate_trace is not None:
        b_text = Path(baseline_trace).read_text(encoding="utf-8", errors="ignore")
        c_text = Path(candidate_trace).read_text(encoding="utf-8", errors="ignore")
        b_metrics = analyze_trajectory(b_text)
        c_metrics = analyze_trajectory(c_text)
        probe_mode = "trace_files"
    elif baseline_cmd and candidate_cmd:
        base_manifest = load_harness(vault_dir)
        cand_manifest = _apply_patch_to_manifest(base_manifest, target_prop["patch"])
        b_metrics = _run_probe_command(baseline_cmd, base_manifest, timeout_sec=timeout_sec)
        c_metrics = _run_probe_command(candidate_cmd, cand_manifest, timeout_sec=timeout_sec)
        probe_mode = "commands"
    else:
        raise ValueError("Provide either (baseline_trace & candidate_trace) or (baseline_cmd & candidate_cmd).")

    contrast = score_trajectory_contrast(b_metrics, c_metrics)
    probe_record = {
        "probed_at": _now_iso(),
        "mode": probe_mode,
        "baseline": b_metrics,
        "candidate": c_metrics,
        **contrast,
    }
    target_prop["probe"] = probe_record
    target_prop["status"] = "probed"
    _save_probes(vault_dir, store)
    return {
        "proposal_id": proposal_id,
        "status": "probed",
        "probe": probe_record,
    }


def append_experience(vault_dir: Path, record: dict[str, Any]) -> dict[str, Any]:
    """Append a SHA-256 hash-chained experience entry to `.kb/harness_experience.jsonl`."""
    exp_path = harness_experience_path(vault_dir)
    exp_path.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = "GENESIS"
    if exp_path.is_file():
        lines = [ln for ln in exp_path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        if lines:
            try:
                last = json.loads(lines[-1])
                if isinstance(last, dict) and last.get("entry_hash"):
                    prev_hash = str(last["entry_hash"])
            except ValueError:
                pass

    entry = dict(record)
    entry.setdefault("schema", HARNESS_EXPERIENCE_SCHEMA)
    entry.setdefault("recorded_at", _now_iso())
    entry["prev_hash"] = prev_hash
    entry.pop("entry_hash", None)
    entry["entry_hash"] = hashlib.sha256(_canonical_json(entry).encode("utf-8")).hexdigest()

    with exp_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def verify_experience_chain(vault_dir: Path) -> dict[str, Any]:
    """Verify the SHA-256 hash chain of `<vault>/.kb/harness_experience.jsonl`."""
    exp_path = harness_experience_path(vault_dir)
    if not exp_path.is_file():
        return {"valid": True, "entries": 0, "path": str(exp_path), "errors": []}

    errors: list[str] = []
    expected_prev = "GENESIS"
    count = 0
    for idx, line in enumerate(exp_path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        if not line.strip():
            continue
        count += 1
        try:
            rec = json.loads(line)
        except ValueError as exc:
            errors.append(f"Line {idx}: invalid JSON ({exc})")
            continue
        if not isinstance(rec, dict):
            errors.append(f"Line {idx}: record is not a JSON object")
            continue
        if rec.get("prev_hash") != expected_prev:
            errors.append(f"Line {idx}: prev_hash mismatch (expected {expected_prev}, got {rec.get('prev_hash')})")
        claimed = rec.get("entry_hash")
        check_obj = {k: v for k, v in rec.items() if k != "entry_hash"}
        computed = hashlib.sha256(_canonical_json(check_obj).encode("utf-8")).hexdigest()
        if claimed != computed:
            errors.append(f"Line {idx}: entry_hash mismatch (tampered record)")
        expected_prev = str(claimed or "")

    return {"valid": len(errors) == 0, "entries": count, "path": str(exp_path), "errors": errors}


def compose_harness(
    vault_dir: Path,
    *,
    proposal_ids: list[str] | None = None,
    min_contrast: float = 0.01,
) -> dict[str, Any]:
    """Monotonically compose improved probed proposals into `<vault>/.kb/harness.json`."""
    store = _load_probes(vault_dir)
    manifest = load_harness(vault_dir)
    id_filter = set(proposal_ids) if proposal_ids else None

    probed = [
        p
        for p in store["proposals"]
        if p.get("status") == "probed"
        and isinstance(p.get("probe"), dict)
        and (id_filter is None or p.get("id") in id_filter)
    ]

    winners_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    rejected: list[dict[str, Any]] = []

    for prop in probed:
        probe = prop["probe"]
        score = float(probe.get("contrast_score", 0.0))
        hard_reg = bool(probe.get("hard_regression", False))
        verdict = str(probe.get("verdict", "neutral"))
        if verdict == "improved" and not hard_reg and score >= min_contrast:
            patch = prop["patch"]
            key = (
                str(patch.get("component", "")),
                str(patch.get("scope", "global")),
                str(patch.get("title", "")).strip().lower(),
            )
            incumbent = winners_by_key.get(key)
            if incumbent is None or score > float(incumbent["probe"].get("contrast_score", 0.0)):
                if incumbent is not None:
                    rejected.append(incumbent)
                winners_by_key[key] = prop
            else:
                rejected.append(prop)
        else:
            rejected.append(prop)

    adopted_records: list[dict[str, Any]] = []
    rejected_records: list[dict[str, Any]] = []

    for prop in winners_by_key.values():
        patch = prop["patch"]
        probe = prop["probe"]
        entry, _ = _upsert_entry_in_manifest(
            manifest,
            component=str(patch["component"]),
            title=str(patch["title"]),
            content=str(patch["content"]),
            scope=str(patch.get("scope", "global")),
            origin=f"compose:{prop['id']}",
            evidence_ids=[str(prop["id"])],
            status="active",
        )
        prop["status"] = "adopted"
        exp = append_experience(
            vault_dir,
            {
                "id": f"exp-{prop['id']}",
                "proposal_id": prop["id"],
                "entry_id": entry["id"],
                "symptom": prop.get("symptom", ""),
                "component": patch["component"],
                "scope": patch.get("scope", "global"),
                "title": patch["title"],
                "patch_summary": patch["content"],
                "contrast_score": probe.get("contrast_score", 0.0),
                "behavioral_contrasts": probe.get("behavioral_contrasts", []),
                "verdict": "adopted",
            },
        )
        adopted_records.append(exp)

    for prop in rejected:
        patch = prop["patch"]
        probe = prop["probe"]
        prop["status"] = "rejected"
        exp = append_experience(
            vault_dir,
            {
                "id": f"exp-{prop['id']}",
                "proposal_id": prop["id"],
                "symptom": prop.get("symptom", ""),
                "component": patch.get("component", ""),
                "scope": patch.get("scope", "global"),
                "title": patch.get("title", ""),
                "patch_summary": patch.get("content", ""),
                "contrast_score": probe.get("contrast_score", 0.0),
                "behavioral_contrasts": probe.get("behavioral_contrasts", []),
                "verdict": "rejected",
            },
        )
        rejected_records.append(exp)

    manifest_path = save_harness(vault_dir, manifest)
    _save_probes(vault_dir, store)
    return {
        "manifest_path": str(manifest_path),
        "fingerprint": harness_fingerprint(manifest),
        "adopted_count": len(adopted_records),
        "rejected_count": len(rejected_records),
        "adopted": adopted_records,
        "rejected": rejected_records,
    }


def recall_experiences(
    vault_dir: Path,
    query: str,
    *,
    component: str | None = None,
    adopted_only: bool = False,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Retrieve matching lessons from `<vault>/.kb/harness_experience.jsonl`."""
    exp_path = harness_experience_path(vault_dir)
    if not exp_path.is_file():
        return []
    q_tokens = _tokenize(query)
    scored: list[tuple[float, dict[str, Any]]] = []
    for line in exp_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        if component and rec.get("component") != component:
            continue
        if adopted_only and rec.get("verdict") != "adopted":
            continue
        doc_text = (
            f"{rec.get('symptom', '')} {rec.get('title', '')} {rec.get('patch_summary', '')} {rec.get('component', '')}"
        )
        d_tokens = _tokenize(doc_text)
        overlap = len(q_tokens & d_tokens) / max(1, len(q_tokens)) if q_tokens else 0.0
        if q_tokens and overlap == 0.0:
            continue
        adopt_bonus = 0.25 if rec.get("verdict") == "adopted" else 0.0
        contrast_bonus = max(0.0, float(rec.get("contrast_score", 0.0))) * 0.5
        score = overlap + adopt_bonus + contrast_bonus
        scored.append((score, rec))
    scored.sort(key=lambda item: (-item[0], str(item[1].get("recorded_at", ""))), reverse=False)
    return [item[1] for item in scored[: max(1, limit)]]


def export_harness_context(
    vault_dir: Path,
    *,
    scope: str | None = None,
    max_chars: int = 4000,
    include_experiences: int = 5,
) -> dict[str, Any]:
    """Render a compact, character-bounded Markdown harness context block."""
    manifest = load_harness(vault_dir)
    active_by_comp: dict[str, list[dict[str, Any]]] = {}
    active_count = 0
    retired_count = 0

    for comp in HARNESS_COMPONENTS:
        items: list[dict[str, Any]] = []
        for entry in manifest["components"][comp]:
            if entry.get("status") == "retired":
                retired_count += 1
                continue
            if entry.get("status") != "active":
                continue
            if scope and entry.get("scope") not in ("global", scope):
                continue
            items.append(entry)
            active_count += 1
        if items:
            active_by_comp[comp] = items

    experiences = recall_experiences(vault_dir, "", adopted_only=True, limit=include_experiences)

    lines: list[str] = [
        f"## Active Agent Harness (`{manifest['fingerprint']}`, active={active_count}, retired={retired_count})"
    ]
    for comp, items in active_by_comp.items():
        lines.append(f"### {comp}")
        for it in items:
            lines.append(f"- **{it['title']}** (`{it['id']}`, scope=`{it['scope']}`): {it['content']}")

    if experiences:
        lines.append("### Proven Contrastive Lessons")
        for exp in experiences:
            lines.append(
                f"- [{exp.get('component')}] {exp.get('title')} (contrast=+{float(exp.get('contrast_score', 0.0)):.2f}): "
                f"{exp.get('patch_summary', '')}"
            )

    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[: max(0, max_chars - 3)].rstrip() + "..."

    return {
        "fingerprint": manifest["fingerprint"],
        "active_count": active_count,
        "retired_count": retired_count,
        "experience_count": len(experiences),
        "text": text,
    }


def register_harness_subparser(sub: argparse._SubParsersAction[Any], show_all_aliases: bool = False) -> None:
    """Register the `skb harness` subcommand group."""
    p_har = (
        sub.add_parser(
            "harness",
            help="Recursive agent harnessing: 8-component manifest, Propose-Probe-Compose & experience library",
        )
        if show_all_aliases
        else sub.add_parser("harness")
    )
    h_sub = p_har.add_subparsers(
        dest="harness_cmd",
        metavar="{init,show,add,retire,propose,probe,compose,recall,verify,context}",
    )

    p_init = h_sub.add_parser("init", help="Initialize .kb/harness.json and discover existing rules")
    p_init.add_argument("--repo", default=None, help="Optional repo directory to scan AGENTS.md")
    p_init.add_argument("--json", action="store_true", help="Emit JSON output")

    p_show = h_sub.add_parser("show", help="Show entries in .kb/harness.json")
    p_show.add_argument("--component", choices=HARNESS_COMPONENTS, default=None, help="Filter by component")
    p_show.add_argument("--status", choices=HARNESS_STATUSES, default="active", help="Filter by status")
    p_show.add_argument("--json", action="store_true", help="Emit JSON output")

    p_add = h_sub.add_parser("add", help="Add or update a harness entry")
    p_add.add_argument("--component", required=True, choices=HARNESS_COMPONENTS, help="Target harness component")
    p_add.add_argument("--title", required=True, help="Short entry title")
    p_add.add_argument("--content", required=True, help="Rule/instruction text")
    p_add.add_argument("--scope", default="global", help="Scope tag (default: global)")
    p_add.add_argument("--json", action="store_true", help="Emit JSON output")

    p_ret = h_sub.add_parser("retire", help="Retire an existing harness entry by ID")
    p_ret.add_argument("entry_id", help="Harness entry ID (e.g. h-guar-1234abcd)")
    p_ret.add_argument("--reason", default="superseded", help="Reason for retirement")
    p_ret.add_argument("--json", action="store_true", help="Emit JSON output")

    p_prop = h_sub.add_parser("propose", help="Propose candidate harness edits for an observed symptom")
    p_prop.add_argument("--symptom", required=True, help="Failure symptom or bottleneck description")
    p_prop.add_argument("--component", choices=HARNESS_COMPONENTS, default=None, help="Target component override")
    p_prop.add_argument("--scope", default="global", help="Target scope (default: global)")
    p_prop.add_argument("-k", type=int, default=2, help="Number of candidate proposals (default: 2)")
    p_prop.add_argument("--use-llm", action="store_true", help="Optionally query local LLM endpoint")
    p_prop.add_argument("--json", action="store_true", help="Emit JSON output")

    p_probe = h_sub.add_parser("probe", help="Probe a proposal against baseline via traces or live commands")
    p_probe.add_argument("proposal_id", help="Proposal ID to probe")
    p_probe.add_argument("--baseline-trace", default=None, help="Path to baseline trace JSON or log")
    p_probe.add_argument("--candidate-trace", default=None, help="Path to candidate trace JSON or log")
    p_probe.add_argument("--baseline-cmd", default=None, help="Baseline command to run with SKB_HARNESS_FILE")
    p_probe.add_argument("--candidate-cmd", default=None, help="Candidate command to run with SKB_HARNESS_FILE")
    p_probe.add_argument("--timeout", type=int, default=60, help="Command timeout in seconds (default: 60)")
    p_probe.add_argument("--json", action="store_true", help="Emit JSON output")

    p_comp = h_sub.add_parser("compose", help="Monotonically adopt improved probed proposals into harness.json")
    p_comp.add_argument("--proposal-id", action="append", default=None, help="Filter specific proposal ID (repeatable)")
    p_comp.add_argument("--min-contrast", type=float, default=0.01, help="Minimum contrast score to adopt")
    p_comp.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rec = h_sub.add_parser("recall", help="Search the SHA-256 contrastive experience library")
    p_rec.add_argument("query", nargs="+", help="Symptom or topic query")
    p_rec.add_argument("--component", choices=HARNESS_COMPONENTS, default=None, help="Filter by component")
    p_rec.add_argument("--adopted-only", action="store_true", help="Only return adopted lessons")
    p_rec.add_argument("-n", "--limit", type=int, default=5, help="Maximum results (default: 5)")
    p_rec.add_argument("--json", action="store_true", help="Emit JSON output")

    p_ver = h_sub.add_parser("verify", help="Verify harness manifest and SHA-256 experience library chain")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")

    p_ctx = h_sub.add_parser("context", help="Export compact agent harness context block")
    p_ctx.add_argument("--scope", default=None, help="Optional scope filter")
    p_ctx.add_argument("--max-chars", type=int, default=4000, help="Max output characters (default: 4000)")
    p_ctx.add_argument("--json", action="store_true", help="Emit JSON output")


def cmd_harness(args: argparse.Namespace) -> None:
    """Execute `skb harness` subcommands."""
    vault_dir = resolve_vault_dir(getattr(args, "vault", None), must_exist=True)
    subcmd = getattr(args, "harness_cmd", None) or "show"
    as_json = bool(getattr(args, "json", False))

    if subcmd == "init":
        repo_arg = getattr(args, "repo", None)
        rep = init_harness(vault_dir, repo_dir=Path(repo_arg) if repo_arg else None)
        if as_json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            print(
                f"[skb harness init] active={rep['total_active']} discovered={rep['discovered']} "
                f"fingerprint={rep['fingerprint']}"
            )
        return

    if subcmd == "add":
        rep = add_harness_entry(
            vault_dir,
            component=args.component,
            title=args.title,
            content=args.content,
            scope=getattr(args, "scope", "global"),
        )
        if as_json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            e = rep["entry"]
            print(f"[skb harness add] {e['id']} ({e['component']}) v{e['version']} -> {rep['fingerprint']}")
        return

    if subcmd == "retire":
        ret = retire_harness_entry(vault_dir, args.entry_id, reason=getattr(args, "reason", "superseded"))
        if ret is None:
            print(f"[skb harness] Entry '{args.entry_id}' not found.", file=sys.stderr)
            sys.exit(1)
        if as_json:
            print(json.dumps(ret, indent=2, ensure_ascii=False))
        else:
            print(f"[skb harness retire] {ret['entry']['id']} -> retired ({ret['entry']['retired_reason']})")
        return

    if subcmd == "propose":
        rep = propose_harness_candidates(
            vault_dir,
            symptom=args.symptom,
            component=getattr(args, "component", None),
            scope=getattr(args, "scope", "global"),
            k=int(getattr(args, "k", 2)),
            use_llm=bool(getattr(args, "use_llm", False)),
        )
        if as_json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            print(f"[skb harness propose] component={rep['component']} count={rep['count']}")
            for p in rep["proposals"]:
                print(f"  - {p['id']} [{p['track']}] {p['patch']['title']}")
        return

    if subcmd == "probe":
        bt = getattr(args, "baseline_trace", None)
        ct = getattr(args, "candidate_trace", None)
        try:
            rep = probe_harness_candidate(
                vault_dir,
                args.proposal_id,
                baseline_trace=Path(bt) if bt else None,
                candidate_trace=Path(ct) if ct else None,
                baseline_cmd=getattr(args, "baseline_cmd", None),
                candidate_cmd=getattr(args, "candidate_cmd", None),
                timeout_sec=int(getattr(args, "timeout", 60)),
            )
        except ValueError as exc:
            print(f"[skb harness probe] {exc}", file=sys.stderr)
            sys.exit(1)
        if as_json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            pr = rep["probe"]
            print(
                f"[skb harness probe] {rep['proposal_id']} verdict={pr['verdict']} "
                f"contrast={pr['contrast_score']:+.4f} contrasts={pr['behavioral_contrasts']}"
            )
        return

    if subcmd == "compose":
        rep = compose_harness(
            vault_dir,
            proposal_ids=getattr(args, "proposal_id", None),
            min_contrast=float(getattr(args, "min_contrast", 0.01)),
        )
        if as_json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            print(
                f"[skb harness compose] adopted={rep['adopted_count']} rejected={rep['rejected_count']} "
                f"fingerprint={rep['fingerprint']}"
            )
        return

    if subcmd == "recall":
        query = " ".join(args.query)
        items = recall_experiences(
            vault_dir,
            query,
            component=getattr(args, "component", None),
            adopted_only=bool(getattr(args, "adopted_only", False)),
            limit=int(getattr(args, "limit", 5)),
        )
        if as_json:
            print(json.dumps({"query": query, "count": len(items), "experiences": items}, indent=2, ensure_ascii=False))
        else:
            print(f"=== Harness Experience Recall ({len(items)} matches) ===")
            for it in items:
                print(
                    f"  - [{it.get('verdict')}] {it.get('component')} :: {it.get('title')} "
                    f"(contrast={float(it.get('contrast_score', 0.0)):+.2f})"
                )
        return

    if subcmd == "verify":
        manifest = load_harness(vault_dir)
        chain = verify_experience_chain(vault_dir)
        payload = {
            "valid": chain["valid"],
            "fingerprint": manifest["fingerprint"],
            "experience_chain": chain,
        }
        if as_json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(
                f"[skb harness verify] valid={chain['valid']} entries={chain['entries']} "
                f"fingerprint={manifest['fingerprint']}"
            )
        if not chain["valid"]:
            sys.exit(1)
        return

    if subcmd == "context":
        ctx = export_harness_context(
            vault_dir,
            scope=getattr(args, "scope", None),
            max_chars=int(getattr(args, "max_chars", 4000)),
        )
        if as_json:
            print(json.dumps(ctx, indent=2, ensure_ascii=False))
        else:
            print(ctx["text"])
        return

    # Default: show
    manifest = load_harness(vault_dir)
    comp_filter = getattr(args, "component", None)
    status_filter = getattr(args, "status", "active")
    entries: list[dict[str, Any]] = []
    for comp in HARNESS_COMPONENTS:
        if comp_filter and comp != comp_filter:
            continue
        for e in manifest["components"][comp]:
            if status_filter and e.get("status") != status_filter:
                continue
            entries.append(e)

    if as_json:
        print(
            json.dumps(
                {
                    "schema": manifest["schema"],
                    "fingerprint": manifest["fingerprint"],
                    "count": len(entries),
                    "entries": entries,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"=== Agent Harness ({len(entries)} {status_filter} entries, fingerprint={manifest['fingerprint']}) ===")
        for e in entries:
            print(f"  [{e['component']:13s}] {e['id']} :: {e['title']} (v{e.get('version', 1)}, scope={e['scope']})")
