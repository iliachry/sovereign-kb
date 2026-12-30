"""Tests for 3-tier Markdown context budgets (`GWI-MD-B01`) and RSI cooldown freshness."""

from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path

import pytest

from sovereign_kb import cli, gwi
from sovereign_kb.cli import verify as verify_mod
from sovereign_kb.rsi import append_rsi_ledger, is_rsi_ledger_fresh


def _make_minimal_vault(tmp_path: Path) -> Path:
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "00-identity").mkdir()
    (vault / "01-now").mkdir()
    (vault / "03-life-domains").mkdir()

    (vault / "INDEX.md").write_text(
        "---\ntitle: Index\ntype: moc\nupdated: 2026-12-30\ntags: [index]\n---\n\n"
        "- [[00-identity/README-me]]\n- [[01-now/now]]\n- [[03-life-domains/deep-dossier]]\n",
        encoding="utf-8",
    )
    (vault / "00-identity" / "README-me.md").write_text(
        "---\ntitle: Me\ntype: identity\nupdated: 2026-12-30\ntags: [id]\n---\n\nCore identity overview.\n",
        encoding="utf-8",
    )
    (vault / "01-now" / "now.md").write_text(
        "---\ntitle: Now\ntype: now\nupdated: 2026-12-30\ntags: [now]\n---\n\nCurrent priorities.\n",
        encoding="utf-8",
    )
    (vault / "AGENTS.md").write_text("# AGENTS.md\nConcise rules.\n", encoding="utf-8")
    # Tier C deep domain dossier > 65 KB and > 1,200 lines must ALWAYS be allowed.
    deep_body = "\n".join(
        f"- Detailed architectural evidence line {i}: verified subsystem behavior." for i in range(1250)
    )
    (vault / "03-life-domains" / "deep-dossier.md").write_text(
        f"---\ntitle: Deep Dossier\ntype: domain\nupdated: 2026-12-30\ntags: [domain]\n---\n\n{deep_body}\n",
        encoding="utf-8",
    )
    (vault / "README.md").write_text(
        "# Vault README\n\nOverview linking to [INDEX.md](INDEX.md) and [AGENTS.md](AGENTS.md).\n" * 3,
        encoding="utf-8",
    )
    return vault


def test_context_budgets_tier_a_b_c_and_symlink_dedup(tmp_path: Path) -> None:
    vault = _make_minimal_vault(tmp_path)
    # Symlinked CLAUDE.md -> AGENTS.md should deduplicate and pass when <= 23,000 B
    (vault / "CLAUDE.md").symlink_to(vault / "AGENTS.md")
    assert verify_mod.check_markdown_context_budgets(vault, is_kb_vault=True) == []

    # Oversized AGENTS.md > 23,000 B triggers exactly 1 violation (deduped across CLAUDE.md symlink)
    (vault / "AGENTS.md").write_text("x" * 23_100, encoding="utf-8")
    issues = verify_mod.check_markdown_context_budgets(vault, is_kb_vault=True)
    assert len(issues) == 1
    assert issues[0]["gate"] == "Gate 5 (Prompt Context Budget)"
    assert issues[0]["file"] == "AGENTS.md"

    # Restore AGENTS.md and push INDEX.md over 780 lines (Tier B violation) while Tier C stays > 65 KB
    (vault / "AGENTS.md").write_text("# AGENTS.md\nShort.\n", encoding="utf-8")
    long_idx = "\n".join(f"- [[00-identity/README-me]] entry {i}" for i in range(800))
    (vault / "INDEX.md").write_text(
        f"---\ntitle: Index\ntype: moc\nupdated: 2026-12-30\ntags: [index]\n---\n\n{long_idx}\n",
        encoding="utf-8",
    )
    issues = verify_mod.check_markdown_context_budgets(vault, is_kb_vault=True)
    assert len(issues) == 1
    assert issues[0]["gate"] == "Gate 5 (Single-Read Entrypoint Budget)"
    assert issues[0]["file"] == "INDEX.md"


def test_verify_skill_size_enforcement_distinguishes_plugin_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = tmp_path / "home"
    plugin_skill = fake_home / ".gemini" / "config" / "plugins" / "ext-plugin" / "skills" / "big-skill" / "SKILL.md"
    plugin_skill.parent.mkdir(parents=True)
    plugin_skill.write_text("---\nname: big-skill\n---\n" + ("word " * 10_000), encoding="utf-8")

    # Vault name == "me-kb" enables ~/.gemini/config/plugins scanning
    vault = tmp_path / "me-kb"
    vault.mkdir()
    (vault / "00-identity").mkdir()
    (vault / "01-now").mkdir()
    (vault / "INDEX.md").write_text(
        "---\ntitle: Index\ntype: moc\nupdated: 2026-12-30\ntags: [index]\n---\n\n[[00-identity/README-me]]\n",
        encoding="utf-8",
    )
    (vault / "00-identity" / "README-me.md").write_text(
        "---\ntitle: Me\ntype: identity\nupdated: 2026-12-30\ntags: [id]\n---\n\nIdentity.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(Path, "home", lambda: fake_home)
    monkeypatch.setattr(verify_mod.install_check, "verify_gate", lambda: ({"status": "PASS"}, [], []))

    cli.cmd_sync(argparse.Namespace(vault=str(vault), force=True, no_embed=True, quiet=True))
    cli.cmd_verify(argparse.Namespace(vault=str(vault), json=True, allow_lexical_only=True, heal=False))
    rep = json.loads(capsys.readouterr().out)
    assert rep["status"] == "PASS"
    assert any(w["gate"] == "Gate 6 (Plugin Skill Size Advisory)" for w in rep["warnings"])

    # Now add a local vault SKILL.md > 45,000 B: must FAIL Gate 6
    local_skill = vault / "skills" / "local-big" / "SKILL.md"
    local_skill.parent.mkdir(parents=True)
    local_skill.write_text("---\nname: local-big\n---\n" + ("word " * 10_000), encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        cli.cmd_verify(argparse.Namespace(vault=str(vault), json=True, allow_lexical_only=True, heal=False))
    assert exc.value.code == 1
    rep_fail = json.loads(capsys.readouterr().out)
    assert any(v["gate"] == "Gate 6 (Skill Single-Read Budget)" for v in rep_fail["violations"])


def test_gwi_agents_prompt_budget_veto_across_app_and_kb_profiles(tmp_path: Path) -> None:
    vault = _make_minimal_vault(tmp_path)
    cli.cmd_sync(argparse.Namespace(vault=str(vault), force=True, no_embed=True, quiet=True))

    # Passing AGENTS.md <= 23,000 B
    rep_kb_ok = gwi.evaluate_kb_profile(vault)
    lenses_ok = gwi.evaluate_craft_lenses(vault, rep_kb_ok, strict_lenses=True)
    lenses_ok_map = {ln["id"]: ln for ln in lenses_ok.get("lenses", [])}
    assert any("PASS [pv.agents_prompt_budget]" in f for f in lenses_ok_map["principal-verification"]["probe_findings"])
    assert not any(b["id"] == "GWI-KB-S06" for b in rep_kb_ok["blockers"])

    # Oversized AGENTS.md > 23,000 B -> VETO on both kb and app profiles
    (vault / "AGENTS.md").write_text("# AGENTS\n" + ("rule line\n" * 3000), encoding="utf-8")
    cli.cmd_sync(argparse.Namespace(vault=str(vault), force=True, no_embed=True, quiet=True))

    rep_kb_bad = gwi.evaluate_kb_profile(vault)
    lenses_bad = gwi.evaluate_craft_lenses(vault, rep_kb_bad, strict_lenses=True)
    lenses_bad_map = {ln["id"]: ln for ln in lenses_bad.get("lenses", [])}
    assert any(
        "VETO [pv.agents_prompt_budget]" in f for f in lenses_bad_map["principal-verification"]["probe_findings"]
    )
    assert any(b["id"] == "GWI-KB-S06" for b in rep_kb_bad["blockers"])

    app_dir = tmp_path / "sample_app"
    app_dir.mkdir()
    (app_dir / "README.md").write_text("# Sample App\n\nMinimal README for GWI test.\n" * 5, encoding="utf-8")
    (app_dir / "AGENTS.md").write_text("x" * 23_500, encoding="utf-8")
    rep_app_bad = gwi.evaluate_app_profile(app_dir)
    app_lenses = gwi.evaluate_craft_lenses(app_dir, rep_app_bad, strict_lenses=True)
    app_lenses_map = {ln["id"]: ln for ln in app_lenses.get("lenses", [])}
    assert any(
        "VETO [pv.agents_prompt_budget]" in f for f in app_lenses_map["principal-verification"]["probe_findings"]
    )


def test_is_rsi_ledger_fresh(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    assert is_rsi_ledger_fresh(vault) is False

    entry = append_rsi_ledger(vault, {"objective_j": 0.99})
    ts = datetime.datetime.fromisoformat(entry["timestamp"]).timestamp()
    assert is_rsi_ledger_fresh(vault, max_age_s=900.0, now_ts=ts + 120.0) is True
    assert is_rsi_ledger_fresh(vault, max_age_s=900.0, now_ts=ts + 950.0) is False
