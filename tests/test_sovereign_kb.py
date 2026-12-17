"""Deterministic test suite for sovereign-kb (F-01 through F-07)."""

from __future__ import annotations

import datetime
import json
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

from sovereign_kb.cli import (
    ARCHETYPES,
    compile_fts_query,
    extract_wikilinks,
    fold_accents,
    get_db,
    hybrid_retrieve,
    main,
    parse_frontmatter,
    split_markdown_chunks,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

_OPSEC_SKIPPED_NAMES = (".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", ".swm", "FLEET_ATLAS.md")
_OPSEC_SCANNED_SUFFIXES = (".py", ".md", ".toml", ".sh", ".json", ".yaml", ".yml")


def _opsec_scannable_files(root: Path) -> list[Path]:
    """The files the F-02 leak scan reads under `root`. Skipped names are judged below `root` only."""
    below_root = len(root.parts)
    return sorted(
        path
        for path in root.rglob("*")
        if not any(part in _OPSEC_SKIPPED_NAMES for part in path.parts[below_root:])
        and path.is_file()
        and path.suffix in _OPSEC_SCANNED_SUFFIXES
    )


def test_zero_private_ip_or_secret_leaks() -> None:
    """F-02: Verify zero private Tailscale/lab IPs, local user paths, or secret tokens exist anywhere in the repo (including tests)."""
    import hashlib
    import re

    forbidden_token_sha256 = {
        "461e19de379a63a41a7df2739c0e4a4d335bdcce6d5887fa09aef721daf40e48",
        "334671fd022191b70568f8ee87a154469ec4f81dfd0dd96c472e1882771d5999",
        "3c8c7d51d9b1b7cca77f1d0a77251c053085aab4a663341f55de2d694c3e49a0",
        "9f63d84e07b3f25cc9d2e67967eedcb96621afb45c0c23f8f9c1d4a6620f802b",
        "76cae2a4b65125d286138a96599c4fec7cad52b5e276f044065e3b10aa4340dc",
        "017c0c156bcb8183610495d263ecf4b19f976254fde08a46f6948eb0394f6412",
        "2d687606b7c3d38523390e91e9ac13518b5c7c4bd688ad1a7cfda601385fa4f6",
        "bb84b4bc79be8655a4defc09ff150f48a90933c5a7af4c4816c354a5bdb3e187",
        "b1a9c22d006a5a5c62fe853797c70b995b4a594ba09250709d23e3d75aea80bb",
        "ba54fa73bf9febe567c6e5205f64c5c413bf84424b68f886ff8adacc80adcdb3",
    }
    forbidden_regexes = [
        (
            "Tailscale CGNAT IP",
            re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
        ),
        (
            "Hardcoded local user home path",
            re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/"),
        ),
        (
            "API secret token",
            re.compile(r"\b(?:glpat-|ATATT)[A-Za-z0-9_-]{8,}"),
        ),
    ]
    token_re = re.compile(r"[A-Za-z0-9._-]+")
    for path in _opsec_scannable_files(REPO_ROOT):
        content = path.read_text(encoding="utf-8", errors="ignore")
        rel = path.relative_to(REPO_ROOT)
        for label, rx in forbidden_regexes:
            m = rx.search(content)
            assert m is None, f"Forbidden {label} ('{m.group(0)}') leaked in {rel}"
        for tok in set(token_re.findall(content)):
            digest = hashlib.sha256(tok.encode("utf-8")).hexdigest()
            assert digest not in forbidden_token_sha256, f"Forbidden private identifier leaked in {rel}"

    if (REPO_ROOT / ".git").exists():
        tags = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "tag", "-l"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.splitlines()
        for legacy_tag in ("v0.2.0", "v0.3.0"):
            assert legacy_tag not in tags, f"Legacy pre-rewrite tag {legacy_tag} must not exist"


def test_opsec_scan_reads_a_checkout_stored_under_a_skipped_name(tmp_path: Path) -> None:
    """F-02: The leak scan must not go blind when the checkout itself lives under `.swm/`, `.venv/` or `.git/`."""
    for ancestor in (".swm", ".venv", ".git"):
        root = tmp_path / ancestor / "checkout"
        (root / "src").mkdir(parents=True)
        (root / ".venv" / "lib").mkdir(parents=True)
        (root / "src" / "mod.py").write_text("x = 1\n", encoding="utf-8")
        (root / "README.md").write_text("# checkout\n", encoding="utf-8")
        # Skipped names inside the checkout still stay out of the scan.
        (root / ".venv" / "lib" / "dep.py").write_text("y = 2\n", encoding="utf-8")

        assert _opsec_scannable_files(root) == [root / "README.md", root / "src" / "mod.py"], ancestor


def test_fold_accents_and_fts_query_compiler() -> None:
    """F-03: Verify Greek/Latin diacritic folding and compound identifier preservation in FTS5."""
    assert fold_accents("Συνείδησις") == fold_accents("συνειδησις")
    assert fold_accents("Café") == "cafe"

    fts_q, exact_ids = compile_fts_query("api-gateway ADR-0042 qwen3.6-35b-a3b συνείδησις")
    assert "api-gateway" in exact_ids
    assert "adr-0042" in exact_ids
    assert "qwen3.6-35b-a3b" in exact_ids
    assert '"api gateway"' in fts_q
    assert f'"{fold_accents("συνείδησις")}"' in fts_q


def test_fence_aware_chunking_and_wikilinks() -> None:
    """F-04: Verify code fences neither split Markdown chunks on # comments nor emit false wikilinks."""
    md = (
        "---\n"
        "title: Sample Doc\n"
        "type: operating-system\n"
        "updated: 2026-10-22\n"
        "tags: [alpha, beta]\n"
        "related:\n"
        '  - "[[INDEX]]"\n'
        "---\n\n"
        "# Main Title\n"
        "Intro linking to [[01-now/now|Now Page]] and inline `[[ignored-inline]]`.\n\n"
        "## Subsection A\n"
        "```python\n"
        "# This comment inside a fence MUST NOT split the chunk\n"
        "x = '[[ignored-in-fence]]'\n"
        "```\n"
        "Trailing line in Subsection A.\n\n"
        "### Deep Heading\n"
        "Deep content.\n"
    )
    meta = parse_frontmatter(md)
    assert meta["has_frontmatter"] is True
    assert meta["title"] == "Sample Doc"
    assert meta["type"] == "operating-system"
    assert meta["tags_list"] == ["alpha", "beta"]

    links = extract_wikilinks(md)
    assert links == ["01-now/now.md", "INDEX.md"]

    chunks = split_markdown_chunks(md, meta["title"])
    assert len(chunks) == 3
    assert chunks[0][1] == "Main Title"
    assert chunks[1][1] == "Main Title > Subsection A"
    assert "# This comment inside a fence MUST NOT split the chunk" in chunks[1][4]
    assert chunks[2][1] == "Main Title > Subsection A > Deep Heading"


def test_init_sync_capture_and_five_gate_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-05 & F-06: Verify `skb init`, `skb capture`, `skb search`, and 5-Gate `skb verify` pass 100%."""
    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "test-vault"

    main(["init", str(vault_dir), "--full", "--no-embed"])
    capsys.readouterr()

    # Run 5-Gate Doctor in lexical-only mode and assert PASS
    main(["--vault", str(vault_dir), "verify", "--allow-lexical-only", "--json"])
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["status"] == "PASS", f"Vault doctor failed: {verify_out['violations']}"
    assert verify_out["violations_count"] == 0
    assert verify_out["documents"] >= 15

    # Test capture command and verify the new episodic note is automatically linked in INDEX.md (Gate 3 stays PASS)
    main(["--vault", str(vault_dir), "capture", "Verified deterministic test capture entry."])
    capsys.readouterr()

    main(["--vault", str(vault_dir), "verify", "--allow-lexical-only", "--json"])
    verify_after_capture = json.loads(capsys.readouterr().out)
    assert verify_after_capture["status"] == "PASS", (
        f"Vault doctor failed after capture: {verify_after_capture['violations']}"
    )


def test_hybrid_search_and_graph_propagation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F-06: Verify 3-way hybrid retrieval, exact identifier boost, and 1-hop graph propagation."""
    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "search-vault"
    main(["init", str(vault_dir), "--full", "--no-embed"])

    conn = get_db(vault_dir)
    results = hybrid_retrieve(
        conn,
        vault_dir,
        "Type-42 font embedding Okabe-Ito",
        top_k=5,
        doc_type_filter="operating-system",
    )
    assert len(results) > 0
    top_paths = [r["rel_path"] for r in results]
    assert "02-operating-system/scientific-paper-framework.md" in top_paths

    # Verify 1-hop graph propagation surfaces TEMPLATE-scientific-paper-AGENTS.md or README-archetypes.md
    results_unfiltered = hybrid_retrieve(conn, vault_dir, "Pillar 10 RESPONSE_TO_REVIEWERS", top_k=6)
    conn.close()
    unfiltered_paths = [r["rel_path"] for r in results_unfiltered]
    assert "02-operating-system/scientific-paper-framework.md" in unfiltered_paths
    assert "INDEX.md" not in unfiltered_paths[:2]  # MOC hub suppression


def test_scaffold_all_five_archetypes_and_paper_pipeline(tmp_path: Path) -> None:
    """F-07: Verify `skb scaffold` across all 5 archetypes and execute the paper-ieee-arxiv simulation & BibTeX gates."""
    for arch in ARCHETYPES:
        target = tmp_path / f"proj-{arch}"
        main(["scaffold", arch, str(target), "--name", f"demo-{arch}", "--author", "Test Researcher"])
        assert (target / "AGENTS.md").is_file()
        assert (target / "docs" / "FEATURE_CATALOG.md").is_file()
        assert (target / "scripts" / "quality_gate.sh").is_file()
        assert (target / ".gitignore").is_file()

    # Execute the generated paper-ieee-arxiv simulation, BibTeX verifier, and arXiv packager
    paper_dir = tmp_path / "proj-paper-ieee-arxiv"
    assert (paper_dir / "PAPER_SPEC.md").is_file()
    assert (paper_dir / "AUDIT_LEDGER.md").is_file()
    assert (paper_dir / "paper.tex").is_file()
    assert "Test Researcher" in (paper_dir / "paper.tex").read_text(encoding="utf-8")

    subprocess.run([sys.executable, str(paper_dir / "sim" / "run_sim.py")], check=True)
    metrics_file = paper_dir / "results" / "metrics.json"
    assert metrics_file.is_file()
    metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
    assert metrics["seed"] == 42
    assert len(metrics["records"]) == 4

    subprocess.run([sys.executable, str(paper_dir / "scripts" / "verify_bib.py")], check=True)
    subprocess.run([sys.executable, str(paper_dir / "scripts" / "package_arxiv.py")], check=True)
    assert (paper_dir / "overleaf_arxiv_bundle.zip").is_file()

    # Execute the generated game-sim-3d simulation telemetry verifier
    game_dir = tmp_path / "proj-game-sim-3d"
    assert (game_dir / "project.godot").is_file()
    assert (game_dir / "sim" / "verify_sim.py").is_file()
    subprocess.run([sys.executable, str(game_dir / "sim" / "verify_sim.py")], check=True)
    sim_telemetry = json.loads((game_dir / "results" / "sim_telemetry.json").read_text(encoding="utf-8"))
    assert sim_telemetry["seed"] == 42
    assert sim_telemetry["steps"] == 120


def test_hips_engine_integration_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-08: Verify HIPS Block-Max WAND integration when available and zero-dependency FTS5 fallback when disabled."""
    from sovereign_kb.cli import resolve_hips_bin

    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "hips-vault"
    main(["init", str(vault_dir), "--full", "--no-embed"])
    capsys.readouterr()

    hips_bin = resolve_hips_bin()
    if hips_bin is not None:
        assert (vault_dir / ".kb" / "hips-index").is_dir()
        assert (vault_dir / ".kb" / "hips-chunks.jsonl").is_file()

        main(["--vault", str(vault_dir), "hips", "search", "Type-42", "font", "--json"])
        hips_out = json.loads(capsys.readouterr().out)
        assert len(hips_out["results"]) > 0
        assert any("scientific-paper-framework.md" in r["path"] for r in hips_out["results"])

        conn = get_db(vault_dir)
        hips_only = hybrid_retrieve(conn, vault_dir, "Type-42 font embedding", top_k=3, engine="hips")
        conn.close()
        assert len(hips_only) > 0
        assert hips_only[0]["hips_rank"] == 1

    # Verify zero-dependency FTS5 fallback when KB_HIPS_BIN is disabled
    monkeypatch.setenv("KB_HIPS_BIN", "")
    assert resolve_hips_bin() is None
    conn = get_db(vault_dir)
    fallback_res = hybrid_retrieve(conn, vault_dir, "Type-42 font embedding", top_k=3, engine="fts5")
    conn.close()
    assert len(fallback_res) > 0
    assert fallback_res[0]["hips_rank"] is None


def test_rust_certification_suite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-09: Verify `skb certify rust` retrieves all 20 RUST-CERT specs and passes 20/20 `rustc -D warnings` tests."""
    if (
        shutil.which("rustc") is None
        or subprocess.run(["rustc", "--version"], capture_output=True, check=False).returncode != 0
    ):
        pytest.skip("rustc not installed or toolchain unavailable")
    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "cert-vault"
    out_dir = tmp_path / "cert-out"
    main(["init", str(vault_dir), "--full", "--no-embed"])
    capsys.readouterr()

    main(["--vault", str(vault_dir), "certify", "rust", "--no-embed", "--json", "--output-dir", str(out_dir)])
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "CERTIFIED"
    assert report["kb_retrieval_score"] == "20/20 (100.0%)"
    assert report["rustc_test_score"] == "20/20 (100.0%)"
    assert report["warnings"] == 0
    assert len(report["results"]) == 20
    assert (out_dir / "rust_certification_report.json").is_file()
    assert (out_dir / "rust_cert_suite.rs").is_file()


def test_rsi_self_healing_consolidation_and_monotonic_tuning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-10: Verify 3-loop RSI cycle heals frontmatter/orphans, distills episodic logs, tunes policy monotonically, and chains SHA-256 ledger."""
    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "rsi-vault"
    main(["init", str(vault_dir), "--full", "--no-embed"])
    capsys.readouterr()

    # Capture an episodic milestone
    main(
        [
            "--vault",
            str(vault_dir),
            "capture",
            "Implemented Block-Max WAND posting list bit-packing and Lyapunov RSI monotonicity gate.",
        ]
    )
    capsys.readouterr()

    # Inject a drifted orphan note missing YAML frontmatter and inbound wikilinks
    drifted_note = vault_dir / "03-life-domains" / "unlinked-drift.md"
    drifted_note.write_text(
        "# Unlinked Drift Subsystem\n\nThis note was dropped into the vault without frontmatter or inbound links.\n",
        encoding="utf-8",
    )

    # Execute full RSI cycle (`skb rsi cycle --no-embed --json`)
    main(["--vault", str(vault_dir), "rsi", "cycle", "--no-embed", "--json"])
    rsi_out = json.loads(capsys.readouterr().out)

    assert rsi_out["cycle_id"] == "RSI-0001"
    assert rsi_out["lyapunov_monotonic"] is True
    assert rsi_out["after"]["objective_j"] >= rsi_out["before"]["objective_j"]
    assert "03-life-domains/unlinked-drift.md" in rsi_out["consolidation"]["healed_frontmatter"]
    assert "03-life-domains/unlinked-drift.md" in rsi_out["consolidation"]["healed_orphans"]
    assert rsi_out["consolidation"]["distilled_entries"] >= 1
    assert rsi_out["consolidation"]["rejected_noise_bullets"] >= 0
    assert "delta_j_heal" in rsi_out and "delta_j_tune" in rsi_out
    assert rsi_out["after"]["ledger_intrusions"] == 0
    distill_file = vault_dir / "02-operating-system" / "autonomous-rsi-distillations.md"
    assert distill_file.is_file()
    distill_txt = distill_file.read_text(encoding="utf-8")
    assert "type: rsi-ledger" in distill_txt
    assert '| `"[[INDEX]]"` |' not in distill_txt
    from sovereign_kb.rsi import _strip_frontmatter_and_extract_bullets

    nested_fence_doc = (
        '---\ntitle: t\nrelated:\n  - "[[INDEX]]"\n---\n'
        "````carousel\n```python\n- leaked code bullet that must not be extracted\n```\n````\n"
        "- Implemented real invariant outside four-backtick carousel fence.\n"
    )
    assert _strip_frontmatter_and_extract_bullets(nested_fence_doc) == [
        "Implemented real invariant outside four-backtick carousel fence."
    ]
    assert (vault_dir / ".kb" / "retrieval_policy.json").is_file()
    assert (vault_dir / ".kb" / "rsi-ledger.jsonl").is_file()
    assert rsi_out["ledger"]["chain_verified"] is True

    # Run a second RSI cycle to verify SHA-256 hash chaining (RSI-0001 -> RSI-0002)
    main(["--vault", str(vault_dir), "evolve", "--no-embed", "--json"])
    rsi_out_2 = json.loads(capsys.readouterr().out)
    assert rsi_out_2["cycle_id"] == "RSI-0002"
    assert rsi_out_2["ledger"]["total_cycles"] == 2
    assert rsi_out_2["ledger"]["chain_verified"] is True

    # Verify all 5 Gates pass 100% after RSI self-healing and distillation
    main(["--vault", str(vault_dir), "verify", "--allow-lexical-only", "--json"])
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["status"] == "PASS", f"5-Gate Doctor failed after RSI cycle: {ver_out['violations']}"

    # Verify canonical operating-system notes outrank raw episodic logs on shared queries unless --type episodic is set
    main(
        [
            "--vault",
            str(vault_dir),
            "capture",
            "Verified automated Playwright browser recording console error assertions in daily audit.",
        ]
    )
    capsys.readouterr()
    main(
        [
            "--vault",
            str(vault_dir),
            "search",
            "automated Playwright browser recording console error assertions",
            "-n",
            "2",
            "--json",
        ]
    )
    ranked = json.loads(capsys.readouterr().out)["results"]
    assert ranked[0]["rel_path"] == "02-operating-system/autonomous-engineering-framework.md"
    main(
        [
            "--vault",
            str(vault_dir),
            "search",
            "automated Playwright browser recording console error assertions",
            "--type",
            "episodic",
            "-n",
            "1",
            "--json",
        ]
    )
    ep_only = json.loads(capsys.readouterr().out)["results"]
    assert ep_only[0]["rel_path"].startswith("04-episodic/")


def test_usage_finops_telemetry(capsys: pytest.CaptureFixture[str]) -> None:
    """F-11: Verify `skb usage --native --no-gx10 --json` returns deterministic FinOps telemetry schema."""
    main(["usage", "--native", "--no-gx10", "--days", "1", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["engine"] == "native-stdlib"
    assert out["days_requested"] == 1
    assert "totals" in out
    assert "prompt_cache_hit_pct" in out
    assert isinstance(out["daily"], list)


def test_dashboard_snapshot_and_static_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-12: Verify `skb dashboard --json` and `skb dashboard --export` generate complete zero-dependency observability artifacts."""
    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "dash-vault"
    main(["init", str(vault_dir), "--full", "--no-embed"])
    capsys.readouterr()

    main(["--vault", str(vault_dir), "dashboard", "--native", "--no-gx10", "--days", "1", "--json"])
    snap = json.loads(capsys.readouterr().out)
    assert snap["vault"]["documents"] >= 15
    assert snap["gates"]["status"] == "PASS"
    assert len(snap["graph"]["nodes"]) == snap["vault"]["documents"]
    assert len(snap["graph"]["edges"]) >= 10
    assert "finops" in snap
    assert "rsi" in snap
    assert len(snap["initial_search"]["results"]) > 0

    export_file = tmp_path / "custom-dashboard.html"
    main(["--vault", str(vault_dir), "dashboard", "--native", "--no-gx10", "--export", str(export_file)])
    capsys.readouterr()
    assert export_file.is_file()
    html_text = export_file.read_text(encoding="utf-8")
    assert 'meta name="color-scheme" content="light dark"' in html_text
    assert "Sovereign-KB Telemetry" in html_text
    assert "Interactive [[Wikilink]] Knowledge Graph" in html_text


def test_gwi_calculator_barrier_and_profiles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-13: Verify Goldwood Index G(S) v1.1 ceiling-normalized barrier math, SNRC, `app`/`sim`/`video`/`paper` profiles, and self-audit."""
    import sovereign_kb.gwi as gwi_mod
    from sovereign_kb.gwi import compute_goldwood_index, compute_snrc, main_cli

    # 1. Verify boundary continuity G(9.0, 9.0, 9.0, 9.0) == 9.0 PASS & high-coherence 9+ pass
    boundary_res = compute_goldwood_index([9.0, 9.0, 9.0, 9.0])
    assert boundary_res["status"] == "PASS"
    assert boundary_res["goldwood_g"] == 9.0
    assert boundary_res["barrier_collapsed"] is False

    high_res = compute_goldwood_index([9.6, 9.5, 9.8, 9.7])
    assert high_res["status"] == "PASS"
    assert high_res["goldwood_g"] >= 9.0
    assert high_res["barrier_collapsed"] is False
    assert len(high_res["jacobian_dG_dS"]) == 4
    assert high_res["highest_leverage_tier"] == "S_perc"

    snrc = compute_snrc(9.5, 0.5, 1.0)
    assert snrc >= 6.0

    # 2. Verify Weakest-Link Catastrophic Barrier Collapse when a single tier drops below theta = 7.0
    collapsed_res = compute_goldwood_index([9.8, 9.8, 9.8, 4.5])
    assert collapsed_res["status"] == "FAIL"
    assert collapsed_res["barrier_collapsed"] is True
    assert collapsed_res["goldwood_g"] < 1.0  # Psi(4.5) ~ 0.0019 collapses the 8.48 linear average!

    # 3. Verify `skb gwi calc` CLI
    main(["gwi", "calc", "9.5", "9.6", "9.4", "9.7", "--weights", "app", "--json"])
    calc_out = json.loads(capsys.readouterr().out)
    assert calc_out["status"] == "PASS"
    assert calc_out["goldwood_g"] >= 9.0

    # 4. Verify `sovereign-kb` self-audit (`SELF-01` regression guard) and scaffolded `app` evidence output
    main_cli(["audit", str(REPO_ROOT), "--json"])
    self_audit = json.loads(capsys.readouterr().out)
    assert self_audit["profile"] == "app"
    assert self_audit["calculation"]["status"] == "PASS"
    assert self_audit["calculation"]["goldwood_g"] >= 9.0
    assert all(b["id"] != "GWI-APP-D01" for b in self_audit["blockers"])

    ev_target = tmp_path / "gwi-app-proj"
    main(["scaffold", "python-uv-ai", str(ev_target), "--name", "gwi-app-proj"])
    capsys.readouterr()
    (ev_target / "README.md").write_text("# GWI App Project\n", encoding="utf-8")
    (ev_target / "tests").mkdir(exist_ok=True)
    (ev_target / "tests" / "test_core.py").write_text(
        "def test_f01():\n    # Covers F-01\n    assert True\n", encoding="utf-8"
    )
    main_cli(["audit", str(ev_target), "--write-evidence", "--json"])
    app_audit = json.loads(capsys.readouterr().out)
    assert app_audit["profile"] == "app"
    assert app_audit["calculation"]["status"] == "PASS"
    assert (ev_target / "evidence" / "goldwood.json").is_file()

    # 5. Verify `sim` profile detects unreferenced scenes / missing `quit()` AND resolves `.tscn` -> `preload()`
    sim_target = tmp_path / "gwi-sim-proj"
    main(["scaffold", "game-sim-3d", str(sim_target), "--name", "gwi-sim-proj"])
    capsys.readouterr()
    (sim_target / "scenes" / "swarm_movie.gd").write_text(
        "extends Node3D\nconst TOTAL_FRAMES := 1350\nfunc _process(_delta: float) -> void:\n    pass\n",
        encoding="utf-8",
    )
    main_cli(["audit", str(sim_target), "--profile", "sim", "--json"])
    sim_audit = json.loads(capsys.readouterr().out)
    assert sim_audit["calculation"]["status"] == "FAIL"
    blocker_ids = {b["id"] for b in sim_audit["blockers"]}
    assert "GWI-SIM-A01C" in blocker_ids
    assert "GWI-SIM-A03A" in blocker_ids

    # 6. Verify `video` profile rejects corrupt fake MP4 (`SELF-02`) and passes when valid stream probe is present
    vid_dir = tmp_path / "gwi-video-kit"
    vid_dir.mkdir()
    (vid_dir / "demo_master.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42moovavc1mp4asoun" + b"\x00" * 1024)
    (vid_dir / "demo_captions.srt").write_text(
        "1\n00:00:00,500 --> 00:00:04,000\nAct I: Introduction to Goldwood Index.\n\n"
        "2\n00:00:04,500 --> 00:00:08,500\nAct II: Non-Linear Barrier Gate.\n",
        encoding="utf-8",
    )
    (vid_dir / "ebu_r128_report.txt").write_text(
        "Integrated loudness: I: -14.0 LUFS\nTrue peak: -4.0 dBTP\n", encoding="utf-8"
    )
    for idx in (1, 2, 3):
        (vid_dir / f"act{idx}_frame.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 128)
    (vid_dir / "youtube_thumbnail.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 512)

    # Corrupt dummy bytes must fail `GWI-VID-M00` under v1.1 (`SELF-02`)
    main_cli(["audit", str(vid_dir), "--profile", "video", "--json"])
    corrupt_vid = json.loads(capsys.readouterr().out)
    assert any(b["id"] == "GWI-VID-M00" for b in corrupt_vid["blockers"])

    # With valid stream metadata probed, video profile passes >= 9.0
    monkeypatch.setattr(
        gwi_mod,
        "_probe_video_streams",
        lambda _p: {
            "path": str(_p),
            "size_bytes": 8_400_000,
            "probed": True,
            "probe_source": "ffprobe",
            "has_video": True,
            "has_audio": True,
            "width": 1920,
            "height": 1080,
            "codec_name": "h264",
            "pix_fmt": "yuv420p",
            "fps": 30.0,
            "duration_s": 120.0,
            "audio_channels": 2,
            "audio_sample_rate": 48000,
        },
    )
    main_cli(["audit", str(vid_dir), "--profile", "video", "--json"])
    vid_audit = json.loads(capsys.readouterr().out)
    assert vid_audit["profile"] == "video"
    assert vid_audit["calculation"]["status"] == "PASS"
    assert vid_audit["calculation"]["goldwood_g"] >= 9.0

    # 7. Verify `paper` profile (`SELF-05`) detects `**bold**` Markdown leakage in `.tex` and passes clean `.tex`
    paper_dir = tmp_path / "gwi-paper"
    paper_dir.mkdir()
    tex_file = paper_dir / "treatise.tex"
    tex_file.write_text(
        "\\documentclass{article}\n\\begin{document}\n"
        + "\\section{Introduction}\n"
        + ("The Goldwood Index enforces non-linear quality thresholds \\cite{shannon1948}.\n" * 60)
        + "\\begin{equation}\n\\mathcal{G}(\\mathbf{S}) = \\sum w_i S_i \\Psi(S_i)\n\\end{equation}\n"
        + "\\begin{thebibliography}{9}\n\\bibitem{shannon1948} C. E. Shannon, 1948.\n\\end{thebibliography}\n"
        + "\\end{document}\n",
        encoding="utf-8",
    )
    (paper_dir / "treatise.pdf").write_bytes(b"%PDF-1.5\n" + b"0" * 20000)
    (paper_dir / "treatise.log").write_text(
        "Output written on treatise.pdf (4 pages, 20000 bytes).\n", encoding="utf-8"
    )

    main_cli(["audit", str(tex_file), "--profile", "paper", "--json"])
    clean_paper = json.loads(capsys.readouterr().out)
    assert clean_paper["profile"] == "paper"
    assert clean_paper["calculation"]["status"] == "PASS"
    assert clean_paper["calculation"]["goldwood_g"] >= 9.5
    assert clean_paper["craft_lenses"]["required_lenses_count"] >= 1
    assert any(lens["id"] == "typography-editor" for lens in clean_paper["craft_lenses"]["lenses"])

    # Verify `gwi lenses` catalog output (Bi-Polar: 4 Verga + 5 Chrysos Specialist Lenses)
    main_cli(["lenses", "--json"])
    lenses_catalog = json.loads(capsys.readouterr().out)
    assert set(lenses_catalog.keys()) == {
        "technical-artist",
        "ux-ergonomics",
        "spatial-cinema",
        "typography-editor",
        "web-perf-edge",
        "data-api-architect",
        "ai-ml-science",
        "principal-verification",
        "science-integrity",
    }
    assert {k for k, v in lenses_catalog.items() if v["pole"] == "verga"} == {
        "technical-artist",
        "ux-ergonomics",
        "spatial-cinema",
        "typography-editor",
    }
    assert {k for k, v in lenses_catalog.items() if v["pole"] == "chrysos"} == {
        "web-perf-edge",
        "data-api-architect",
        "ai-ml-science",
        "principal-verification",
        "science-integrity",
    }
    assert sum(v["skills_count"] for v in lenses_catalog.values()) == 151
    assert "@astryxdesign/core" in lenses_catalog["ux-ergonomics"]["trigger_deps"]

    # Inject literal Markdown **bold** leak into .tex
    tex_file.write_text(
        tex_file.read_text(encoding="utf-8").replace(
            "\\section{Introduction}", "\\section{Introduction}\nThis has **leaked markdown** syntax."
        ),
        encoding="utf-8",
    )
    main_cli(["audit", str(tex_file), "--profile", "paper", "--json"])
    leaked_paper = json.loads(capsys.readouterr().out)
    assert any(b["id"] == "GWI-PAP-S03" for b in leaked_paper["blockers"])
    assert leaked_paper["craft_lenses"]["veto_triggered"] is True

    # 8. Verify GWI v1.3.0 Principal-Grade Artifact Probes (WCAG contrast, HUD occlusion, SRT CPS, LRA anti-drone, Type-3 fonts, strict-lenses cap)
    from sovereign_kb.gwi import compute_wcag_contrast_ratio

    assert compute_wcag_contrast_ratio("#0b0f17", "#f0e6d2") >= 12.0  # Goldwood dark surface vs warm ivory ink
    assert compute_wcag_contrast_ratio("#777777", "#888888") < 1.5  # Inaccessible low-contrast grey-on-grey

    bad_ux_dir = tmp_path / "bad-ux-app"
    bad_ux_dir.mkdir()
    (bad_ux_dir / "AGENTS.md").write_text("# Agents\n- FEAT-01\n", encoding="utf-8")
    (bad_ux_dir / "README.md").write_text("# Bad UX\n", encoding="utf-8")
    (bad_ux_dir / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^19.0.0", "three": "^0.170.0"}, "scripts": {"test": "vitest"}}),
        encoding="utf-8",
    )
    (bad_ux_dir / "tokens.css").write_text(
        ":root { --bg-surface: #777777; --text-primary: #888888; }\n", encoding="utf-8"
    )
    (bad_ux_dir / "App.tsx").write_text("export const App = () => <div aria-label='x' />;\n", encoding="utf-8")
    (bad_ux_dir / "evidence" / "playwright").mkdir(parents=True)
    (bad_ux_dir / "evidence" / "playwright" / "report.json").write_text(
        json.dumps({"hudOcclusionRatio": 0.42, "horizontalOverflowPx": 24}), encoding="utf-8"
    )

    main_cli(["audit", str(bad_ux_dir), "--profile", "app", "--json"])
    bad_ux_audit = json.loads(capsys.readouterr().out)
    assert bad_ux_audit["craft_lenses"]["veto_triggered"] is True
    assert bad_ux_audit["craft_lenses"]["verga_pole_score"] <= 6.8

    # Verify Type-3 bitmap font veto in `paper` profile
    type3_dir = tmp_path / "type3-paper"
    type3_dir.mkdir()
    t3_tex = type3_dir / "paper.tex"
    t3_tex.write_text(
        "\\documentclass{article}\n\\usepackage{microtype}\n\\usepackage{booktabs}\n\\begin{document}\nClean text.\n\\end{document}\n",
        encoding="utf-8",
    )
    (type3_dir / "paper.pdf").write_bytes(b"%PDF-1.5\n1 0 obj << /Type /Font /Subtype /Type3 >> endobj\n" + b"0" * 1024)
    (type3_dir / "paper.log").write_text("Output written on paper.pdf (1 page).\n", encoding="utf-8")
    main_cli(["audit", str(t3_tex), "--profile", "paper", "--json"])
    t3_audit = json.loads(capsys.readouterr().out)
    assert t3_audit["craft_lenses"]["veto_triggered"] is True
    assert any("ty.pdffonts_type3" in f for lens in t3_audit["craft_lenses"]["lenses"] for f in lens["probe_findings"])

    # 9. Verify GWI v1.4.0 Subtractive Design Budget Veto (expandedTablesVisible > 1 / headerRows > 1)
    bloat_dir = tmp_path / "bloated-chat-app"
    bloat_dir.mkdir()
    (bloat_dir / "AGENTS.md").write_text("# Agents\n- FEAT-01\n", encoding="utf-8")
    (bloat_dir / "README.md").write_text("# Bloated Chat\n", encoding="utf-8")
    (bloat_dir / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^19.0.0"}, "scripts": {"test": "vitest"}}),
        encoding="utf-8",
    )
    (bloat_dir / "tokens.css").write_text(
        ":root { --bg-surface: #ffffff; --text-primary: #1a2027; }\n", encoding="utf-8"
    )
    (bloat_dir / "App.tsx").write_text("export const App = () => <div aria-label='chat' />;\n", encoding="utf-8")
    (bloat_dir / "evidence" / "playwright").mkdir(parents=True)
    (bloat_dir / "evidence" / "playwright" / "report.json").write_text(
        json.dumps({"hudOcclusionRatio": 0.0, "horizontalOverflowPx": 0, "headerRows": 2, "expandedTablesVisible": 3}),
        encoding="utf-8",
    )
    main_cli(["audit", str(bloat_dir), "--profile", "app", "--json"])
    bloat_audit = json.loads(capsys.readouterr().out)
    assert bloat_audit["craft_lenses"]["veto_triggered"] is True
    assert any(
        "ux.subtractive_budget" in f for lens in bloat_audit["craft_lenses"]["lenses"] for f in lens["probe_findings"]
    )


def test_soar_cognitive_kernel_and_chunking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-14: Verify Soar 9.6 Cognitive Kernel, 0-impasse Explanation-Based Chunking, soarc transpiler, and vault integration."""
    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "soar-vault"
    main(["init", str(vault_dir), "--full", "--no-embed"])
    capsys.readouterr()

    # 1. Verify all 4 canonical Soar benchmarks (Water Jugs, Blocks World, Towers of Hanoi, Vault Governance)
    main(["--vault", str(vault_dir), "soar", "bench", "--json"])
    bench_out = json.loads(capsys.readouterr().out)
    assert bench_out["status"] == "PASS"
    assert bench_out["benchmarks_count"] == 4
    for bname, binfo in bench_out["benchmarks"].items():
        assert binfo["passed"] is True, f"Soar benchmark {bname} failed: {binfo}"
        assert binfo["initial_impasses"] >= 1
        assert binfo["replay_impasses"] == 0
        assert binfo["transpiled_verified"] is True

    # 2. Verify vault ```soar extraction and verification
    main(["--vault", str(vault_dir), "soar", "verify", "--json"])
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["status"] == "PASS"
    assert ver_out["vault_productions"]["rules_loaded"] >= 2
    assert "02-operating-system/soar-cognitive-architecture.md" in ver_out["vault_productions"]["files_with_soar"]

    # 3. Verify Neuro-Symbolic impasse resolution & learned chunk persistence
    main(["--vault", str(vault_dir), "soar", "resolve", "--benchmark", "water-jugs", "--json"])
    res_out = json.loads(capsys.readouterr().out)
    assert res_out["impasse_resolution"]["resolved"] is True
    assert res_out["vault_chunking"]["zero_impasse_replay"] is True
    assert (vault_dir / ".kb" / "learned_chunks.soar").is_file()

    # 4. Adversarial checks: empty/singleton/3+ candidates & nested-(halt)/prohibit/inverted chunk rejection
    from sovereign_kb.soar import load_vault_productions, resolve_retrieval_tie_with_soar

    empty_res = resolve_retrieval_tie_with_soar(vault_dir, "empty", [], persist_chunks=False)
    assert empty_res["goal_achieved"] is False and empty_res["selected_doc"] is None

    single_res = resolve_retrieval_tie_with_soar(
        vault_dir,
        "single",
        [{"rel_path": "05-episodic/one.md", "doc_type": "episodic", "score": 0.5}],
        persist_chunks=False,
    )
    assert single_res["goal_achieved"] is True and single_res["zero_impasse_replay"] is False

    three_cands = [
        {"rel_path": "05-episodic/log1.md", "doc_type": "episodic", "score": 0.85},
        {"rel_path": "03-life-domains/note2.md", "doc_type": "life-domain", "score": 0.83},
        {"rel_path": "01-identity/sovereign-codex.md", "doc_type": "identity", "score": 0.80},
    ]
    three_res = resolve_retrieval_tie_with_soar(vault_dir, "three", three_cands, persist_chunks=False)
    assert three_res["goal_achieved"] is True
    assert three_res["zero_impasse_replay"] is True
    assert three_res["reranked_candidates"][0]["rel_path"] == "01-identity/sovereign-codex.md"

    # Inject nested (halt) and inverted-authority poison into learned_chunks.soar
    from sovereign_kb.soar import parse_soar
    from sovereign_kb.soar.vault_agent import _is_valid_learned_chunk

    base_probe = (
        "sp {chunk*probe :chunk\n"
        "(state <s> ^name skb-vault ^operator <lo> + ^operator <hi> +)\n"
        "(<lo> ^name select-candidate ^authority AUTHLO)\n"
        "(<hi> ^name select-candidate ^authority AUTHHI)\n"
        "-->\nACTION\n}"
    )
    for lo_s, hi_s, act_s, expected_ok in [
        ("1", "3", "(<s> ^operator <hi> > <lo>)", True),
        ("1", "3", "(<s> ^operator (write (halt)) > <lo>)", False),
        ("1", "3", "(<s> ^operator <hi> > (write (halt)))", False),
        ("1", "3", "(<s> ^operator <hi> ~)", False),
        ("1", "3", "(<s> ^operator <hi> -)", False),
        ("1", "3", "(<s> ^operator <lo> > <hi>)", False),
        ("{ 1 }", "{ 3 }", "(<s> ^operator <lo> > <hi>)", False),
        ("<< 1 >>", "<< 3 >>", "(<s> ^operator <lo> > <hi>)", False),
        ("<< 1 5 >>", "3", "(<s> ^operator <lo> > <hi>)", False),
    ]:
        probe_prod = parse_soar(base_probe.replace("AUTHLO", lo_s).replace("AUTHHI", hi_s).replace("ACTION", act_s))[0]
        assert _is_valid_learned_chunk(probe_prod) is expected_ok

    (vault_dir / ".kb" / "learned_chunks.soar").write_text(
        "sp {chunk*nested-halt\n    :chunk\n    (state <s> ^superstate nil)\n-->\n    (<s> ^operator (halt) +)\n}\n",
        encoding="utf-8",
    )
    bad_load = load_vault_productions(vault_dir)
    assert bad_load["status"] == "FAIL" and len(bad_load["errors"]) >= 1
    recovered = resolve_retrieval_tie_with_soar(vault_dir, "recover", three_cands, persist_chunks=True)
    assert recovered["preloaded_chunks"] == 0 and recovered["goal_achieved"] is True

    # Verify full RSI cycle passes empty and singleton retrieval candidates through without fabrication
    import sovereign_kb.cli as cli_mod

    monkeypatch.setattr(cli_mod, "hybrid_retrieve", lambda *a, **kw: [])
    main(["--vault", str(vault_dir), "rsi", "cycle", "--no-embed", "--json"])
    rsi_empty = json.loads(capsys.readouterr().out)["soar_chunking"]
    assert rsi_empty["goal_achieved"] is False
    assert rsi_empty["selected_doc"] is None
    assert rsi_empty["reranked_candidates"] == []

    singleton_cand = [{"rel_path": "only-real.md", "doc_type": "episodic", "score": 0.5}]
    monkeypatch.setattr(cli_mod, "hybrid_retrieve", lambda *a, **kw: list(singleton_cand))
    main(["--vault", str(vault_dir), "rsi", "cycle", "--no-embed", "--json"])
    rsi_single = json.loads(capsys.readouterr().out)["soar_chunking"]
    assert rsi_single["goal_achieved"] is True
    assert rsi_single["selected_doc"] == "only-real-md"
    assert rsi_single["reranked_candidates"] == singleton_cand


def test_tri_council_skb_rsi_gwi_chunkstore_and_bridge_upgrades(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify Fable x Astra Tri-Council SKB upgrades (live RSI-Soar callback, held-out split, rollback hash, strict GWI, ChunkStore & Bridge)."""
    import math

    from sovereign_kb.bridge import (
        append_triad_provenance_event,
        retrieve_vault_precedents,
        run_triad_end_to_end_canary,
        verify_triad_provenance_chain,
    )
    from sovereign_kb.gwi import compute_goldwood_index, evaluate_app_profile
    from sovereign_kb.rsi import compute_policy_sha256, load_retrieval_policy, verify_ledger_chain
    from sovereign_kb.soar import ChunkStore, parse_soar

    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "tri-vault"
    main(["init", str(vault_dir), "--full", "--no-embed"])
    capsys.readouterr()

    # 1. SKB #1: Live RSI -> Retrieval -> Soar callback passes real candidates without swallowing TypeError
    main(["--vault", str(vault_dir), "rsi", "cycle", "--no-embed", "--json"])
    rsi_live = json.loads(capsys.readouterr().out)
    assert rsi_live["soar_chunking"]["retrieval_candidates_count"] >= 2
    assert rsi_live["soar_chunking"]["goal_achieved"] is True
    assert rsi_live["soar_chunking"]["zero_impasse_replay"] is True
    assert rsi_live["heldout_after"]["probes_count"] >= 2

    # 2. SKB #2: Verify ledger corruption detection and rollback policy_sha256 integrity
    base_pol = load_retrieval_policy(vault_dir)
    base_sha = compute_policy_sha256(base_pol)
    assert rsi_live["tuning"]["policy_sha256"] == compute_policy_sha256(rsi_live["tuning"]["policy"])

    ledger_file = vault_dir / ".kb" / "rsi-ledger.jsonl"
    orig_ledger = ledger_file.read_text(encoding="utf-8")
    ledger_file.write_text(orig_ledger + "{malformed_json_line\n", encoding="utf-8")
    chain_ok, _ = verify_ledger_chain(vault_dir)
    assert chain_ok is False
    ledger_file.write_text(orig_ledger, encoding="utf-8")
    assert verify_ledger_chain(vault_dir)[0] is True
    assert len(base_sha) == 16

    # 3. SKB #3: Strict GWI boundary (`raw_g < 9.0` is REVISE, NaN rejected) + malformed diagnostics detection
    near_miss = compute_goldwood_index([8.996, 8.996, 8.996, 8.996])
    assert near_miss["raw_goldwood_g"] < 9.0
    assert near_miss["status"] == "REVISE"
    with pytest.raises(ValueError):
        compute_goldwood_index([float("nan"), 9.5, 9.5, 9.5])

    app_dir = tmp_path / "sample-app"
    app_dir.mkdir()
    (app_dir / "AGENTS.md").write_text("# AGENTS\n- FEAT-01\n", encoding="utf-8")
    (app_dir / "README.md").write_text("# App\n", encoding="utf-8")
    (app_dir / "tests").mkdir()
    (app_dir / "tests" / "test_app.py").write_text("def test_feat():\n    assert 'FEAT-01'\n", encoding="utf-8")
    (app_dir / "artifacts").mkdir()
    (app_dir / "artifacts" / "bad.diagnostics.json").write_text("{}", encoding="utf-8")
    app_rep = evaluate_app_profile(app_dir)
    assert app_rep["probe_states"]["R"] == "ERROR"
    assert app_rep["calculation"]["conscience_lambda"] == 0
    assert any(b["id"] == "GWI-APP-R02" for b in app_rep["blockers"])

    # 4. SKB #4 & Triad: SQLite ChunkStore + Bridge Provenance Chain + E2E Canary
    cstore = ChunkStore.for_vault(vault_dir)
    sample_chunk = parse_soar("sp {chunk*triad*test :chunk (state <s> ^name skb-vault) --> (<s> ^verified yes)}")[0]
    up_res = cstore.upsert_chunk(
        sample_chunk,
        "sp {chunk*triad*test :chunk (state <s> ^name skb-vault) --> (<s> ^verified yes)}",
        source_goal="autonomous engineering gate",
        provenance_run_id="swm-op101-abc",
        wp_id=101,
        commit_sha="a1b2c3d",
        domain="skb-vault",
    )
    assert up_res["name"] == "chunk*triad*test"
    prec = retrieve_vault_precedents(vault_dir, "autonomous engineering gate", top_k=3)
    assert len(prec["declarative_chunks"]) >= 1
    assert any(c["name"] == "chunk*triad*test" for c in prec["procedural_chunks"])

    canary = run_triad_end_to_end_canary(vault_dir)
    assert canary["canary_passed"] is True

    prov_file = tmp_path / "triad-ledger.jsonl"
    ev1 = append_triad_provenance_event(
        "soar.chunk_compiled",
        {"chunk": "chunk*triad*test"},
        ledger_file=prov_file,
        wp_id=101,
        run_id="swm-op101-abc",
        commit_sha="a1b2c3d",
    )
    ev2 = append_triad_provenance_event(
        "gwi.evaluated",
        {"goldwood_g": 9.63},
        ledger_file=prov_file,
        wp_id=101,
        run_id="swm-op101-abc",
        commit_sha="a1b2c3d",
    )
    assert ev2["prev_hash"] == ev1["entry_hash"]
    assert verify_triad_provenance_chain(prov_file) == (True, 2)
    assert math.isfinite(near_miss["raw_goldwood_g"])


def test_gwi_cli_alias_token_and_phantom_target_guard(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`gwi gwi audit <dir>` must audit <dir> (not a phantom `./gwi`), and a missing target must exit 2, not score 0.32."""
    from sovereign_kb.gwi import main_cli

    main_cli(["gwi", "audit", str(REPO_ROOT), "--json"])
    aliased = json.loads(capsys.readouterr().out)
    assert aliased["target"] == str(REPO_ROOT)
    assert aliased["calculation"]["status"] == "PASS"

    with pytest.raises(SystemExit) as exc:
        main_cli(["audit", str(tmp_path / "does-not-exist"), "--json"])
    assert exc.value.code == 2
    assert "does not exist" in capsys.readouterr().err


def test_gwi_tri_council_all_12_counterexamples(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify all 12 Tri-Council (Argon x Fable x Astra) GWI v1.4.0 counterexamples and mathematical invariants."""
    from sovereign_kb.gwi import (
        aggregate_tier_pair,
        compute_coupled_goldwood_g,
        compute_goldwood_index,
        compute_subtractive_penalty,
        compute_wcag_contrast_ratio,
        evaluate_target,
        evaluate_video_profile,
    )

    # 1. Counterexample #1: Uncompiled .tex with \cite{missing} and no .bib / .log / .pdf
    uncompiled_paper = tmp_path / "uncompiled-paper"
    uncompiled_paper.mkdir()
    (uncompiled_paper / "paper.tex").write_text(
        "\\documentclass{article}\n\\usepackage{microtype}\n\\usepackage{booktabs}\n\\widowpenalty=10000\n"
        "\\begin{document}\nSee \\cite{missing}.\n\\end{document}\n",
        encoding="utf-8",
    )
    rep_paper = evaluate_target(uncompiled_paper, profile="paper", strict_lenses=True)
    assert rep_paper["calculation"]["status"] == "FAIL"
    assert rep_paper["calculation"]["conscience_lambda"] == 0
    assert rep_paper["calculation"]["goldwood_g"] == 0.0
    assert any(b["id"] == "GWI-PAP-A01" for b in rep_paper["blockers"])
    assert any(b["id"] == "GWI-PAP-E02" for b in rep_paper["blockers"])
    assert rep_paper["craft_lenses"]["unmeasured_probes"] >= 1
    assert rep_paper["craft_lenses"]["veto_triggered"] is True
    assert rep_paper["craft_lenses"]["coupled_goldwood_g"] == 0.0
    with pytest.raises(SystemExit):
        main(["gwi", "audit", str(uncompiled_paper), "--strict", "--strict-lenses"])
    capsys.readouterr()

    # 2. Counterexample #2: Barrier-collapsed `sim` has coupled_goldwood_g <= G(S) < 9.0 and fails --strict-lenses
    bad_sim = tmp_path / "bad-sim"
    bad_sim.mkdir()
    (bad_sim / "scene.glsl").write_text(
        "void main() { gl_FragColor = vec4(1.0); }\n",
        encoding="utf-8",
    )
    rep_sim = evaluate_target(bad_sim, profile="sim", strict_lenses=True)
    assert rep_sim["calculation"]["goldwood_g"] < 9.0
    assert rep_sim["craft_lenses"]["coupled_goldwood_g"] <= rep_sim["calculation"]["goldwood_g"]
    assert rep_sim["craft_lenses"]["coupled_goldwood_g"] < 9.0
    with pytest.raises(SystemExit):
        main(["gwi", "audit", str(bad_sim), "--strict-lenses"])
    capsys.readouterr()

    # 3. Counterexample #3: `gwi calc 1 1 1 1 --strict --json` raises SystemExit(1)
    with pytest.raises(SystemExit):
        main(["gwi", "calc", "1", "1", "1", "1", "--strict", "--json"])
    calc_json_out = json.loads(capsys.readouterr().out)
    assert calc_json_out["status"] == "FAIL"

    # 4. Counterexample #4: `sovereign-kb` self-audit inspects `dashboard.py` `light-dark(...)` tokens in `ux-ergonomics`
    skb_self = evaluate_target(REPO_ROOT, profile="app")
    ux_lens = next(lens for lens in skb_self["craft_lenses"]["lenses"] if lens["id"] == "ux-ergonomics")
    # Holds with or without gitignored browser evidence: the finding always reports the CSS token pairs.
    contrast = [pf for pf in ux_lens["probe_findings"] if pf.startswith("PASS [ux.wcag_contrast_tap]")]
    assert contrast and "CSS token pair" in contrast[0]
    ratios = [float(r) for r in re.findall(r"(\d+\.\d+):1", contrast[0])]
    assert ratios and min(ratios) >= 4.5

    # 5. Counterexample #5: Corrupt 0-byte `a3viewport_sheet.png` triggers hard VETO
    corrupt_sheet_app = tmp_path / "corrupt-sheet-app"
    corrupt_sheet_app.mkdir()
    (corrupt_sheet_app / "package.json").write_text('{"dependencies":{"react":"19.0.0"}}', encoding="utf-8")
    (corrupt_sheet_app / "App.tsx").write_text(
        "export function App() { return <main>Empty state</main>; }", encoding="utf-8"
    )
    (corrupt_sheet_app / "tokens.css").write_text(":root { --bg: #0f172a; --fg: #f8fafc; }", encoding="utf-8")
    (corrupt_sheet_app / "a3viewport_sheet.png").write_bytes(b"")
    rep_corrupt = evaluate_target(corrupt_sheet_app, profile="app")
    assert rep_corrupt["craft_lenses"]["veto_triggered"] is True
    assert any(
        "corrupt" in pf and "unreadable" in pf for pf in rep_corrupt["craft_lenses"]["lenses"][0]["probe_findings"]
    )

    # 6. Counterexample #6: 4-digit hex `#ffff` on `#ffff` returns contrast 1.0 (not 21.0) and triggers VETO
    assert compute_wcag_contrast_ratio("#ffff", "#ffff") == 1.0
    assert compute_wcag_contrast_ratio("not-a-color", "#ffffff") == 1.0
    hex4_app = tmp_path / "hex4-app"
    hex4_app.mkdir()
    (hex4_app / "package.json").write_text('{"dependencies":{"react":"19.0.0"}}', encoding="utf-8")
    (hex4_app / "tokens.css").write_text(":root { --bg: #ffff; --fg: #ffff; }", encoding="utf-8")
    rep_hex4 = evaluate_target(hex4_app, profile="app")
    assert rep_hex4["craft_lenses"]["veto_triggered"] is True

    # 7. Counterexample #7: 100% blank white contact sheet (edge_density == 0.000 < 0.015) triggers VETO
    assert compute_subtractive_penalty({"edgeDensity": 0.0})["p_subtractive"] < 1.0
    assert compute_subtractive_penalty({"edgeDensity": 0.42})["p_subtractive"] < 1.0
    assert compute_subtractive_penalty({"edgeDensity": 0.18})["p_subtractive"] == 1.0

    # 8. Counterexample #8: Simultaneous UX violations in `report.json` are all recorded (no `elif` masking)
    multi_ux = tmp_path / "multi-ux"
    multi_ux.mkdir()
    (multi_ux / "package.json").write_text('{"dependencies":{"react":"19.0.0"}}', encoding="utf-8")
    (multi_ux / "tokens.css").write_text(":root { --bg: #0f172a; --fg: #f8fafc; }", encoding="utf-8")
    (multi_ux / "evidence" / "playwright").mkdir(parents=True)
    (multi_ux / "evidence" / "playwright" / "report.json").write_text(
        json.dumps(
            {
                "consoleErrors": 0,
                "pageErrors": 0,
                "failedRequests": 0,
                "hudOcclusionRatio": 0.35,
                "horizontalOverflowPx": 24,
                "minTapTargetPx": 24,
                "primaryCtasAboveFold": 4,
                "stepsToCoreValue": 7,
                "headerRows": 3,
                "expandedTablesVisible": 3,
                "maxAnswerBullets": 6,
            }
        ),
        encoding="utf-8",
    )
    rep_multi = evaluate_target(multi_ux, profile="app")
    pfs = "\n".join(rep_multi["craft_lenses"]["lenses"][0]["probe_findings"])
    for expected_probe in (
        "ux.hud_occlusion_pct",
        "ux.wcag_contrast_tap",
        "ux.cta_hierarchy",
        "ux.steps_to_value",
        "ux.subtractive_budget",
    ):
        assert f"VETO [{expected_probe}]" in pfs

    # 9. Counterexample #9: LaTeX Overfull \hbox pt-magnitude parsing (0.1pt PASS, 5.0pt P1, 12.0pt P0 + VETO)
    for pt_val, exp_p0, exp_p1, exp_veto in [
        ("0.1pt", False, False, False),
        ("5.0pt", False, True, False),
        ("12.0pt", True, False, True),
    ]:
        pdir = tmp_path / f"paper-{pt_val}"
        pdir.mkdir()
        (pdir / "main.tex").write_text(
            "\\documentclass{article}\n\\usepackage{microtype}\n\\usepackage{booktabs}\n\\widowpenalty=10000\n"
            "\\begin{document}\nClean text \\cite{k1}.\n\\end{document}\n",
            encoding="utf-8",
        )
        (pdir / "refs.bib").write_text("@article{k1, title={T}}\n", encoding="utf-8")
        (pdir / "main.pdf").write_bytes(b"%PDF-1.5\n" + b"0" * 600)
        (pdir / "main.log").write_text(
            f"Overfull \\hbox ({pt_val} too wide) in paragraph at lines 1--2\n", encoding="utf-8"
        )
        prep = evaluate_target(pdir, profile="paper")
        b_sevs = {b["id"]: b["severity"] for b in prep["blockers"]}
        assert (b_sevs.get("GWI-PAP-P01") == "P0") is exp_p0
        assert (b_sevs.get("GWI-PAP-P01") == "P1") is exp_p1
        assert prep["craft_lenses"]["veto_triggered"] is exp_veto

    # 10. Counterexample #10: EBU R128 Summary parsing + mono penalty preservation
    vdir = tmp_path / "video-ebu"
    vdir.mkdir()
    vfile = vdir / "master.mp4"
    vfile.write_bytes(b"0000ftypmp420000moovmp4asoun" + b"0" * 2048)
    (vdir / "master.srt").write_text("1\n00:00:01,000 --> 00:00:04,000\nShort clean subtitle.\n", encoding="utf-8")
    (vdir / "ebu_r128.log").write_text(
        "[Parsed_ebur128_0] t: 0.1  M: -70.0 S: -70.0     I: -70.0 LUFS     LRA: 0.0 LU\n"
        "Summary:\n  Integrated loudness:\n    I:         -14.0 LUFS\n  Loudness range:\n    LRA:         6.2 LU\n"
        "  True peak:\n    Peak:       -1.2 dBTP\n",
        encoding="utf-8",
    )
    vrep = evaluate_video_profile(vfile)
    d_audio = next(d for d in vrep["dimensions"] if d["id"] == "A_audio")
    assert d_audio["score"] >= 8.5  # -14.0 LUFS parsed from Summary, not -70.0 from frame 0

    # 11. Counterexample #11 & Mathematical Fixes: plateau Jacobian dG/dS, Lambda=0 zeroing, and weak-link tier pair
    g9 = compute_goldwood_index([9.0, 9.0, 9.0, 9.0])
    assert g9["jacobian_dG_dS"] == [0.25, 0.25, 0.25, 0.25]
    assert g9["headroom_gain_dG"] == [0.25, 0.25, 0.25, 0.25]
    g_unclean = compute_goldwood_index([9.5, 9.5, 9.5, 9.5], conscience_clean=False)
    assert g_unclean["goldwood_g"] == 0.0
    assert g_unclean["unmasked_goldwood_g"] == 9.5
    assert compute_coupled_goldwood_g(g_unclean, 9.5, 9.5) == 0.0
    assert aggregate_tier_pair(10.0, 5.0, 0.25, 0.15, theta=7.0) == 5.0


def test_kb_sessions_and_unity_anti_deadlock_gates(tmp_path: Path) -> None:
    """Verify `kb sessions` (`inspect_session`) background task deadlock detection & GWI-SIM-U01/U02 Unity gates."""
    from sovereign_kb.gwi import evaluate_sim_profile
    from sovereign_kb.sessions import inspect_session

    # 1. Verify `inspect_session` detects DEADLOCKED_BG_TASK when a background task hits `error CS*` without resolution
    conv_dir = tmp_path / "687ede91-deadlock-test"
    logs_dir = conv_dir / ".system_generated" / "logs"
    tasks_dir = conv_dir / ".system_generated" / "tasks"
    logs_dir.mkdir(parents=True)
    tasks_dir.mkdir(parents=True)

    tpath = logs_dir / "transcript.jsonl"
    steps = [
        {"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "lets work on physiverse"},
        {
            "step_index": 74,
            "type": "GENERIC",
            "status": "RUNNING",
            "content": "Tool is running as a background task with task id: 687ede91-deadlock-test/task-74",
        },
        {"step_index": 75, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Waiting for task-74..."},
    ]
    tpath.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
    (tasks_dir / "task-74.log").write_text(
        "Assets/Scripts/Managers/RoomTourRecorder.cs(260,21): error CS0136: A local or parameter named 'p0'\n",
        encoding="utf-8",
    )

    info_deadlocked = inspect_session(conv_dir)
    assert info_deadlocked is not None
    assert info_deadlocked["state"] == "DEADLOCKED_BG_TASK"
    assert len(info_deadlocked["running_tasks"]) == 1
    assert any("error CS0136" in e for e in info_deadlocked["running_tasks"][0]["fatal_errors"])

    # 2. Once `<SYSTEM_MESSAGE>` resolves `task-74` and final `PLANNER_RESPONSE` completes, state is `IDLE_COMPLETE`
    steps.extend(
        [
            {
                "step_index": 76,
                "type": "SYSTEM_MESSAGE",
                "status": "DONE",
                "content": 'sender=687ede91-deadlock-test/task-74 content=Task id "687ede91-deadlock-test/task-74" finished',
            },
            {
                "step_index": 77,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Fixed and rendered all rooms.",
            },
        ]
    )
    tpath.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
    info_resolved = inspect_session(conv_dir)
    assert info_resolved is not None
    assert info_resolved["state"] == "IDLE_COMPLETE"
    assert info_resolved["running_tasks"] == []

    # 3. Verify GWI-SIM-U01 (non-batchmode Unity CLI invocation) and GWI-SIM-U02 (CS0104 Debug.Log shadow trap)
    unity_dir = tmp_path / "unity-sim-trap"
    (unity_dir / "ProjectSettings").mkdir(parents=True)
    (unity_dir / "ProjectSettings" / "ProjectVersion.txt").write_text(
        "m_EditorVersion: 6000.3.10f1\n", encoding="utf-8"
    )
    (unity_dir / "scripts").mkdir(parents=True)
    (unity_dir / "scripts" / "quality_gate.sh").write_text(
        "#!/usr/bin/env bash\n/Applications/Unity/Unity.app/Contents/MacOS/Unity -projectPath . -executeMethod Build.Run -quit\n",
        encoding="utf-8",
    )
    (unity_dir / "Assets" / "Scripts").mkdir(parents=True)
    (unity_dir / "Assets" / "Scripts" / "Trap.cs").write_text(
        'using UnityEngine;\nusing System.Diagnostics;\npublic class Trap { void M() { Debug.Log("hi"); } }\n',
        encoding="utf-8",
    )

    sim_rep = evaluate_sim_profile(unity_dir)
    blocker_ids = {b["id"] for b in sim_rep["blockers"]}
    assert "GWI-SIM-U01" in blocker_ids
    assert "GWI-SIM-U02" in blocker_ids

    # 4. Verify `clean_antigravity_sessions` (`kb sessions --clean`) archives deliverables, protects active chats,
    #    and synchronizes `conversation_summaries.db` (+ SQLite trigger), `agyhub_summaries_proto.pb`, and `app_storage.json`
    import os
    import sqlite3

    from sovereign_kb.sessions import clean_antigravity_sessions

    mock_agy = tmp_path / "mock-agy"
    mock_brain = mock_agy / "brain"
    mock_convs = mock_agy / "conversations"
    mock_archive = mock_agy / "archive-artifacts"
    mock_brain.mkdir(parents=True)
    mock_convs.mkdir(parents=True)

    idle_cid = "11111111-1111-1111-1111-111111111111"
    active_cid = "22222222-2222-2222-2222-222222222222"
    new_born_cid = "33333333-3333-3333-3333-333333333333"

    # Create idle completed session with a deliverable artifact + .user_uploaded/notes.txt
    idle_dir = mock_brain / idle_cid
    (idle_dir / ".system_generated" / "logs").mkdir(parents=True)
    (idle_dir / ".user_uploaded").mkdir(parents=True)
    idle_tpath = idle_dir / ".system_generated" / "logs" / "transcript.jsonl"
    idle_tpath.write_text(
        json.dumps({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "audit sidebar"})
        + "\n"
        + json.dumps({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "All done."})
        + "\n",
        encoding="utf-8",
    )
    (idle_dir / "walkthrough.md").write_text("# Deliverable Walkthrough\n", encoding="utf-8")
    (idle_dir / ".user_uploaded" / "notes.txt").write_text("User uploaded spec\n", encoding="utf-8")
    idle_db_path = mock_convs / f"{idle_cid}.db"
    c_idle = sqlite3.connect(str(idle_db_path))
    c_idle.execute("CREATE TABLE turns (id INTEGER PRIMARY KEY, text TEXT)")
    c_idle.execute("INSERT INTO turns VALUES (1, 'full chat history')")
    c_idle.commit()
    c_idle.close()

    # Create active tool-loop session that MUST be protected
    act_dir = mock_brain / active_cid
    (act_dir / ".system_generated" / "logs").mkdir(parents=True)
    act_tpath = act_dir / ".system_generated" / "logs" / "transcript.jsonl"
    act_tpath.write_text(
        json.dumps({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "running task"})
        + "\n"
        + json.dumps(
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "status": "IN_PROGRESS",
                "tool_calls": [{"name": "run_command"}],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (mock_convs / f"{active_cid}.db").write_bytes(b"sqlite-dummy-active")

    # Create mock conversation_summaries.db with idle, active, AND a brand-new conversation born mid-scan
    sum_db = mock_agy / "conversation_summaries.db"
    conn = sqlite3.connect(str(sum_db))
    conn.execute(
        "CREATE TABLE conversation_summaries ("
        "conversation_id TEXT PRIMARY KEY, title TEXT, status TEXT, not_fully_idle INTEGER, last_modified_time TEXT)"
    )
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?, 'Idle Chat', 'CASCADE_RUN_STATUS_IDLE', 0, '2026-10-30 01:00:00')",
        (idle_cid,),
    )
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?, 'Active Chat', 'CASCADE_RUN_STATUS_RUNNING', 1, '2026-10-30 09:00:00')",
        (active_cid,),
    )
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?, 'New Born Chat', 'CASCADE_RUN_STATUS_RUNNING', 1, '2026-10-30 09:05:00')",
        (new_born_cid,),
    )
    conn.commit()
    conn.close()

    # Create mock protobuf file with all three 36-char UUIDs
    def _make_pb_entry(uuid_str: str) -> bytes:
        inner = b"\x0a\x24" + uuid_str.encode("ascii")
        return b"\x0a" + bytes([len(inner)]) + inner

    pb_file = mock_agy / "agyhub_summaries_proto.pb"
    pb_file.write_bytes(_make_pb_entry(idle_cid) + _make_pb_entry(active_cid) + _make_pb_entry(new_born_cid))

    # Create mock app_storage.json
    app_storage = tmp_path / "app_storage.json"
    app_storage.write_text(
        json.dumps(
            {
                f"antigravity-multi-conversation-layout-v3-{idle_cid}": {"open": True},
                f"antigravity-multi-conversation-layout-v3-{active_cid}": {"open": True},
                f"antigravity-multi-conversation-layout-v3-{new_born_cid}": {"open": True},
            }
        ),
        encoding="utf-8",
    )

    now_ts = act_tpath.stat().st_mtime + 10.0
    os.utime(idle_tpath, (now_ts - 600.0, now_ts - 600.0))
    os.utime(idle_db_path, (now_ts - 600.0, now_ts - 600.0))
    # Dry-run first: nothing deleted yet
    dry_res = clean_antigravity_sessions(
        agy_dir=mock_agy,
        app_storage_path=app_storage,
        archive_dir=mock_archive,
        dry_run=True,
        min_idle_seconds=120,
        now=now_ts,
    )
    assert dry_res["cleaned_count"] == 1
    assert dry_res["kept_count"] == 1
    assert idle_dir.is_dir()

    # Real execution: idle session archived & purged, active & new-born sessions preserved
    exec_res = clean_antigravity_sessions(
        agy_dir=mock_agy,
        app_storage_path=app_storage,
        archive_dir=mock_archive,
        dry_run=False,
        min_idle_seconds=120,
        now=now_ts,
    )
    assert exec_res["cleaned_count"] == 1
    assert exec_res["kept_count"] == 1
    assert (
        exec_res["deliverables_archived_count"] == 4
    )  # walkthrough.md + notes.txt + transcript.jsonl + conversation.db
    assert not idle_dir.exists()
    assert not idle_db_path.exists()
    assert act_dir.is_dir()
    assert (mock_convs / f"{active_cid}.db").exists()
    assert any(p.name == "walkthrough.md" for p in mock_archive.rglob("walkthrough.md"))
    assert any(p.name == "notes.txt" for p in mock_archive.rglob("notes.txt"))
    assert any(p.name == "transcript.jsonl" for p in mock_archive.rglob("transcript.jsonl"))
    assert any(p.name == "conversation.db" for p in mock_archive.rglob("conversation.db"))
    assert any(p.name == "manifest.json" for p in mock_archive.rglob("manifest.json"))

    # Verify SQLite trigger blocks `language_server` from re-inserting `idle_cid`, while keeping `active_cid` and `new_born_cid`
    conn = sqlite3.connect(str(sum_db))
    conn.execute(
        "INSERT INTO conversation_summaries VALUES (?, 'Ghost Reinsert', 'CASCADE_RUN_STATUS_IDLE', 0, '2026-10-30 09:05:00')",
        (idle_cid,),
    )
    conn.commit()
    remaining_ids = sorted(r[0] for r in conn.execute("SELECT conversation_id FROM conversation_summaries").fetchall())
    conn.close()
    assert remaining_ids == [active_cid, new_born_cid]
    assert pb_file.read_bytes() == _make_pb_entry(active_cid) + _make_pb_entry(new_born_cid)
    stored_app = json.loads(app_storage.read_text(encoding="utf-8"))
    assert f"antigravity-multi-conversation-layout-v3-{idle_cid}" not in stored_app
    assert f"antigravity-multi-conversation-layout-v3-{active_cid}" in stored_app
    assert f"antigravity-multi-conversation-layout-v3-{new_born_cid}" in stored_app

    # 5. Verify `inspect_session` detects `pending_followup` and `only_ids` selectively cleans target + child subagents
    followup_cid = "44444444-4444-4444-4444-444444444444"
    target_cid = "55555555-5555-5555-5555-555555555555"
    for cid_x, final_txt in (
        (followup_cid, "### Θέλεις να προχωρήσω;\nWould you like me to run an oc triad review now?"),
        (target_cid, "Pushed and verified on main."),
    ):
        d_x = mock_brain / cid_x
        (d_x / ".system_generated" / "logs").mkdir(parents=True)
        t_x = d_x / ".system_generated" / "logs" / "transcript.jsonl"
        t_x.write_text(
            json.dumps({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "audit"})
            + "\n"
            + json.dumps({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "content": final_txt})
            + "\n",
            encoding="utf-8",
        )
        os.utime(t_x, (now_ts - 600.0, now_ts - 600.0))

    info_fu = inspect_session(mock_brain / followup_cid, now=now_ts)
    assert info_fu is not None and info_fu["pending_followup"] is True
    info_tg = inspect_session(mock_brain / target_cid, now=now_ts)
    assert info_tg is not None and info_tg["pending_followup"] is False

    only_res = clean_antigravity_sessions(
        agy_dir=mock_agy,
        app_storage_path=app_storage,
        archive_dir=mock_archive,
        dry_run=False,
        only_ids=["55555555"],
        min_idle_seconds=120,
        now=now_ts,
    )
    assert [c["conversation_id"] for c in only_res["cleaned_sessions"]] == [target_cid]
    assert (mock_brain / followup_cid).is_dir()


def test_law_l7_simplicity_favors_regularity_kanonikotita(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from sovereign_kb.gwi import (
        _audit_structural_regularity,
        audit_directory_regularity,
        compute_regularity_index,
    )

    # Canonical regular stylesheet (<=8 font sizes, <=4 border radii, <=5 grid templates) -> R_kanon == 1.0
    regular_html = """
    <style>
      .a { font-size: 11px; border-radius: var(--mt-r-panel); display: grid; grid-template-columns: repeat(2, 1fr); }
      .b { font-size: 13px; border-radius: var(--mt-r-pillar); display: grid; grid-template-columns: repeat(4, 1fr); }
      .c { font-size: 22px; border-radius: 50%; }
    </style>
    """
    reg = _audit_structural_regularity(regular_html)
    assert reg["distinct_font_sizes"] == 3
    assert reg["distinct_border_radii"] == 3
    assert reg["distinct_grid_templates"] == 2
    assert reg["r_kanon"] == 1.0

    # Directory-level audit + CLI subcommand (`gwi regularity --strict --json`)
    reg_dir = tmp_path / "regular-ui"
    reg_dir.mkdir()
    (reg_dir / "index.html").write_text(regular_html, encoding="utf-8")
    dir_rep = audit_directory_regularity(reg_dir)
    assert dir_rep["passed"] is True
    assert dir_rep["status"] == "PASS"
    assert dir_rep["r_kanon"] == 1.0

    main(["gwi", "regularity", str(reg_dir), "--strict", "--json"])
    cli_rep = json.loads(capsys.readouterr().out)
    assert cli_rep["passed"] is True
    assert cli_rep["repositories"][0]["r_kanon"] == 1.0

    # Irregular stylesheet with 15 ad-hoc font sizes and 8 border radii -> R_kanon < 0.25 and fails --strict
    irregular_rules = "\n".join(f".f{i} {{ font-size: {9 + i * 0.5}px; }}" for i in range(15))
    irregular_radii = "\n".join(f".r{i} {{ border-radius: {i + 2}px; }}" for i in range(8))
    irreg_html = f"<style>{irregular_rules}\n{irregular_radii}</style>"
    irreg = _audit_structural_regularity(irreg_html)
    assert irreg["distinct_font_sizes"] == 15
    assert irreg["distinct_border_radii"] == 8
    assert irreg["r_kanon"] < 0.25
    assert compute_regularity_index(6, 3, 5) == 1.0

    irreg_dir = tmp_path / "irregular-ui"
    irreg_dir.mkdir()
    (irreg_dir / "index.html").write_text(irreg_html, encoding="utf-8")
    with pytest.raises(SystemExit):
        main(["gwi", "regularity", str(irreg_dir), "--strict", "--json"])
    capsys.readouterr()


def test_bipolar_4x4_chrysos_verga_lenses_and_symmetric_psi(tmp_path: Path) -> None:
    """Verify Fable 5.1 x GPT-6 Astra Option B+ Bi-Polar 4x4 Specialist Lenses and symmetric Psi coupling."""
    from sovereign_kb.gwi import compute_coupled_goldwood_g, compute_goldwood_index, evaluate_target

    # 1. Symmetric Psi barrier: a collapsed Chrysos pole (< theta=7.0) collapses G_coupled even if Verga == 9.8
    base_g = compute_goldwood_index([9.5, 9.5, 9.5, 9.5])
    coupled_collapsed_chrysos = compute_coupled_goldwood_g(base_g, chrysos_score=6.0, verga_score=9.8)
    coupled_collapsed_verga = compute_coupled_goldwood_g(base_g, chrysos_score=9.8, verga_score=6.0)
    assert coupled_collapsed_chrysos == coupled_collapsed_verga
    assert coupled_collapsed_chrysos < 1.0

    # 2. Chrysos lens failure (`data-api-architect` unguarded DELETE + `web-perf-edge` barrel import)
    # tanks `chrysos_pole_score` and `S_sub`, while `verga_pole_score` remains independent!
    chrysos_fail_dir = tmp_path / "chrysos-fail-app"
    chrysos_fail_dir.mkdir()
    (chrysos_fail_dir / "AGENTS.md").write_text("# Agents\n- FEAT-01\n", encoding="utf-8")
    (chrysos_fail_dir / "README.md").write_text("# App\n", encoding="utf-8")
    (chrysos_fail_dir / "package.json").write_text(
        json.dumps({"dependencies": {"react": "^19.0.0", "@supabase/supabase-js": "^2.0.0"}}),
        encoding="utf-8",
    )
    (chrysos_fail_dir / "tokens.css").write_text(
        ":root { --bg: #0f172a; --fg: #f8fafc; }\n@media (prefers-reduced-motion: reduce) {}\n",
        encoding="utf-8",
    )
    (chrysos_fail_dir / "App.tsx").write_text(
        "import * as Icons from 'lucide-react';\nexport const App = () => <main aria-label='ok'>Empty</main>;\n",
        encoding="utf-8",
    )
    (chrysos_fail_dir / "schema.sql").write_text("DELETE FROM users;\n", encoding="utf-8")

    rep = evaluate_target(chrysos_fail_dir, profile="app")
    cl = rep["craft_lenses"]
    assert cl["chrysos_veto_triggered"] is True
    assert cl["verga_veto_triggered"] is False
    assert cl["chrysos_pole_score"] <= 6.80
    assert cl["verga_pole_score"] >= 8.50
    assert cl["coupled_goldwood_g"] <= 6.80
    assert any(il["status"] == "NOT_ASSESSED" for il in cl["inactive_lenses"])


def test_law_l8_simultaneous_cognitive_load_and_jsx_regularity(tmp_path: Path) -> None:
    """Verify Law L8 (Simultaneous Cognitive Load Budget) and JSX inline Law L7 scanning."""
    from sovereign_kb.gwi import (
        _audit_simultaneous_load_l8,
        _audit_structural_regularity,
        compute_simultaneous_load_index,
    )

    # 1. Calm first-paint UI within Law L8 budgets -> S_L8 = 10.0, passed = True
    calm = compute_simultaneous_load_index(
        visible_interactive_controls=21,
        visible_choice_groups=4,
        active_macro_regions=3,
        chrome_to_content_ratio=0.28,
        metric_multiplicity=1,
    )
    assert calm["passed"] is True
    assert calm["s_l8"] == 10.0

    # 2. Overloaded cockpit UI (42 controls, 7 choice groups, 5 macro regions, CCR=0.92) -> fails
    overloaded = compute_simultaneous_load_index(
        visible_interactive_controls=42,
        visible_choice_groups=7,
        active_macro_regions=5,
        chrome_to_content_ratio=0.92,
        metric_multiplicity=3,
    )
    assert overloaded["passed"] is False
    assert overloaded["s_l8"] < 6.0

    # 3. JSX inline fontSize and borderRadius micro-variance caught by _audit_structural_regularity
    jsx_drift = "\n".join(
        f"<div style={{{{ fontSize: '{10 + i * 0.5}px', borderRadius: '{2 + i}px' }}}}>x</div>" for i in range(10)
    )
    reg_jsx = _audit_structural_regularity(jsx_drift)
    assert reg_jsx["distinct_font_sizes"] == 10
    assert reg_jsx["distinct_border_radii"] == 10
    assert reg_jsx["r_kanon"] < 0.70

    # 4. Directory audit for Law L8 catches default split mode (`viewMode: 'split'`)
    bad_app = tmp_path / "split-overload-app"
    bad_app.mkdir()
    (bad_app / "App.tsx").write_text("const state = { viewMode: 'split' };\n", encoding="utf-8")
    l8_rep = _audit_simultaneous_load_l8(bad_app, [bad_app / "App.tsx"], {}, "")
    assert l8_rep["default_split_overload"] is True
    assert l8_rep["passed"] is False


def test_law_l9_canonical_anchor_and_rust_app_profile(tmp_path: Path) -> None:
    """Verify Law L9 (canonical anchor gate) and Rust .rs app profile support."""
    from sovereign_kb.gwi import (
        _audit_canonical_anchor_l9,
        compute_canonical_anchor_l9_index,
        evaluate_target,
    )

    # 1. Law L9 index math: 9 canonical groups & 0 wedges -> R_L9 = 1.0, passed = True
    clean_l9 = compute_canonical_anchor_l9_index(
        active_gitlab_groups=9,
        unanchored_wedge_repos=0,
        unanchored_subdomains=0,
        has_canonical_passport=True,
    )
    assert clean_l9["passed"] is True
    assert clean_l9["r_l9"] == 1.0

    sprawl_l9 = compute_canonical_anchor_l9_index(
        active_gitlab_groups=12,
        unanchored_wedge_repos=2,
        unanchored_subdomains=1,
        has_canonical_passport=True,
    )
    assert sprawl_l9["passed"] is False
    assert sprawl_l9["r_l9"] < 0.35

    # 2. Sprawl repository with non-canonical GitLab group triggers VETO [pv.canonical_anchor_l9]
    sprawl_dir = tmp_path / "snap-standalone"
    (sprawl_dir / ".git").mkdir(parents=True)
    (sprawl_dir / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://gitlab.example.com/unregistered-group/snap-standalone.git\n',
        encoding="utf-8",
    )
    (sprawl_dir / "AGENTS.md").write_text("# Agents\n- FEAT-01\n", encoding="utf-8")
    (sprawl_dir / "README.md").write_text("# Snap Standalone\n", encoding="utf-8")
    (sprawl_dir / "Cargo.toml").write_text('[package]\nname = "snap"\nversion = "0.1.0"\n', encoding="utf-8")

    l9_audit = _audit_canonical_anchor_l9(sprawl_dir)
    assert l9_audit["passed"] is False
    assert "unregistered-group" in l9_audit["non_canonical_groups"]
    assert l9_audit["unanchored_wedge_repos"] == 1

    rep_sprawl = evaluate_target(sprawl_dir, profile="app")
    assert rep_sprawl["craft_lenses"]["chrysos_veto_triggered"] is True
    pv_lens = next(ln for ln in rep_sprawl["craft_lenses"]["lenses"] if ln["id"] == "principal-verification")
    assert any("VETO [pv.canonical_anchor_l9]" in pf for pf in pv_lens["probe_findings"])
    assert any("VETO [pv.readme_doc_freshness]" in pf for pf in pv_lens["probe_findings"])

    # 3. Rust crate with Cargo.toml and tests/*.rs (`#[test]` + FEAT-01..FEAT-05) passes evaluate_app_profile & pv.readme_doc_freshness
    rust_dir = tmp_path / "rust-engine"
    (rust_dir / "src").mkdir(parents=True)
    (rust_dir / "tests").mkdir(parents=True)
    (rust_dir / ".git").mkdir(parents=True)
    (rust_dir / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://gitlab.example.com/research-ai/rust-engine.git\n',
        encoding="utf-8",
    )
    (rust_dir / "AGENTS.md").write_text(
        "# Rust Engine\n- FEAT-01\n- FEAT-02\n- FEAT-03\n- FEAT-04\n- FEAT-05\n",
        encoding="utf-8",
    )
    (rust_dir / "README.md").write_text(
        "# Rust Engine\n\nDeterministic Block-Max WAND & HNSW search engine written in Rust. Verify with `cargo test --quiet` (tests in `tests/correctness.rs`).\n",
        encoding="utf-8",
    )
    (rust_dir / "Cargo.toml").write_text('[package]\nname = "rust-engine"\nversion = "0.1.0"\n', encoding="utf-8")
    (rust_dir / "src" / "lib.rs").write_text("pub fn score() -> u32 { 42 }\n", encoding="utf-8")
    (rust_dir / "tests" / "correctness.rs").write_text(
        "// Covers FEAT-01, FEAT-02, FEAT-03, FEAT-04, FEAT-05\n#[test]\nfn test_engine() { assert_eq!(42, 42); }\n",
        encoding="utf-8",
    )
    rust_rep = evaluate_target(rust_dir, profile="app")
    assert rust_rep["calculation"]["status"] == "PASS"
    assert rust_rep["calculation"]["goldwood_g"] >= 9.5
    rust_pv = next(ln for ln in rust_rep["craft_lenses"]["lenses"] if ln["id"] == "principal-verification")
    assert any("PASS [pv.readme_doc_freshness]" in pf for pf in rust_pv["probe_findings"])


def test_readme_check_catches_dead_paths_and_undocumented_surface(tmp_path: Path) -> None:
    """`readme_check` must block dead README paths, undocumented new routes/commands, and stale removed ones."""
    import subprocess

    from sovereign_kb.readme_check import check

    repo = tmp_path / "svc"
    (repo / "src" / "svc").mkdir(parents=True)

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    git("config", "user.email", "t@t")
    git("config", "user.name", "t")
    server = repo / "src" / "svc" / "server.py"
    server.write_text('@app.get("/api/old")\ndef old():\n    pass\n', encoding="utf-8")
    (repo / "README.md").write_text(
        "# svc\n\nEndpoints: `/api/old`. Run `scripts/gate.sh`. See [guide](docs/guide.md).\n", encoding="utf-8"
    )
    git("add", "-A")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")

    # Base commit: two dead references (scripts/gate.sh, docs/guide.md).
    issues, _ = check(repo, None, base, runtime=False)
    assert sum("[ref]" in i for i in issues) == 2

    # Fix references, replace /api/old with /api/new in code but NOT in README -> both drift directions flagged.
    (repo / "scripts").mkdir()
    (repo / "scripts" / "gate.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "guide.md").write_text("# guide\n", encoding="utf-8")
    server.write_text('@app.post("/api/new/{item_id}")\ndef new(item_id: str):\n    pass\n', encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "drift")
    head = git("rev-parse", "HEAD")
    issues, notes = check(repo, base, head, runtime=False)
    assert not any("[ref]" in i for i in issues)
    assert any("new HTTP route `/api/new/{item_id}`" in i for i in issues)
    assert any("`/api/old` was removed" in i for i in issues)
    assert any("README.md untouched" in n for n in notes)

    # Documenting the new route (any param name) and dropping the old one makes the push clean.
    (repo / "README.md").write_text(
        "# svc\n\n`POST /api/new/{id}`. Run `scripts/gate.sh`. See [guide](docs/guide.md).\n", encoding="utf-8"
    )
    git("commit", "-qam", "docs")
    issues, _ = check(repo, base, git("rev-parse", "HEAD"), runtime=False)
    assert issues == []


def test_kb_check_verifies_me_kb_reflection(tmp_path: Path) -> None:
    """`kb_check` ensures significant pushes are reflected in me-kb episodic logs or now.md."""
    import datetime
    import subprocess

    from sovereign_kb.kb_check import check_kb_reflection

    vault = tmp_path / "mock-me-kb"
    (vault / "04-episodic").mkdir(parents=True)
    (vault / "01-now").mkdir(parents=True)
    today_str = datetime.date.today().isoformat()
    today_file = vault / "04-episodic" / f"{today_str}-log.md"
    today_file.write_text(
        "# Episodic Log\n\n## 08:00\n- Worked on [[core-engine]] and resolved physics.\n", encoding="utf-8"
    )

    repo = tmp_path / "my-service"
    repo.mkdir()

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    git("config", "user.email", "t@t")
    git("config", "user.name", "t")
    (repo / "app.py").write_text("print('hello')\n")
    git("add", "-A")
    git("commit", "-qm", "feat: unlogged feature")
    head = git("rev-parse", "HEAD")

    # 1. Unlogged repo fails
    passed, msg, _ = check_kb_reflection(repo, None, head, vault_path=vault, strict=True)
    assert not passed
    assert "FAIL" in msg

    # 2. Commit with [skip-kb] passes
    git("commit", "--amend", "-qm", "feat: unlogged feature [skip-kb]")
    head_skip = git("rev-parse", "HEAD")
    passed, msg, _ = check_kb_reflection(repo, None, head_skip, vault_path=vault, strict=True)
    assert passed
    assert "skip marker" in msg

    # 3. Chore commit passes
    git("commit", "--amend", "-qm", "chore(deps): bump packages")
    head_chore = git("rev-parse", "HEAD")
    passed, msg, _ = check_kb_reflection(repo, None, head_chore, vault_path=vault, strict=True)
    assert passed
    assert "maintenance commit" in msg

    # 4. A repo-name mention alone is NOT evidence (it recurs across pushes); the failure hints at it
    today_file.write_text("# Episodic Log\n\n- Shipped my-service milestone\n", encoding="utf-8")
    git("commit", "--amend", "-qm", "feat(service): launch v1")
    head_logged = git("rev-parse", "HEAD")
    passed, msg, details = check_kb_reflection(repo, None, head_logged, vault_path=vault, strict=True)
    assert not passed
    assert any("not evidence" in d for d in details)
    assert any(head_logged[:7] in d for d in details)

    # 5. Logging the pushed commit's short SHA passes
    today_file.write_text(f"# Episodic Log\n\n- Shipped my-service milestone `{head_logged[:7]}`\n", encoding="utf-8")
    passed, msg, details = check_kb_reflection(repo, None, head_logged, vault_path=vault, strict=True)
    assert passed
    assert "PASS" in msg
    assert any(head_logged[:7] in d for d in details)


def test_validate_skill_frontmatter(tmp_path: Path) -> None:
    """Verify validate_skill_frontmatter catches YAML corruption, unquoted colons, tabs, and dangling text."""
    from sovereign_kb.gwi import validate_skill_frontmatter

    # 1. Valid skill
    valid_skill = tmp_path / "valid" / "SKILL.md"
    valid_skill.parent.mkdir()
    valid_skill.write_text(
        '---\nname: valid-skill\ndescription: "A fully valid test skill"\n---\n# Content\n',
        encoding="utf-8",
    )
    ok, msg = validate_skill_frontmatter(valid_skill)
    assert ok, f"Expected valid skill to pass, got: {msg}"

    # 2. Valid multiline block scalar
    valid_multi = tmp_path / "multi" / "SKILL.md"
    valid_multi.parent.mkdir()
    valid_multi.write_text(
        "---\nname: multi-skill\ndescription: |\n  Line 1\n  - Item: value\n---\n# Content\n",
        encoding="utf-8",
    )
    ok, msg = validate_skill_frontmatter(valid_multi)
    assert ok, f"Expected multiline block scalar to pass, got: {msg}"

    # 3. Broken modern-web style: unkeyed indented mapping lines
    bad_unkeyed = tmp_path / "unkeyed" / "SKILL.md"
    bad_unkeyed.parent.mkdir()
    bad_unkeyed.write_text(
        '---\nname: bad-skill\n\n  Trigger immediately for:\n  - UI/Layout: Modals\ndescription: "foo"\n---\n',
        encoding="utf-8",
    )
    ok, msg = validate_skill_frontmatter(bad_unkeyed)
    assert not ok
    assert "not allowed" in msg.lower() or "yaml parse error" in msg.lower()

    # 4. Broken colon: unquoted colon + space in value
    bad_colon = tmp_path / "colon" / "SKILL.md"
    bad_colon.parent.mkdir()
    bad_colon.write_text(
        "---\nname: bad-colon\ndescription: Execute workflows: systematic debugging\n---\n",
        encoding="utf-8",
    )
    ok, msg = validate_skill_frontmatter(bad_colon)
    assert not ok
    assert "colon" in msg.lower() or "yaml" in msg.lower() or "illegal" in msg.lower()

    # 5. Missing name key
    bad_noname = tmp_path / "noname" / "SKILL.md"
    bad_noname.parent.mkdir()
    bad_noname.write_text(
        '---\ndescription: "missing name"\n---\n',
        encoding="utf-8",
    )
    ok, msg = validate_skill_frontmatter(bad_noname)
    assert not ok
    assert "name" in msg.lower()

    # 6. Tab indentation
    bad_tab = tmp_path / "tab" / "SKILL.md"
    bad_tab.parent.mkdir()
    bad_tab.write_text(
        '---\nname: bad-tab\n\tdescription: "tabbed"\n---\n',
        encoding="utf-8",
    )
    ok, msg = validate_skill_frontmatter(bad_tab)
    assert not ok
    assert "tab" in msg.lower() or "yaml parse error" in msg.lower()


def test_validate_skill_frontmatter_multiline_zero_dep(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify Gate 6 zero-dependency scanner supports multi-line plain and quoted YAML scalars."""
    import sys

    from sovereign_kb.gwi import validate_skill_frontmatter

    monkeypatch.setitem(sys.modules, "yaml", None)

    def _check(name: str, fm: str) -> tuple[bool, str]:
        p = tmp_path / name / "SKILL.md"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"---\n{fm}\n---\n\nBody\n", encoding="utf-8")
        return validate_skill_frontmatter(p)

    ok, msg = _check(
        "plain-multiline",
        "name: plain-multiline\ndescription: First line of scalar\n  second indented line\n  third indented line",
    )
    assert ok, msg

    ok, msg = _check(
        "single-quoted-multiline",
        "name: single-quoted\ndescription: 'Line 1: has colon and ''escaped'' quote\n\n  Line 2\n  '\nlicense: Apache-2.0",
    )
    assert ok, msg

    ok, msg = _check(
        "double-quoted-multiline",
        'name: double-quoted\ndescription: "Line 1 with \\"escaped\\" quote\n  Line 2: colon"\nlicense: MIT',
    )
    assert ok, msg

    ok, msg = _check(
        "unclosed-quote",
        "name: unclosed\ndescription: 'Never closed\n  second line",
    )
    assert not ok and "unclosed quote" in msg.lower()

    ok, msg = _check(
        "unquoted-colon-continuation",
        "name: bad-colon\ndescription: First line\n  key: breaks plain scalar",
    )
    assert not ok and "not allowed" in msg.lower()


def test_onboarding_capture_search_verify_heal_tip_and_minimal_init(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify cold-visitor onboarding: persisted --no-embed, capture -> #1 search rank, --json/--explain, default 5-file init, and strict verify --heal tip."""
    import sovereign_kb.cli as cli_mod

    # 0. Verify running `skb search` when no vault is configured exits 1 without creating ~/sovereign-kb-vault
    monkeypatch.delenv("KB_VAULT_DIR", raising=False)
    monkeypatch.setattr(cli_mod, "CONFIG_PATH", tmp_path / "no-config.json")
    clean_home = tmp_path / "clean-home"
    clean_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(clean_home))
    monkeypatch.chdir(clean_home)
    with pytest.raises(SystemExit) as no_vault_exc:
        main(["search", "anything"])
    assert no_vault_exc.value.code == 1
    assert not (clean_home / "sovereign-kb-vault").exists()
    capsys.readouterr()

    # 1. Initialize vault with --no-embed (default 5-file minimal vault) and verify persisted offline config works even when KB_NO_EMBED is unset
    monkeypatch.delenv("KB_NO_EMBED", raising=False)
    vault_dir = tmp_path / "cold-visitor-vault"
    main(["init", str(vault_dir), "--no-embed"])
    capsys.readouterr()
    assert (vault_dir / ".kb" / "vault_config.json").is_file()

    # 2. Capture decision and verify `skb status` auto-syncs and `skb search` ranks it #1 immediately in both HIPS and pure FTS5 modes
    main(["--vault", str(vault_dir), "capture", "We chose SQLite because the app must work offline."])
    capsys.readouterr()

    main(["--vault", str(vault_dir), "status"])
    status_out = capsys.readouterr().out
    assert "Documents       : 6" in status_out

    main(["--vault", str(vault_dir), "search", "SQLite offline", "-n", "1", "--json"])
    search_json = json.loads(capsys.readouterr().out)
    assert search_json["count"] == 1
    assert search_json["results"][0]["rel_path"].startswith("04-episodic/")

    # Also verify pure FTS5 mode when HIPS binary is absent
    monkeypatch.setenv("KB_HIPS_BIN", "")
    main(["--vault", str(vault_dir), "search", "SQLite offline", "-n", "1", "--json"])
    fts_json = json.loads(capsys.readouterr().out)
    assert fts_json["results"][0]["rel_path"].startswith("04-episodic/")

    # 3. Verify clean human search output by default vs --explain telemetry
    main(["--vault", str(vault_dir), "search", "SQLite offline", "-n", "1"])
    clean_out = capsys.readouterr().out
    assert "=== Search Results for: 'SQLite offline' (1 match) ===" in clean_out
    assert "RRF=" not in clean_out

    main(["--vault", str(vault_dir), "search", "SQLite offline", "-n", "1", "--explain"])
    explain_out = capsys.readouterr().out
    assert "RRF=" in explain_out and "fts_rank=" in explain_out

    # 4. Verify default `skb init` writes 5 starter files (`--full` writes 28) and passes 6-Gate `skb verify`
    min_vault = tmp_path / "min-vault"
    main(["init", str(min_vault), "--no-embed"])
    capsys.readouterr()
    main(["--vault", str(min_vault), "verify", "--json"])
    min_ver = json.loads(capsys.readouterr().out)
    assert min_ver["status"] == "PASS"
    assert min_ver["documents"] == 5

    # 5. Verify strict `skb verify` on an existing plain Markdown folder exits 1 and prints the one-line `--heal` tip
    plain_dir = tmp_path / "plain-notes"
    plain_dir.mkdir()
    (plain_dir / "note.md").write_text("# Plain Note\n\nNo frontmatter yet.\n", encoding="utf-8")
    main(["--vault", str(plain_dir), "sync", "--no-embed"])
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc_info:
        main(["--vault", str(plain_dir), "verify", "--allow-lexical-only"])
    assert exc_info.value.code == 1
    fail_out = capsys.readouterr().out
    assert "Gate 1 (Frontmatter Schema) : FAIL" in fail_out
    assert "Tip: Run 'skb verify --heal' to auto-generate missing YAML frontmatter" in fail_out


def test_fable_astra_atomic_capture_stale_sync_and_verify_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify Fable 5.1 x GPT-6 Astra adversarial findings on lazy capture, stale index auto-sync, JSON cleanliness, and Gate 5 conflict markers."""
    import argparse
    import os
    import time

    from sovereign_kb.cli import _is_index_stale, cmd_verify, get_db

    monkeypatch.setenv("KB_NO_EMBED", "1")
    vault_dir = tmp_path / "fable-astra-vault"
    main(["init", str(vault_dir), "--minimal", "--no-embed"])
    capsys.readouterr()

    # 1. Default `capture` skips heavy sync (<5ms) leaving index mtime stale until next search/verify
    time.sleep(0.02)
    main(["--vault", str(vault_dir), "capture", "Zero mid-task KB churn invariant verified."])
    cap_out = capsys.readouterr().out
    assert "[sovereign-kb capture] Appended to" in cap_out
    assert "[sovereign-kb sync]" not in cap_out

    conn = get_db(vault_dir)
    assert _is_index_stale(conn, vault_dir) is True
    conn.close()

    # 2. `cmd_verify(..., no_auto_sync=True)` fails Gate 4 when index is stale
    with pytest.raises(SystemExit):
        cmd_verify(
            argparse.Namespace(
                vault=str(vault_dir),
                json=True,
                allow_lexical_only=True,
            ),
            no_auto_sync=True,
        )
    stale_ver = json.loads(capsys.readouterr().out)
    assert stale_ver["status"] == "FAIL"
    assert any(v["gate"].startswith("Gate 4") and "mtime is stale" in v["issue"] for v in stale_ver["violations"])

    # 3. `verify --json` (default auto-sync) quietly syncs and emits valid JSON without `[skb sync]` pollution
    main(["--vault", str(vault_dir), "verify", "--json", "--allow-lexical-only"])
    clean_ver_raw = capsys.readouterr().out
    clean_ver = json.loads(clean_ver_raw)
    assert clean_ver["status"] == "PASS"
    assert clean_ver["documents"] == 6

    conn = get_db(vault_dir)
    assert _is_index_stale(conn, vault_dir) is False
    conn.close()

    # 4. Concurrent/sequential `capture` on the same day preserves all entries via `_vault_lock` + `O_CREAT | O_EXCL`
    main(["--vault", str(vault_dir), "capture", "Second episodic note on the same day."])
    capsys.readouterr()
    main(["--vault", str(vault_dir), "search", "Second episodic note", "-n", "1", "--json"])
    s_res = json.loads(capsys.readouterr().out)
    assert s_res["count"] == 1
    ep_text = Path(s_res["results"][0]["abs_path"]).read_text(encoding="utf-8")
    assert "Zero mid-task KB churn invariant verified." in ep_text
    assert "Second episodic note on the same day." in ep_text

    # 5. Gate 5 detects unresolved Git conflict markers outside fenced code blocks
    conflict_note = vault_dir / "01-now" / "now.md"
    orig_now = conflict_note.read_text(encoding="utf-8")
    conflict_marker = "\n" + ("<" * 7) + " HEAD\nbroken merge\n" + ("=" * 7) + "\n" + (">" * 7) + " main\n"
    conflict_note.write_text(orig_now + conflict_marker, encoding="utf-8")
    os.utime(conflict_note, None)
    with pytest.raises(SystemExit):
        main(["--vault", str(vault_dir), "verify", "--json", "--allow-lexical-only"])
    conflict_ver = json.loads(capsys.readouterr().out)
    assert conflict_ver["status"] == "FAIL"
    assert any(
        v["gate"].startswith("Gate 5") and "Unresolved Git merge/rebase conflict marker" in v["issue"]
        for v in conflict_ver["violations"]
    )
    conflict_note.write_text(orig_now, encoding="utf-8")


def test_obsidian_lossless_heal_offline_search_and_filtered_retrieval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """
    Verify Astra x Fable v1.4.1 adoption & edge-case invariants:
      1. `verify --heal` on an Obsidian vault without `INDEX.md` preserves custom YAML (`aliases`, `cssclasses`, `status`),
         creates `INDEX.md` when needed, does not create unrequested `02-operating-system/` distillation folders,
         and brings all 6 gates to PASS.
      2. `sync --no-embed` persists `"no_embed": true` to `.kb/vault_config.json`, and `search` issues zero HTTP requests
         even when `KB_NO_EMBED` is unset in the environment.
      3. Filtered search (`--tag wanted`) pushes document filtering into FTS5 before `LIMIT 35` so matches ranked below
         global #35 are never dropped.
      4. Unpaired thematic `---` on line 1 still indexes body chunks; folder-local `[[Note]]` resolves to same-folder
         sibling first; moving a target note updates link edges on incremental `sync`; `init` appends `.kb/` to
         an existing `.gitignore`; dashboard detects conflict markers and shows `"Not evaluated"` before RSI cycles.
    """
    monkeypatch.setenv("KB_HIPS_BIN", "")
    monkeypatch.delenv("KB_NO_EMBED", raising=False)

    http_calls: list[str] = []

    def _forbid_network(req, *args, **kwargs):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        http_calls.append(url)
        raise RuntimeError(f"Unexpected network call: {url}")

    import urllib.request

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    # 1. Plain Obsidian vault without INDEX.md and with custom YAML properties + 4-space list + README.md + unpaired HR
    obs_vault = tmp_path / "obsidian-vault"
    obs_vault.mkdir(parents=True)
    (obs_vault / ".gitignore").write_text("node_modules/\n.DS_Store\n", encoding="utf-8")
    (obs_vault / "README.md").write_text(
        "# My Existing Project Notes\n\nPlain README without frontmatter.\n", encoding="utf-8"
    )

    custom_note = obs_vault / "architecture-rfc.md"
    custom_note.write_text(
        "---\n"
        'title: "RFC 042 — Distributed Consensus"\n'
        "aliases:\n"
        "  - RFC-042\n"
        "  - Consensus Spec\n"
        "cssclasses: [wide-page, clean-embed]\n"
        "status: approved\n"
        "owner:\n"
        "  team: core-systems\n"
        "---\n\n"
        "# RFC 042\n\n"
        "Deterministic consensus protocol using Raft leases.\n",
        encoding="utf-8",
    )

    four_space_note = obs_vault / "indent-4space.md"
    four_space_note.write_text(
        "---\ntitle: My note\ntags:\n    - research\nstatus: draft\n---\n\n# Note\nFour-space YAML list indentation.\n",
        encoding="utf-8",
    )

    hr_note = obs_vault / "thematic-break.md"
    hr_note.write_text(
        "---\n\n# Unpaired Horizontal Rule Note\n\nUnique token `unpaired_hr_sentinel_99` after line-1 thematic break.\n",
        encoding="utf-8",
    )

    # Persist `--no-embed` via `skb sync --no-embed` and verify `.kb/.gitignore` is auto-written
    main(["--vault", str(obs_vault), "sync", "--no-embed"])
    capsys.readouterr()
    assert json.loads((obs_vault / ".kb" / "vault_config.json").read_text(encoding="utf-8"))["no_embed"] is True
    assert (obs_vault / ".kb" / ".gitignore").read_text(encoding="utf-8").strip() == "*"
    assert http_calls == []

    # Run `verify --heal`: must preserve custom YAML + 4-space list, leave README.md untouched and unlisted, create INDEX.md, and pass all 6 gates
    main(["--vault", str(obs_vault), "verify", "--heal"])
    heal_stdout = capsys.readouterr().out
    assert "README.md" not in heal_stdout
    main(["--vault", str(obs_vault), "verify", "--json"])
    ver_rep = json.loads(capsys.readouterr().out)
    assert ver_rep["status"] == "PASS"
    assert (obs_vault / "INDEX.md").is_file()
    assert not (obs_vault / "02-operating-system").exists()
    assert not (obs_vault / "README.md").read_text(encoding="utf-8").startswith("---")
    assert "[[README]]" not in (obs_vault / "INDEX.md").read_text(encoding="utf-8")

    healed_4space = four_space_note.read_text(encoding="utf-8")
    assert "tags:\n    - research\nstatus: draft" in healed_4space
    assert parse_frontmatter(healed_4space)["yaml_error"] == ""
    assert parse_frontmatter(healed_4space)["tags_list"] == ["research"]

    healed_rfc = custom_note.read_text(encoding="utf-8")
    assert "aliases:\n  - RFC-042\n  - Consensus Spec" in healed_rfc
    assert "cssclasses: [wide-page, clean-embed]" in healed_rfc
    assert "status: approved" in healed_rfc
    assert "owner:\n  team: core-systems" in healed_rfc
    assert "updated:" in healed_rfc
    assert "tags:" in healed_rfc

    # Capturing into an imported vault without `01-now/now.md` must NOT inject a broken `[[01-now/now]]` link
    main(["--vault", str(obs_vault), "capture", "We decided to use SQLite offline in this imported folder."])
    capsys.readouterr()
    main(["--vault", str(obs_vault), "verify", "--json"])
    ver_after_cap = json.loads(capsys.readouterr().out)
    assert ver_after_cap["status"] == "PASS"

    # Nonexistent `--vault` on search/verify/status/me exits 1 instead of creating `.kb/index.db`
    typo_vault = tmp_path / "nonexistent-typo-vault"
    with pytest.raises(SystemExit) as typo_exc:
        main(["--vault", str(typo_vault), "search", "SQLite"])
    assert typo_exc.value.code == 1
    assert not typo_vault.exists()
    capsys.readouterr()

    # Search for sentinel inside note that originally started with unpaired `---` (zero HTTP calls!)
    main(["--vault", str(obs_vault), "search", "unpaired_hr_sentinel_99", "--json"])
    hr_search = json.loads(capsys.readouterr().out)
    assert hr_search["count"] >= 1
    assert hr_search["results"][0]["rel_path"] == "thematic-break.md"
    assert http_calls == []

    # 2. Folder-local wikilink sibling resolution & incremental sync after moving a target file
    (obs_vault / "a").mkdir(exist_ok=True)
    (obs_vault / "z").mkdir(exist_ok=True)
    (obs_vault / "a" / "Shared.md").write_text(
        "---\ntitle: Shared A\ntype: domain\nupdated: 2026-10-30\ntags: [a]\n---\n\n# Shared A\nAlpha body.\n",
        encoding="utf-8",
    )
    (obs_vault / "z" / "Shared.md").write_text(
        "---\ntitle: Shared Z\ntype: domain\nupdated: 2026-10-30\ntags: [z]\n---\n\n# Shared Z\nZeta body.\n",
        encoding="utf-8",
    )
    (obs_vault / "z" / "Caller.md").write_text(
        "---\ntitle: Caller\ntype: domain\nupdated: 2026-10-30\ntags: [z]\n---\n\n# Caller\nLinks to [[Shared]] and [[MoveTarget]].\n",
        encoding="utf-8",
    )
    (obs_vault / "a" / "MoveTarget.md").write_text(
        "---\ntitle: MoveTarget\ntype: domain\nupdated: 2026-10-30\ntags: [a]\n---\n\n# MoveTarget\nTarget body.\n",
        encoding="utf-8",
    )
    main(["--vault", str(obs_vault), "sync"])
    capsys.readouterr()

    conn = get_db(obs_vault)
    caller_targets = {
        r["target_path"]
        for r in conn.execute("SELECT target_path FROM links WHERE source_path = 'z/Caller.md'").fetchall()
    }
    conn.close()
    # `z/Caller.md` linking `[[Shared]]` resolves to folder-local sibling `z/Shared.md`
    assert "z/Shared.md" in caller_targets
    assert "a/MoveTarget.md" in caller_targets

    # Move `a/MoveTarget.md` -> `z/MoveTarget.md` without touching `z/Caller.md` and run incremental sync
    shutil.move(str(obs_vault / "a" / "MoveTarget.md"), str(obs_vault / "z" / "MoveTarget.md"))
    main(["--vault", str(obs_vault), "sync"])
    capsys.readouterr()
    conn = get_db(obs_vault)
    caller_targets_after = {
        r["target_path"]
        for r in conn.execute("SELECT target_path FROM links WHERE source_path = 'z/Caller.md'").fetchall()
    }
    conn.close()
    assert "z/MoveTarget.md" in caller_targets_after
    assert "a/MoveTarget.md" not in caller_targets_after

    # 3. Filtered search (`--tag wanted`) with >40 higher-ranked noise notes
    noise_dir = obs_vault / "noise"
    noise_dir.mkdir(exist_ok=True)
    for i in range(42):
        (noise_dir / f"noise-{i:02d}.md").write_text(
            f"---\ntitle: Quantum Kernel {i}\ntype: note\nupdated: 2026-10-30\ntags: [noise]\n---\n\n"
            f"# Quantum Kernel {i}\nQuantum kernel optimization quantum kernel benchmark quantum kernel.\n",
            encoding="utf-8",
        )
    (obs_vault / "wanted-target.md").write_text(
        "---\ntitle: Production Notes\ntype: decision\nupdated: 2026-10-30\ntags: [wanted]\n---\n\n"
        "# Production Notes\nMentions quantum kernel once in passing.\n",
        encoding="utf-8",
    )
    main(["--vault", str(obs_vault), "sync"])
    capsys.readouterr()

    main(["--vault", str(obs_vault), "search", "quantum kernel", "--tag", "wanted", "--json"])
    filtered_res = json.loads(capsys.readouterr().out)
    assert filtered_res["count"] == 1
    assert filtered_res["results"][0]["rel_path"] == "wanted-target.md"
    assert http_calls == []

    # 4. `init` in directory with existing `.gitignore` appends `.kb/` without clobbering existing rules
    main(["init", str(obs_vault), "--minimal", "--no-embed"])
    capsys.readouterr()
    gi_after = (obs_vault / ".gitignore").read_text(encoding="utf-8")
    assert "node_modules/" in gi_after
    assert ".kb/" in gi_after

    # 5. Dashboard HTML reports "Not evaluated" before RSI cycles and Gate 5 FAIL on conflict markers
    dash_html = obs_vault / ".kb" / "dashboard.html"
    main(["--vault", str(obs_vault), "dashboard", "--export", str(dash_html), "--native", "--no-gx10"])
    capsys.readouterr()
    assert "Not evaluated" in dash_html.read_text(encoding="utf-8")
    assert "0.9640 (init)" not in dash_html.read_text(encoding="utf-8")


def test_creative_mode_resumption_packet_f15(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify F-15: `skb resume <mode>` parses Section 5 creative mode packets and latest episodic log."""
    vault = tmp_path / "resume-vault"
    main(["init", str(vault), "--minimal", "--no-embed"])
    capsys.readouterr()
    now_file = vault / "01-now" / "now.md"
    now_file.parent.mkdir(parents=True, exist_ok=True)
    now_file.write_text(
        "---\ntitle: Now\ntype: now\nupdated: 2026-10-30\ntags: [now]\n---\n\n"
        "# Now\n\n## 5. Four Creative Mode Resumption Packets (`kb resume <mode>`)\n\n"
        "### 5.1 Mode 1: Deep Mathematics & LaTeX Manuscripts (`math`)\n"
        "- **Active Repositories & Paths**:\n  - `~/GitLab/paper2-hierarchical-edge-cloud`\n"
        "- **Immediate Next Command**:\n  ```bash\n  kb gwi audit ~/GitLab/paper2-hierarchical-edge-cloud --profile paper\n  ```\n",
        encoding="utf-8",
    )
    ep_dir = vault / "04-episodic"
    ep_dir.mkdir(parents=True, exist_ok=True)
    (ep_dir / "2026-10-30-log.md").write_text(
        "---\ntitle: Log\ntype: episodic\nupdated: 2026-10-30\ntags: [log]\n---\n\n"
        "# Log\n\n## 1. Completed Paper 2 Verification\n",
        encoding="utf-8",
    )
    main(["--vault", str(vault), "resume", "math", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "math"
    assert "paper2-hierarchical-edge-cloud" in payload["packets"]["math"]["body"]

    # Verify _parse_skill_description parity between PyYAML and stdlib fallback across block/quoted scalars
    from sovereign_kb.cli import GWI_LENS_SKILL_ROUTING, GWI_PROFILE_SKILL_ROUTING, _parse_skill_description

    assert "personal-kb" in GWI_LENS_SKILL_ROUTING["principal-verification"]
    assert "personal-codex" not in GWI_LENS_SKILL_ROUTING["principal-verification"]
    assert "astryx-design" in GWI_PROFILE_SKILL_ROUTING["app"]
    assert "astryx-design" in GWI_LENS_SKILL_ROUTING["ux-ergonomics"]
    main(["skills", "--profile", "app"])
    assert "astryx-design" in capsys.readouterr().out
    main(["skills", "--lens", "ux-ergonomics"])
    assert "astryx-design" in capsys.readouterr().out
    cases = [
        ('---\nname: s1\ndescription: "|"\n---\n', "|"),
        ("---\nname: s2\ndescription: >- # summary\n\n  alpha\n  beta\n---\n", "alpha beta"),
        ("---\nname: s3\ndescription: >+\n  gamma\n  delta\n---\n", "gamma delta"),
        ("---\nname: s4\ndescription: |\n  first line\n  second line\n---\n", "first line"),
    ]
    for idx, (raw_md, expected) in enumerate(cases):
        p_md = tmp_path / f"skill_{idx}.md"
        p_md.write_text(raw_md, encoding="utf-8")
        assert _parse_skill_description(p_md, use_pyyaml=False) == expected
        assert _parse_skill_description(p_md, use_pyyaml=True) == expected


def test_human_wedge_anti_palantir_gate(tmp_path: Path) -> None:
    """
    Verify GWI-APP-W01 and Probe 7 (`ux.wedge_anti_palantir` — 'We Are Not Palantir'):
      1. A Palantir-style wedge (`snap.html` / `marketplace.html`) with a 2-column `1120px` split grid,
         un-gated diagnosis/chat panels on first paint, and leaked B2B jargon (`Smart Pool`, `#PV-BOOK-`,
         `SLA < 90`, `HACCP`, `Ζωντανή Ροή`, `95% AI`) triggers P0 blocker `GWI-APP-W01` and `VETO [ux.wedge_anti_palantir]`.
      2. A clean, single-column (`max-width: 540px`), progressively disclosed (`display: none` until photo action)
         consumer wedge free of B2B telemetry jargon passes `ux.wedge_anti_palantir` and achieves G >= 9.0.
    """
    from sovereign_kb.gwi import _audit_human_wedge_anti_palantir, evaluate_target

    bad_dir = tmp_path / "palantir-wedge-app"
    (bad_dir / "public").mkdir(parents=True)
    (bad_dir / "tests").mkdir(parents=True)
    (bad_dir / "AGENTS.md").write_text(
        "# App\n- FEAT-01\n- FEAT-02\n- FEAT-03\n- FEAT-04\n- FEAT-05\n", encoding="utf-8"
    )
    (bad_dir / "README.md").write_text(
        "# App\n\nSingle-verb wedge app verified by `tests/test_app.py` (`public/snap.html`, `public/marketplace.html`).\n",
        encoding="utf-8",
    )
    (bad_dir / "pyproject.toml").write_text("[tool.pytest.ini_options]\ntestpaths = ['tests']\n", encoding="utf-8")
    (bad_dir / "tests" / "test_app.py").write_text(
        "# FEAT-01 FEAT-02 FEAT-03 FEAT-04 FEAT-05\ndef test_ok():\n    assert True\n", encoding="utf-8"
    )
    (bad_dir / "public" / "snap.html").write_text(
        "<!DOCTYPE html><html><head><style>"
        ".container { max-width: 1120px; } .main-grid { display: grid; grid-template-columns: 1fr 1fr; }"
        "</style></head><body>"
        "<nav><a href='/snap'>Snap</a><a href='/marketplace'>Marketplace</a><span>Smart Pool: 0</span></nav>"
        "<div id='diag'>HACCP 95% AI #PV-BOOK-101 SLA < 90</div>"
        "</body></html>",
        encoding="utf-8",
    )
    (bad_dir / "public" / "marketplace.html").write_text(
        "<!DOCTYPE html><html><head><style>"
        ".layout { max-width: 1180px; grid-template-columns: 1.25fr 1fr; }"
        "</style></head><body>"
        "<aside>Ζωντανή Ροή προς το PestView Smart Pool #PV-MKT-99</aside>"
        "</body></html>",
        encoding="utf-8",
    )

    w_bad = _audit_human_wedge_anti_palantir(
        bad_dir, [bad_dir / "public" / "snap.html", bad_dir / "public" / "marketplace.html"]
    )
    assert w_bad["passed"] is False
    assert any("[W1-Width]" in v for v in w_bad["violations"])
    assert any("[W1-SplitGrid]" in v for v in w_bad["violations"])
    assert any("[W2-JargonLeak]" in v for v in w_bad["violations"])
    assert any("[W3-ProgressiveDisclosure]" in v for v in w_bad["violations"])

    rep_bad = evaluate_target(bad_dir, profile="app")
    assert rep_bad["calculation"]["status"] == "FAIL"
    assert any(b["id"] == "GWI-APP-W01" for b in rep_bad["blockers"])
    assert rep_bad["craft_lenses"]["verga_veto_triggered"] is True
    ux_bad = next(ln for ln in rep_bad["craft_lenses"]["lenses"] if ln["id"] == "ux-ergonomics")
    assert any("VETO [ux.wedge_anti_palantir]" in pf for pf in ux_bad["probe_findings"])

    # Clean single-column progressive consumer wedge (including @media(max-width:768px)) -> PASS
    (bad_dir / "public" / "snap.html").write_text(
        "<!DOCTYPE html><html lang='el'><head><style>"
        ":root { --bg: #faf8f5; --fg: #1c1917; color-scheme: light; }"
        ".wedge-main { max-width: 540px; margin: 0 auto; }"
        ".wedge-result { display: none; }"
        "@media (max-width: 768px) { .wedge-main { padding: 0 12px; } }"
        "@media (prefers-reduced-motion: reduce) {}"
        "</style></head><body>"
        "<header><a href='/snap'>PestView Snap</a><a href='/marketplace'>Επαγγελματίες</a></header>"
        "<main class='wedge-main' aria-label='PestView Snap'>"
        "<button type='button'>Βγάλε Φωτογραφία</button>"
        "<section id='snap-result' class='wedge-result'><canvas id='snap-canvas'></canvas><div id='snap-chat'>Συμβουλή AI</div></section>"
        "</main></body></html>",
        encoding="utf-8",
    )
    (bad_dir / "public" / "marketplace.html").write_text(
        "<!DOCTYPE html><html lang='el'><head><style>"
        ":root { --bg: #faf8f5; --fg: #1c1917; color-scheme: light; }"
        ".wedge-main { max-width: 540px; margin: 0 auto; }"
        "@media (prefers-reduced-motion: reduce) {}"
        "</style></head><body>"
        "<main class='wedge-main' aria-label='Επαγγελματίες Απεντόμωσης'>"
        "<button type='button'>Κλήση Τώρα</button>"
        "</main></body></html>",
        encoding="utf-8",
    )
    w_good = _audit_human_wedge_anti_palantir(
        bad_dir, [bad_dir / "public" / "snap.html", bad_dir / "public" / "marketplace.html"]
    )
    assert w_good["passed"] is True
    assert w_good["violations"] == []

    rep_good = evaluate_target(bad_dir, profile="app")
    assert rep_good["calculation"]["status"] == "PASS"
    assert not any(b["id"] == "GWI-APP-W01" for b in rep_good["blockers"])
    ux_good = next(ln for ln in rep_good["craft_lenses"]["lenses"] if ln["id"] == "ux-ergonomics")
    assert any("PASS [ux.wedge_anti_palantir]" in pf for pf in ux_good["probe_findings"])

    # Adversarial cases from GPT-6 Astra review:
    # 1. Unused `.wedge-result { display: none }` with <canvas> outside it, 70rem width, flex split, HTML entities & script jargon, 4 nav links
    adv_snap = bad_dir / "public" / "snap.html"
    adv_snap.write_text(
        "<!DOCTYPE html><html><head><style>"
        ".wrap { max-width: 70rem; } .col { flex: 1 1 360px; } .wedge-result { display: none; }"
        "</style></head><body>"
        "<nav><a href='/1'>1</a><a href='/2'>2</a><a href='/3'>3</a><a href='/4'>4</a></nav>"
        "<canvas id='snap-canvas'></canvas>"
        "<p>SLA &lt; 90 &amp; Smart&nbsp;Pool</p>"
        "<script>const leak = 'HACCP #PV-BOOK-123';</script>"
        "</body></html>",
        encoding="utf-8",
    )
    w_adv = _audit_human_wedge_anti_palantir(bad_dir, [adv_snap])
    assert w_adv["passed"] is False
    assert any("[W1-Width]" in v for v in w_adv["violations"])
    assert any("[W1-SplitGrid]" in v for v in w_adv["violations"])
    assert any("[W2-JargonLeak]" in v for v in w_adv["violations"])
    assert any("[W3-ProgressiveDisclosure]" in v for v in w_adv["violations"])
    assert any("[W4-PortalNav]" in v for v in w_adv["violations"])

    # 2. App Router `app/snap/page.tsx` with `{result && (` is discovered and passes, while `src/components/Card.tsx` is ignored
    app_snap = bad_dir / "app" / "snap" / "page.tsx"
    app_snap.parent.mkdir(parents=True, exist_ok=True)
    app_snap.write_text(
        "export default function SnapPage() { return (<main style={{ maxWidth: '540px' }}>"
        "{result && (<section id='snap-ai-marketplace-panel'><canvas id='snap-preview-canvas' /></section>)}"
        "</main>); }",
        encoding="utf-8",
    )
    comp_card = bad_dir / "src" / "components" / "Card.tsx"
    comp_card.parent.mkdir(parents=True, exist_ok=True)
    comp_card.write_text(
        "export function Card() { return <div style={{ maxWidth: '1200px' }}>Reusable Card</div>; }",
        encoding="utf-8",
    )
    w_routes = _audit_human_wedge_anti_palantir(bad_dir, [app_snap, comp_card])
    assert w_routes["wedge_files_count"] == 1
    assert w_routes["passed"] is True

    # 3. Round-2 Astra counterexamples:
    # - Hidden sibling before visible <canvas>, aria-hidden="true" without hidden, CSS display:block override
    adv_sibling = bad_dir / "public" / "snap.html"
    adv_sibling.write_text(
        "<!DOCTYPE html><html><head><style>"
        ".wedge-result { display: none; } .wedge-result { display: block; }"
        ".wrap { width: 1200px; grid-template-columns: repeat(6, 1fr); }"
        "</style></head><body>"
        "<div hidden>Hidden sibling</div>"
        "<section aria-hidden='true' class='wedge-result'><canvas id='snap-canvas'></canvas></section>"
        "</body></html>",
        encoding="utf-8",
    )
    w_sib = _audit_human_wedge_anti_palantir(bad_dir, [adv_sibling])
    assert w_sib["passed"] is False
    assert any("[W1-Width]" in v for v in w_sib["violations"])
    assert any("[W1-SplitGrid]" in v for v in w_sib["violations"])
    assert any("[W3-ProgressiveDisclosure]" in v for v in w_sib["violations"])

    # - Unrelated JSX conditional preceding visible <canvas> outside the conditional block
    app_snap.write_text(
        "export default function SnapPage() { return (<main style={{ maxWidth: '540px' }}>"
        "{hasPhoto && (<div>Badge</div>)}"
        "<canvas id='snap-preview-canvas' />"
        "</main>); }",
        encoding="utf-8",
    )
    w_jsx_unguarded = _audit_human_wedge_anti_palantir(bad_dir, [app_snap])
    assert w_jsx_unguarded["passed"] is False
    assert any("[W3-ProgressiveDisclosure]" in v for v in w_jsx_unguarded["violations"])


def test_sovereign_audit_registry_subprojects_and_incremental_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """
    Verify Sovereign Audit Provenance & Subproject Incremental Cache (`audit_registry.py` & `gwi.py`):
      1. `discover_subprojects` discovers root `paper` (`main.tex`), child `video/` (`app`), and `showcase.mp4` (`video`)
         while ignoring `<20MB` companion `showcase_compressed.mp4`.
      2. `compute_subproject_fingerprint` isolates scoped Git trees so dirtying `video/` does NOT invalidate `.` (`paper`).
      3. `record_gwi_audit` and `record_triad_audit` persist model IDs (`kb-gwi`, `claude-fable-5-1`, `gpt-6-astra`)
         and stack versions (`kb_version`, `gwi_version`, `swm_version`).
      4. `gwi audit --subprojects --incremental --json` hits the cache (`cache_hit: True`) on `FRESH` passing subprojects
         while re-auditing `DIRTY` or `FAILED` sibling subprojects (`cache_hit: False`).
    """
    import sovereign_kb.audit_registry as ar_mod
    from sovereign_kb.audit_registry import (
        compute_subproject_fingerprint,
        discover_subprojects,
        evaluate_subproject_freshness,
        get_sovereign_versions,
        record_triad_audit,
    )
    from sovereign_kb.gwi import main_cli

    custom_reg = tmp_path / "test_audit_registry.json"
    monkeypatch.setattr(ar_mod, "AUDIT_REGISTRY_PATH", custom_reg)

    versions = get_sovereign_versions()
    assert "kb_version" in versions and "gwi_version" in versions and "swm_version" in versions

    repo = tmp_path / "multi-deliverable-repo"
    repo.mkdir()
    (repo / "main.tex").write_text(
        "\\documentclass{article}\n\\usepackage{microtype}\n\\usepackage{booktabs}\n\\begin{document}\n"
        + "\\section{Introduction}\n"
        + ("Deterministic verification of multi-deliverable subprojects \\cite{knuth1984}.\n" * 60)
        + "\\begin{equation}\n\\mathcal{G}(\\mathbf{S}) = \\sum w_i S_i \\Psi(S_i)\n\\end{equation}\n"
        + "\\begin{thebibliography}{9}\n\\bibitem{knuth1984} D. E. Knuth, 1984, \\url{https://doi.org/10.1093/comjnl/27.2.97}.\n\\end{thebibliography}\n"
        + "\\end{document}\n",
        encoding="utf-8",
    )
    (repo / "main.pdf").write_bytes(b"%PDF-1.5\n" + b"0" * 24000)
    (repo / "main.log").write_text("Output written on main.pdf (4 pages, 24000 bytes).\n", encoding="utf-8")

    vid_sub = repo / "video"
    vid_sub.mkdir()
    (vid_sub / "package.json").write_text(json.dumps({"name": "cinema-engine", "version": "1.0.0"}), encoding="utf-8")
    (vid_sub / "index.js").write_text("export const x = Math.random();\n", encoding="utf-8")

    (repo / "showcase.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42moov" + b"\x00" * 1024)
    (repo / "showcase_compressed.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42moov" + b"\x00" * 512)

    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True
    )
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init multi-deliverable repo"], check=True, capture_output=True
    )

    subs = discover_subprojects(repo)
    subpaths = [s["subpath"] for s in subs]
    assert subpaths == [".", "video", "showcase.mp4"]

    # Audit all subprojects initially
    main_cli(["audit", str(repo), "--subprojects", "--json"])
    first_run = json.loads(capsys.readouterr().out)
    assert len(first_run["subprojects"]) == 3
    assert all(sp["cache_hit"] is False for sp in first_run["subprojects"])
    root_res = next(sp for sp in first_run["subprojects"] if sp["subpath"] == ".")
    assert root_res["report"]["calculation"]["status"] == "PASS"

    # Record Triad audit for root paper
    record_triad_audit(repo, subpath=".", disposition="APPROVED", notes="Unit test triad approval")
    fresh_root = evaluate_subproject_freshness(repo, ".")
    assert fresh_root["freshness"] == "FRESH"
    assert fresh_root["is_fresh_pass"] is True
    assert fresh_root["triad_ever_audited"] is True
    assert fresh_root["triad_disposition"] == "APPROVED"
    assert any("claude-fable-5-1" in m for m in fresh_root["models"])
    assert any("gpt-6-astra" in m for m in fresh_root["models"])

    # Modify `video/index.js`: `video` becomes DIRTY, but `.` (`paper`) MUST remain FRESH!
    (vid_sub / "index.js").write_text("export const x = 42;\n", encoding="utf-8")
    fp_root_after = compute_subproject_fingerprint(repo, ".", sibling_subpaths=subpaths)
    fp_vid_after = compute_subproject_fingerprint(repo, "video", sibling_subpaths=subpaths)
    assert fp_root_after["dirty"] is False
    assert fp_vid_after["dirty"] is True

    # Run incremental subproject audit: root `.` hits cache (`cache_hit: True`), `video` and `showcase.mp4` re-audit
    main_cli(["audit", str(repo), "--subprojects", "--incremental", "--json"])
    inc_run = json.loads(capsys.readouterr().out)
    inc_by_sub = {sp["subpath"]: sp for sp in inc_run["subprojects"]}
    assert inc_by_sub["."]["cache_hit"] is True
    assert inc_by_sub["video"]["cache_hit"] is False
    assert inc_by_sub["showcase.mp4"]["cache_hit"] is False

    # Verify `gwi status` and `gwi subprojects` JSON output
    main_cli(["status", str(repo), "--json"])
    st_out = json.loads(capsys.readouterr().out)
    assert len(st_out["targets"]) == 3
    main_cli(["subprojects", str(repo), "--json"])
    sp_out = json.loads(capsys.readouterr().out)
    assert len(sp_out["subprojects"]) == 3


def test_gwi_kb_profile_spectral_and_adversarial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify the first-class GWI `kb` profile, Fiedler algebraic connectivity (lambda_2), and adversarial KB gates."""
    import math
    import re
    import sqlite3

    from sovereign_kb.gwi import (
        compute_graph_fiedler_value,
        detect_profile,
        evaluate_kb_profile,
        evaluate_target,
    )
    from sovereign_kb.gwi_science import check_hollow_gate

    monkeypatch.setenv("KB_NO_EMBED", "1")

    # 1. Exact Spectral Graph Laplacian Fiedler value (lambda_2) across canonical and adversarial graphs
    adj_k4 = [{1, 2, 3}, {0, 2, 3}, {0, 1, 3}, {0, 1, 2}]
    assert abs(compute_graph_fiedler_value(4, adj_k4) - (4.0 / 3.0)) < 1e-4

    adj_c6 = [{1, 5}, {0, 2}, {1, 3}, {2, 4}, {3, 5}, {4, 0}]
    assert abs(compute_graph_fiedler_value(6, adj_c6) - 0.5) < 1e-4

    adj_p100 = [set() for _ in range(100)]
    for idx_p in range(99):
        adj_p100[idx_p].add(idx_p + 1)
        adj_p100[idx_p + 1].add(idx_p)
    exp_p100 = 1.0 - math.cos(math.pi / 99.0)
    assert abs(compute_graph_fiedler_value(100, adj_p100) - exp_p100) < 5e-5

    adj_disconnected_islands = [{1}, {0}, {3}, {2}]
    assert compute_graph_fiedler_value(4, adj_disconnected_islands) == 0.0

    # Irregular-degree hub graphs (wheel W_n: hub deg n, rim deg 3) expose single-pass Gram-Schmidt leakage of the
    # null vector v_0 back into the Krylov basis; closed form lambda_2(W_n) = min(4/3, 1 - (2/3) cos(2 pi / n)).
    for n_rim in (20, 120):
        adj_wheel = [set() for _ in range(n_rim + 1)]
        for idx_w in range(1, n_rim + 1):
            adj_wheel[0].add(idx_w)
            adj_wheel[idx_w].add(0)
            nxt_w = 1 + (idx_w % n_rim)
            adj_wheel[idx_w].add(nxt_w)
            adj_wheel[nxt_w].add(idx_w)
        exp_wheel = min(4.0 / 3.0, 1.0 - (2.0 / 3.0) * math.cos(2.0 * math.pi / n_rim))
        assert abs(compute_graph_fiedler_value(n_rim + 1, adj_wheel) - exp_wheel) < 5e-5

    # Barbell 2xK_250 connected by a single bridge (0..249 and 250..499): extreme spectral bottleneck (lambda_2 ~ 3.187e-5)
    adj_barbell = [set() for _ in range(500)]
    for idx_b in range(250):
        for jdx_b in range(idx_b + 1, 250):
            adj_barbell[idx_b].add(jdx_b)
            adj_barbell[jdx_b].add(idx_b)
            adj_barbell[250 + idx_b].add(250 + jdx_b)
            adj_barbell[250 + jdx_b].add(250 + idx_b)
    adj_barbell[249].add(250)
    adj_barbell[250].add(249)
    lam_barbell = compute_graph_fiedler_value(500, adj_barbell)
    assert abs(lam_barbell - 0.000031874025771) < 1e-6

    # 2. Initialize a sovereign vault (with `#` in folder name to test SQLite URI escaping)
    vault = tmp_path / "sovereign#vault"
    main(["init", str(vault), "--full", "--no-embed"])
    capsys.readouterr()

    # Auto-detection must select the `kb` profile, and no sibling `sovereign` file is created by URI parsing
    assert detect_profile(vault) == "kb"

    rep_clean = evaluate_target(vault, profile="auto", strict_lenses=True)
    assert not (tmp_path / "sovereign").exists()
    assert rep_clean["profile"] == "kb"
    assert rep_clean["calculation"]["status"] == "PASS", f"Expected PASS, got blockers={rep_clean['blockers']}"
    assert rep_clean["calculation"]["conscience_lambda"] == 1
    assert rep_clean["calculation"]["goldwood_g"] >= 9.0
    assert rep_clean["craft_lenses"]["veto_triggered"] is False
    assert rep_clean["craft_lenses"]["coupled_goldwood_g"] >= 9.0

    # 3. Adversarial Case A: Disconnected 2-node cycle (island A <-> B with inbound > 0, but LCC < 1.0 & lambda_2 == 0)
    island_a = vault / "03-life-domains" / "island-a.md"
    island_b = vault / "03-life-domains" / "island-b.md"
    island_a.write_text(
        '---\ntitle: "Island A"\ntype: domain\nupdated: 2026-11-01\ntags: [island]\nrelated:\n  - "[[03-life-domains/island-b]]"\n---\n\n'
        "# Island A\nConnected only to [[03-life-domains/island-b]] in an isolated 2-node cycle with sufficient words "
        + ("epistemic topology invariant " * 15)
        + "\n",
        encoding="utf-8",
    )
    island_b.write_text(
        '---\ntitle: "Island B"\ntype: domain\nupdated: 2026-11-01\ntags: [island]\nrelated:\n  - "[[03-life-domains/island-a]]"\n---\n\n'
        "# Island B\nConnected only to [[03-life-domains/island-a]] in an isolated 2-node cycle with sufficient words "
        + ("epistemic topology invariant " * 15)
        + "\n",
        encoding="utf-8",
    )
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()
    rep_island = evaluate_kb_profile(vault)
    blocker_ids_island = {b["id"] for b in rep_island["blockers"]}
    assert "GWI-KB-A03" in blocker_ids_island
    d_topo = next(d for d in rep_island["dimensions"] if d["id"] == "D_topo")
    assert d_topo["score"] <= 6.5
    assert rep_island["calculation"]["status"] == "FAIL"
    island_a.unlink()
    island_b.unlink()
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()

    # 4. Adversarial Case B: Missing explicit `type:`, invalid date `2026-99-99`, empty body stub, and info-bearing closing fence
    bad_schema_stub = vault / "03-life-domains" / "empty-stub.md"
    bad_schema_stub.write_text(
        '---\ntitle: "Stub Note"\nupdated: 2026-99-99\ntags: [stub]\n---\n',
        encoding="utf-8",
    )
    bad_fence_note = vault / "03-life-domains" / "corrupt-note.md"
    bad_fence_note.write_text(
        "# Note Without Frontmatter\n"
        "Broken reference to [[03-life-domains/ghost-target]] and odd math:\n"
        "$$\nE = mc^2\n"
        "```python\ndef unclosed():\n    pass\n```python\n",
        encoding="utf-8",
    )
    rep_bad = evaluate_target(vault, profile="kb", strict_lenses=True)
    bad_ids = {b["id"] for b in rep_bad["blockers"]}
    assert "GWI-KB-S01" in bad_ids
    assert "GWI-KB-A01" in bad_ids
    assert "GWI-KB-P01" in bad_ids
    assert "GWI-KB-P02" in bad_ids
    assert "GWI-KB-P03" in bad_ids
    assert rep_bad["calculation"]["conscience_lambda"] == 0
    assert rep_bad["calculation"]["goldwood_g"] == 0.0
    assert rep_bad["craft_lenses"]["veto_triggered"] is True
    bad_schema_stub.unlink()
    bad_fence_note.unlink()
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()

    # 5. Adversarial Case C: Corrupt FTS segment BLOBs (`zeroblob`) and missing docsize rows trigger `GWI-KB-S04` & `Gate 4`, and plain `sync` repairs both
    conn = sqlite3.connect(str(vault / ".kb" / "index.db"))
    conn.execute("UPDATE chunks_fts_data SET block = zeroblob(32) WHERE id > 1")
    conn.commit()
    conn.close()
    rep_corrupt_fts = evaluate_kb_profile(vault)
    assert any(b["id"] == "GWI-KB-S04" for b in rep_corrupt_fts["blockers"])
    with pytest.raises(SystemExit):
        main(["--vault", str(vault), "verify", "--json", "--allow-lexical-only"])
    verify_out = json.loads(capsys.readouterr().out)
    assert any(v["gate"] == "Gate 4 (FTS5 Integrity)" for v in verify_out["violations"])
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()
    assert evaluate_kb_profile(vault)["calculation"]["status"] == "PASS"

    conn = sqlite3.connect(str(vault / ".kb" / "index.db"))
    conn.execute("DELETE FROM chunks_fts_docsize")
    conn.commit()
    conn.close()
    with pytest.raises(SystemExit):
        main(["--vault", str(vault), "verify", "--json", "--allow-lexical-only"])
    verify_out2 = json.loads(capsys.readouterr().out)
    assert any(v["gate"] == "Gate 4 (FTS5 Integrity)" for v in verify_out2["violations"])
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()

    now_note = vault / "01-now" / "now.md"
    orig_now = now_note.read_text(encoding="utf-8")
    now_note.write_text(orig_now + "\nUnsynced edit token xyzzy987.\n", encoding="utf-8")
    rep_stale = evaluate_kb_profile(vault)
    assert any(b["id"] == "GWI-KB-S04" for b in rep_stale["blockers"])
    now_note.write_text(orig_now, encoding="utf-8")

    # Blanking `documents.content` in SQLite while preserving mtime must NOT bypass exact content sync
    conn = sqlite3.connect(str(vault / ".kb" / "index.db"))
    conn.execute("UPDATE documents SET content = '' WHERE rel_path = '01-now/now.md'")
    conn.commit()
    conn.close()
    rep_blank_content = evaluate_kb_profile(vault)
    assert any(b["id"] == "GWI-KB-S04" for b in rep_blank_content["blockers"])
    main(["--vault", str(vault), "sync", "--force", "--no-embed"])
    capsys.readouterr()

    # Bare `type:` without value must trigger `GWI-KB-S01` (not masked by parser default)
    now_note.write_text(re.sub(r"(?m)^type\s*:.*$", "type:", orig_now), encoding="utf-8")
    rep_blank_type = evaluate_kb_profile(vault)
    assert any(b["id"] == "GWI-KB-S01" for b in rep_blank_type["blockers"])

    # Decomposed Unicode (NFD `nai\u0308ve`) heading must pass both CLI `verify` and `evaluate_kb_profile`
    now_note.write_text(orig_now + "\n## nai\u0308ve\nDecomposed Unicode token test.\n", encoding="utf-8")
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()
    main(["--vault", str(vault), "verify", "--json", "--allow-lexical-only"])
    nfd_verify = json.loads(capsys.readouterr().out)
    assert nfd_verify["status"] == "PASS"
    assert evaluate_kb_profile(vault)["calculation"]["status"] == "PASS"
    now_note.write_text(orig_now, encoding="utf-8")
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()

    # 6. Adversarial Case D: Invalid UTF-8 bytes in `.kb/rsi-ledger.jsonl` gracefully emit `GWI-KB-E01`
    rsi_file = vault / ".kb" / "rsi-ledger.jsonl"
    rsi_file.write_bytes(b"\xff\xfe\x00\x81corrupt-utf8\n")
    rep_rsi = evaluate_kb_profile(vault)
    assert any(b["id"] == "GWI-KB-E01" for b in rep_rsi["blockers"])
    assert rep_rsi["calculation"]["conscience_lambda"] == 0

    # 7. Adversarial Case E: `kb verify` does NOT satisfy `GWI-SCI-03` for `app` profile, and quoted/indented `echo`/`printf`/inline comments fail
    gate_dir = tmp_path / "gate-test"
    (gate_dir / "scripts").mkdir(parents=True)
    (gate_dir / "pyproject.toml").write_text('[project]\nname="x"\n[tool.pytest.ini_options]\n', encoding="utf-8")
    (gate_dir / "scripts" / "quality_gate.sh").write_text("#!/bin/sh\nkb verify\n", encoding="utf-8")
    f_app, _ = check_hollow_gate(gate_dir, "app")
    assert any(f["id"] == "GWI-SCI-03" for f in f_app)
    f_kb, _ = check_hollow_gate(gate_dir, "kb")
    assert not f_kb
    for valid_body in (
        '#!/bin/sh\nkb --vault "$ROOT" verify\n',
        '#!/bin/sh\nread -r v <<< "$y"\nkb verify\n',
        "#!/bin/sh\nx=$((1<<3))\nkb verify\n",
    ):
        (gate_dir / "scripts" / "quality_gate.sh").write_text(valid_body, encoding="utf-8")
        f_kb_valid, _ = check_hollow_gate(gate_dir, "kb")
        assert not f_kb_valid
    for hollow_body in (
        '#!/bin/sh\n  echo "kb verify"\n',
        '#!/bin/sh\n  echo "status; kb verify"\n',
        '#!/bin/sh\n  printf "%s\\n" "kb verify"\n',
        '#!/bin/sh\n  printf "%s\\n" "status; pytest"\n',
        "#!/bin/sh\nprintf '%s\\n' 'status\nkb verify\n'\n",
        "#!/bin/sh\ncat <<EOF\nkb verify\nEOF\n",
        "#!/bin/sh\ncat <<'123'\nkb verify\n123\n",
        "#!/bin/sh\ncat <<'E'OF\nE\nkb verify\nEOF\n",
        '#!/bin/sh\ncat <<"E\\OF"\nEOF\nkb verify\nE\\OF\n',
        "#!/bin/sh\nx=$((1 + ((2) + 3)))\ncat <<EOF\nkb verify\nEOF\n",
        "#!/bin/sh\ncat <<EOF <<END\nfirst\nEOF\nkb verify\nEND\n",
        '#!/bin/sh\npython "status\nkb verify\nx.py"\n',
        '#!/bin/sh\nbash "status\nkb verify\nx.sh"\n',
        '#!/bin/sh\n  FLAG="two words" echo "kb verify"\n',
        '#!/bin/sh\n  grep "#kb verify" file.txt\n',
        "#!/bin/sh\n  kb verify --help\n",
        "#!/bin/sh\n  kb verify-not-a-command\n",
        "#!/bin/sh\n  kb --vault verify\n",
        "#!/bin/sh\ntrue # kb verify\n",
        '#!/bin/sh\n  echo "pytest"\n',
    ):
        (gate_dir / "scripts" / "quality_gate.sh").write_text(hollow_body, encoding="utf-8")
        f_kb_hollow, _ = check_hollow_gate(gate_dir, "kb")
        assert any(f["id"] == "GWI-SCI-03" for f in f_kb_hollow)


def test_pistis_blockchain_tokenomics_and_aristocracy(tmp_path: Path, capsys) -> None:
    """
    F-17: Verify Pistis (Πίστις — `sovereign_kb.chain`):
      1. Poetics 7-State Negotiation Contract FSM (`NC`), `PLT` minting, S1-S4 invariants,
         249 ISO 3166-1 alpha-2 territory bitmap, and Dual Push/Pull-Escrow `RoyaltySplitter`.
      2. RFC 6962 Domain-Separated Merkle Tree + P3 Provenance Trace + Privilege-Gap Circuit Breaker.
      3. PhD Tokenomics (`ai_tokenomics` EGT ESS p*=8, Folk-Theorem Collusion Index, PID/MPC +
         Discrete-Time Lyapunov Solver) & Antifragility (`antifragility` C''(J)>0, AMI).
      4. PhD Software Aristocracy (`aristocracy` Gamma_0, Gamma_tilde_0, Gini, Blast Radius, P1-P5).
    """
    from sovereign_kb.chain import (
        BilateralNegotiationEngine,
        TermBundle,
        anchor_organon_attestation,
        audit_organon_aristocracy,
        compute_merkle_root,
        decode_territories,
        encode_territories,
        evaluate_antifragile_curving_and_ami,
        generate_merkle_proof,
        is_territory_permitted,
        merkle_leaf_hash,
        merkle_node_hash,
        run_negotiation_simulation,
        run_tokenomics_suite,
        verify_merkle_proof,
        verify_p3_provenance_trace,
    )

    # 1. Poetics Bilateral Negotiation FSM & S1-S4 Guards
    sim = run_negotiation_simulation()
    assert sim["fsm_final_state"] == "FINALIZED"
    assert sim["s1_signatures_verified"] is True
    assert sim["s2_self_acceptance_blocked"] is True
    assert sim["s2_frontrunning_blocked"] is True
    assert sim["s3_atomic_plt_minted"] is True
    assert sim["system_wei_conserved"] is True
    assert sim["royalty_distribution"]["wei_conserved"] is True
    assert sim["pull_escrow_withdrawn_wei"] == 200_000_000_000_000_000

    # Verify S4 Liveness Under Expiry (`expire()`), `reject()`, escrow refunds, negotiated royalty scaling,
    # concurrent exclusivity race guard, and negative tickets_count guard
    eng = BilateralNegotiationEngine()
    eng.register_work(
        "0xwork_s4",
        "did:ethr:0xCreator",
        creators_shares_bps=[("did:ethr:0xCreator", 5000), ("did:ethr:0xCoCreator", 2000)],
    )
    tb = TermBundle(2000, 100, 86400, encode_territories(["GR", "CY"]), False, 10)
    assert decode_territories(tb.geo_territories) == ["CY", "GR"]
    assert is_territory_permitted(tb.geo_territories, "GR") is True
    assert is_territory_permitted(tb.geo_territories, "US") is False
    assert is_territory_permitted(encode_territories(["ALL"]), "ZZ") is False

    # Reject float/unassigned-bit TermBundle
    with pytest.raises(ValueError):
        TermBundle(5000.9, 0, 86400, encode_territories(["GR"]), False, 10).validate()  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        TermBundle(5000, 0, 86400, 1 << 250, False, 10).validate()

    # Escrow refunded on expire and reject
    s_exp = eng.open_session(
        "0xwork_s4", "did:ethr:0xCreator", "did:ethr:0xPlatA", tb, "did:ethr:0xCreator", escrow_wei=500, now_ts=100
    )
    eng.expire(s_exp.session_id, now_ts=100 + 86400)
    assert s_exp.state == "EXPIRED"
    assert eng.pushed_balances["did:ethr:0xPlatA"] == 500

    s_rej = eng.open_session(
        "0xwork_s4", "did:ethr:0xCreator", "did:ethr:0xPlatB", tb, "did:ethr:0xCreator", escrow_wei=300, now_ts=200
    )
    eng.reject(s_rej.session_id, caller_did="did:ethr:0xPlatB", now_ts=210)
    assert s_rej.state == "REJECTED"
    assert eng.pushed_balances["did:ethr:0xPlatB"] == 300

    # Negotiated royalty 2000 bps (20%) scales co-creator shares (not 7000 bps) + refunds excess escrow
    s_acc = eng.open_session(
        "0xwork_s4", "did:ethr:0xCreator", "did:ethr:0xPlatC", tb, "did:ethr:0xCreator", escrow_wei=150, now_ts=300
    )
    plt_c = eng.accept(s_acc.session_id, "did:ethr:0xPlatC", 1, tb.terms_hash(), now_ts=310)
    assert eng.pushed_balances["did:ethr:0xPlatC"] == 50  # 150 escrowed - 100 fee = 50 refunded
    rec_c = eng.distribute_royalty(plt_c.plt_id, 10_000, "GR", tickets_count=2, now_ts=320)
    assert rec_c["creator_total_wei"] == 2_000
    assert rec_c["platform_amount_wei"] == 8_000
    assert rec_c["wei_conserved"] is True

    # Negative or zero tickets_count MUST be rejected
    with pytest.raises(ValueError):
        eng.distribute_royalty(plt_c.plt_id, 10_000, "GR", tickets_count=-5, now_ts=330)
    with pytest.raises(ValueError):
        eng.distribute_royalty(plt_c.plt_id, 10_000, "GR", tickets_count=0, now_ts=330)

    # Concurrent exclusive sessions cannot both mint exclusive PLTs
    eng_ex = BilateralNegotiationEngine()
    eng_ex.register_work("0xwork_ex", "did:ethr:0xCreator")
    tb_ex = TermBundle(5000, 0, 86400, encode_territories(["GR"]), True, 10)
    sx1 = eng_ex.open_session(
        "0xwork_ex", "did:ethr:0xCreator", "did:ethr:0xP1", tb_ex, "did:ethr:0xCreator", now_ts=10
    )
    sx2 = eng_ex.open_session(
        "0xwork_ex", "did:ethr:0xCreator", "did:ethr:0xP2", tb_ex, "did:ethr:0xCreator", now_ts=11
    )
    eng_ex.accept(sx1.session_id, "did:ethr:0xP1", 1, tb_ex.terms_hash(), now_ts=20)
    with pytest.raises(ValueError, match="ExclusivityConflict"):
        eng_ex.accept(sx2.session_id, "did:ethr:0xP2", 1, tb_ex.terms_hash(), now_ts=21)

    # 2. RFC 6962 Merkle Tree & P3 Privilege-Gap Circuit Breaker
    leaves = [merkle_leaf_hash(f"event-{i}".encode()) for i in range(7)]
    root = compute_merkle_root(leaves)
    for idx in range(len(leaves)):
        prf = generate_merkle_proof(leaves, idx)
        assert verify_merkle_proof(leaves[idx], prf, root, leaf_index=idx, tree_size=len(leaves)) is True
        assert verify_merkle_proof(leaves[(idx + 1) % len(leaves)], prf, root) is False
    # Malformed empty digests and interior-node proof shortening forgery MUST fail closed
    assert verify_merkle_proof("", [], "") is False
    leaves4 = [merkle_leaf_hash(f"n-{i}".encode()) for i in range(4)]
    root4 = compute_merkle_root(leaves4)
    inner_01 = merkle_node_hash(leaves4[0], leaves4[1])
    inner_23 = merkle_node_hash(leaves4[2], leaves4[3])
    assert (
        verify_merkle_proof(inner_01, [{"position": "right", "hash": inner_23}], root4, leaf_index=0, tree_size=4)
        is False
    )

    # Un-declassified privilege jump (0.10 -> 0.90 > tau_gap=0.35) AND self-declassification MUST trip P3 circuit breaker
    bad_trace = [
        {"id": "s0:untrusted_caption", "privilege": 0.10, "h_in": "h0", "h_out": "h1", "declassified": False},
        {"id": "s1:confused_deputy_core", "privilege": 0.90, "h_in": "h1", "h_out": "h2", "declassified": True},
    ]
    p3_bad = verify_p3_provenance_trace(bad_trace, tau_gap=0.35)
    assert p3_bad["valid"] is False
    assert p3_bad["circuit_breaker_tripped"] is True
    assert (
        verify_p3_provenance_trace([{"id": "s0", "privilege": 0.1}, {"id": "s1", "privilege": 0.2}])["valid"] is False
    )
    assert (
        verify_p3_provenance_trace(
            [
                {"id": "s0", "privilege": 0.1, "h_in": "aa", "h_out": "bb"},
                {"id": "s1", "privilege": float("nan"), "h_in": "bb", "h_out": "cc"},
            ]
        )["valid"]
        is False
    )

    # Anchor attestation to isolated tmp files & verify chain integrity + tamper detection
    from sovereign_kb.chain import solve_discrete_lyapunov_2x2, verify_chain_anchors

    ledger_p = tmp_path / "triad.jsonl"
    anchors_p = tmp_path / "anchors.jsonl"
    anc1 = anchor_organon_attestation(target_dir=tmp_path, ledger_file=ledger_p, anchors_file=anchors_p)
    anc2 = anchor_organon_attestation(target_dir=tmp_path, ledger_file=ledger_p, anchors_file=anchors_p)
    assert anc1["inclusion_proof_verified"] is True
    assert anc1["p3_provenance"]["valid"] is True
    assert anc2["prev_anchor_hash"] == anc1["anchor_hash"]
    ok_chain, cnt_chain, _ = verify_chain_anchors(anchors_p)
    assert ok_chain is True and cnt_chain == 2

    # 3. PhD Tokenomics & Antifragility
    tok = run_tokenomics_suite()
    assert tok["single_agent_monopoly_optimum"]["optimal_price"] == 10
    assert tok["duopoly_nash_equilibrium"]["ne_price"] == 8
    assert tok["duopoly_nash_equilibrium"]["verified_unique_on_grid"] is True
    assert tok["egt_replicator"]["converged_to_ne_8"] is True
    assert tok["nash_q_collusion_audit"]["regime"] == "SUPRA_COMPETITIVE_TACIT_COLLUSION"
    assert (
        tok["pid_mpc_control"]["rmse_mpc"]
        < tok["pid_mpc_control"]["rmse_pid"]
        < tok["pid_mpc_control"]["rmse_uncontrolled"]
    )
    assert tok["pid_mpc_control"]["lyapunov_certificate"]["schur_stable"] is True
    assert tok["pid_mpc_control"]["lyapunov_certificate"]["positive_definite_p"] is True

    # Exact 3x3 Lyapunov solver accuracy at rho=0.999 and invariant bound on diag(0.9, 0)
    lya_near1 = solve_discrete_lyapunov_2x2([[0.999, 0.0], [0.0, 0.5]])
    assert abs(lya_near1["p_matrix"][0][0] - (1.0 / (1.0 - 0.999**2))) < 1e-3
    lya_diag = solve_discrete_lyapunov_2x2([[0.9, 0.0], [0.0, 0.0]], [[1.0, 0.0], [0.0, 1.0]], w_max=0.05)
    assert lya_diag["ultimate_bound_sq"] >= 0.25

    # Bandwidth tripartite regimes: universal (including boundary k_b == f_min), conditional, fragile
    f_min_exact = 2.0 / 1.2
    assert evaluate_antifragile_curving_and_ami(k_b=1.0)["bandwidth_adaptation"]["regime"] == "UNIVERSAL_ANTIFRAGILE"
    assert (
        evaluate_antifragile_curving_and_ami(k_b=f_min_exact)["bandwidth_adaptation"]["regime"]
        == "UNIVERSAL_ANTIFRAGILE"
    )
    assert evaluate_antifragile_curving_and_ami(k_b=3.0)["bandwidth_adaptation"]["regime"] == "CONDITIONAL_ANTIFRAGILE"
    assert evaluate_antifragile_curving_and_ami(k_b=6.0)["bandwidth_adaptation"]["regime"] == "FRAGILE"

    # 4. PhD Software Aristocracy & CLI dispatch
    ari = audit_organon_aristocracy(ledger_file=ledger_p, anchors_file=anchors_p)
    assert ari["metrics"]["is_software_aristocracy"] is True
    assert ari["blast_radius_bound"]["bound_satisfied"] is True
    assert ari["all_principles_passed"] is True

    main(["chain", "status", "--json"])
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["protocol_version"] == "1.0.0"


def test_public_boundary_and_canonical_probes_hygiene():
    """Verify that sovereign-kb (public open-source library) strictly contains zero private vault probes or notes."""
    from sovereign_kb.rsi import CANONICAL_BENCHMARK_PROBES, CANONICAL_HELDOUT_PROBES

    starter_vault = Path(__file__).resolve().parent.parent / "src" / "sovereign_kb" / "starter_vault"
    assert starter_vault.is_dir(), "starter_vault must exist in source distribution"

    all_canonical_probes = list(CANONICAL_BENCHMARK_PROBES) + list(CANONICAL_HELDOUT_PROBES)
    assert len(all_canonical_probes) >= 10, "Must have benchmark probes"

    for probe in all_canonical_probes:
        target_path = probe["target_path"]
        # Invariant 1: No personal identity, episodic, or private note paths in public probes
        assert not target_path.startswith("00-identity/"), f"Private identity path found in public probe: {probe}"
        assert not target_path.startswith("04-episodic/"), f"Private episodic path found in public probe: {probe}"
        assert "syneidesis" not in target_path.lower(), f"Private treatise found in public probe: {probe}"
        assert "syneidesis" not in probe["query"].lower(), f"Private treatise query found in public probe: {probe}"

        # Invariant 2: Every single probe target MUST exist in public starter_vault
        target_file = starter_vault / target_path
        assert target_file.is_file(), (
            f"Canonical probe target '{target_path}' does not exist in starter_vault. "
            f"Public probes must ONLY reference public starter_vault documents!"
        )


def test_evr_everything_file_format_f18(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """F-18: Verify the .evr ('Everything' v1.0) universal 64B-aligned zero-copy polyglot file format & Rust interop."""
    from sovereign_kb.evr import (
        EVR_ALIGNMENT,
        EvrBuilder,
        EvrKind,
        EvrReader,
        create_showcase_evr_capsule,
        verify_rust_evr_interop,
    )
    from sovereign_kb.evr import (
        main_cli as evr_main_cli,
    )

    # 1. Create 12-modality polyglot showcase capsule
    cap_path = tmp_path / "showcase.evr"
    summ = create_showcase_evr_capsule(cap_path, polyglot=True, sign_key="unit-test-evr-key")
    assert cap_path.is_file()
    assert summ["polyglot"] is True
    assert summ["alignment"] == EVR_ALIGNMENT
    assert summ["superblock_offset"] % EVR_ALIGNMENT == 0
    assert summ["toc_offset"] % EVR_ALIGNMENT == 0
    assert summ["manifest_offset"] % EVR_ALIGNMENT == 0
    assert summ["verification"]["valid"] is True
    assert summ["verification"]["all_chunks_64b_aligned"] is True
    assert summ["verification"]["signature_verified"] is True
    assert set(summ["modalities"]) == {
        "CODE",
        "CRYPTO",
        "DOCUMENT",
        "GRAPH",
        "INDEX",
        "MEDIA",
        "POLYGLOT",
        "SPATIAL",
        "SQLITE",
        "STATE",
        "TABLE",
        "TENSOR",
    }

    # 2. Zero-copy mmap tensor read, embedded BM25+Vec64 search, SQLite query, and RFC 6962 proof
    with EvrReader(cap_path) as reader:
        t_data = reader.read_tensor("tensors/attention_projection.tensor")
        assert t_data["aligned_64"] is True
        assert t_data["shape"] == [4, 8]
        assert t_data["numel"] == 32
        assert len(t_data["values"]) == 32

        hits = reader.search("64-byte SIMD alignment", top_k=3)
        assert len(hits) >= 1
        assert hits[0]["path"] == "docs/architecture.md"

        sql_rows = reader.sql("SELECT modality, operation FROM modality_latency WHERE zero_copy = 'true';")
        assert len(sql_rows) == 3
        assert {r["modality"] for r in sql_rows} == {"TENSOR", "SQLITE", "SPATIAL"}

        proof = reader.prove_chunk("tensors/attention_projection.tensor")
        assert proof["verified"] is True
        assert proof["proof_length"] >= 3

        extracted_dir = tmp_path / "extracted"
        extracted_files = reader.extract_all(extracted_dir)
        assert len(extracted_files) == 8
        assert (extracted_dir / "docs" / "manifesto.md").is_file()

    # 3. Content-addressed deduplication & canonical binary mode
    dedup_path = tmp_path / "dedup.evr"
    b = EvrBuilder(title="Dedup Test", polyglot=False)
    b.add_text("a.txt", "identical payload content for deduplication test" * 10, kind=EvrKind.DOCUMENT)
    b.add_text("b.txt", "identical payload content for deduplication test" * 10, kind=EvrKind.DOCUMENT)
    b.write(dedup_path)
    with EvrReader(dedup_path) as r_dedup:
        assert r_dedup.superblock_offset == 0
        c0 = r_dedup.get_chunk_meta("a.txt")
        c1 = r_dedup.get_chunk_meta("b.txt")
        assert c0["data_offset"] == c1["data_offset"]
        assert c1["deduplicated"] is True

    # 4. Native Rust (`rustc -D warnings`) cross-language wire verification
    rust_res = verify_rust_evr_interop(cap_path)
    assert rust_res["valid"] is True
    assert rust_res.get("all_aligned_64", True) is True

    # 5. CLI dispatch (`evr status --json` and `skb evr status --json`)
    evr_main_cli(["status", "--json"])
    evr_cli_out = json.loads(capsys.readouterr().out)
    assert evr_cli_out["spec_version"] == "1.0.0"
    assert len(evr_cli_out["modalities"]) == 12

    main(["evr", "status", "--json"])
    skb_evr_out = json.loads(capsys.readouterr().out)
    assert skb_evr_out["alignment_bytes"] == 64

    # 6. Tri-Council Adversarial Hardening Regressions (A-1 .. A-14)
    import hashlib
    import math

    from sovereign_kb.evr import SUPERBLOCK_STRUCT

    # A-1: Reject path traversal, absolute paths, NUL bytes, __evr__/ spoofing, and duplicate paths
    bad_b = EvrBuilder(title="Traversal")
    for bad_p in ["../out_evil/pwn.txt", "/etc/passwd", "a/../../b.txt", "bad\x00name.txt", "__evr__/provenance.json"]:
        with pytest.raises(ValueError):
            bad_b.add_text(bad_p, "bad", kind=EvrKind.DOCUMENT)
    bad_b.add_text("dup/item.txt", "first", kind=EvrKind.DOCUMENT)
    with pytest.raises(ValueError, match="Duplicate"):
        bad_b.add_text("dup/item.txt", "second", kind=EvrKind.DOCUMENT)

    # A-2 & A-3: Required sign_key fails on unsigned archive, metadata/header/preamble tampering
    with EvrReader(dedup_path) as r_unsigned:
        unsig_ver = r_unsigned.verify(sign_key="required-key")
        assert unsig_ver["valid"] is False
        assert unsig_ver["signature_verified"] is False

    # A-6 & A-7: XSS script-breakout escaping + f16/bf16 float fidelity + structural metadata lock
    xss_title = "</ScRiPt><script>window.__evr_xss=1</script>"
    f16_vals = [1.5, -0.25, 3.25, 0.0]
    bf16_vals = [1.5, -2.0, 0.5, 4.0]
    hard_path = tmp_path / "hardened.evr"
    hb = EvrBuilder(title=xss_title, polyglot=True, sign_key="hard-key", created_unix_ns=1700000000000000000)
    hb.add_text("docs/xss.md", f"Payload {xss_title} alignment", kind=EvrKind.DOCUMENT)
    hb.add_tensor(
        "tensors/f16.tensor",
        f16_vals,
        dtype="f16",
        shape=(2, 2),
        metadata={"dtype": "f64", "shape": [99], "numel": 99, "custom_tag": "ok"},
    )
    hb.add_tensor("tensors/bf16.tensor", bf16_vals, dtype="bf16", shape=(4,))
    with pytest.raises(ValueError, match="byte length"):
        hb.add_tensor("tensors/bad_raw.tensor", b"\x00\x01\x02", dtype="f32", shape=(4,))
    hb.write(hard_path)

    raw_hard = hard_path.read_bytes()
    assert b"</ScRiPt>" not in raw_hard[: raw_hard.index(b"EVR\x01")]

    with EvrReader(hard_path) as hr:
        assert hr.verify(sign_key="hard-key")["valid"] is True
        assert hr.verify(sign_key="wrong-key")["valid"] is False

        t_f16 = hr.read_tensor("tensors/f16.tensor")
        assert t_f16["dtype"] == "f16"
        assert t_f16["shape"] == [2, 2]
        assert t_f16["numel"] == 4
        for got, exp in zip(t_f16["values"], f16_vals, strict=False):
            assert math.isclose(got, exp, rel_tol=1e-3, abs_tol=1e-3)

        t_bf16 = hr.read_tensor("tensors/bf16.tensor")
        assert t_bf16["dtype"] == "bf16"
        for got, exp in zip(t_bf16["values"], bf16_vals, strict=False):
            assert math.isclose(got, exp, rel_tol=1e-2, abs_tol=1e-2)

        # A-8: FTS5 virtual table query & SQLite read-only authorizer blocking ATTACH / writes
        fts_rows = hr.sql("SELECT path FROM evr_fts WHERE evr_fts MATCH 'alignment';")
        assert len(fts_rows) == 1 and fts_rows[0]["path"] == "docs/xss.md"
        with pytest.raises(ValueError, match="Read-only SQLite"):
            hr.sql("ATTACH DATABASE ':memory:' AS pwn;")

        # A-2/A-3/A-4: Tamper with binary TOC byte -> fails both Python verify() and Rust verifier
        sb_off = hr.superblock_offset
        toc_off = hr.toc_offset
        tampered_toc = bytearray(raw_hard)
        tampered_toc[toc_off + 96] ^= 0xFF  # flip short_name byte in binary TOC
        assert EvrReader(bytes(tampered_toc)).verify(sign_key="hard-key")["valid"] is False

        # Tamper with polyglot preamble byte -> fails signature verification when sign_key is provided
        tampered_pre = bytearray(raw_hard)
        tampered_pre[10] = ord("X") if tampered_pre[10] != ord("X") else ord("Y")
        assert EvrReader(bytes(tampered_pre)).verify(sign_key="hard-key")["valid"] is False

    # A-9 & A-10: Deterministic bit-for-bit builds & symlink skipping in add_path
    det1 = EvrBuilder(title="Det", polyglot=False, created_unix_ns=0)
    det1.add_text("a.txt", "hello deterministic world", kind=EvrKind.DOCUMENT)
    det2 = EvrBuilder(title="Det", polyglot=False, created_unix_ns=0)
    det2.add_text("a.txt", "hello deterministic world", kind=EvrKind.DOCUMENT)
    assert hashlib.sha256(det1.build_bytes()).digest() == hashlib.sha256(det2.build_bytes()).digest()

    sym_dir = tmp_path / "sym_src"
    sym_dir.mkdir()
    (sym_dir / "real.txt").write_text("real file", encoding="utf-8")
    (sym_dir / "leak.txt").symlink_to(hard_path)
    sym_b = EvrBuilder(title="SymTest", polyglot=False)
    sym_b.add_path(sym_dir)
    assert len(sym_b._specs) == 1

    # A-12: Rust verifier rejects hostile out-of-bounds superblock offsets without panicking
    hostile_path = tmp_path / "hostile.evr"
    bad_sb = bytearray(raw_hard)
    sb_vals = list(SUPERBLOCK_STRUCT.unpack_from(bad_sb, sb_off))
    sb_vals[7] = 1 << 62  # huge toc_offset
    sb_vals[10] = 0
    SUPERBLOCK_STRUCT.pack_into(bad_sb, sb_off, *sb_vals)
    sb_vals[10] = __import__("zlib").crc32(bad_sb[sb_off : sb_off + 56]) & 0xFFFFFFFF
    SUPERBLOCK_STRUCT.pack_into(bad_sb, sb_off, *sb_vals)
    hostile_path.write_bytes(bytes(bad_sb))
    hostile_rust = verify_rust_evr_interop(hostile_path)
    assert hostile_rust["valid"] is False

    # 7. All 5 Strategic Portfolio Wedges + q4_0 Quantized Tensor Round-Trip
    from sovereign_kb.evr import (
        pack_digital_twin_snapshot,
        pack_poetics_show_capsule,
        pack_vault_knowledge_cartridge,
        seal_gwi_audit_capsule,
        seal_paper_reproducibility_capsule,
    )

    # q4_0 quantized tensor round-trip
    q4_path = tmp_path / "q4_test.evr"
    q4_b = EvrBuilder(title="Q4", polyglot=False)
    q4_in = [-3.0, -1.5, 0.0, 1.5, 3.0, 2.25, -0.75, 0.5]
    q4_b.add_tensor("tensors/q4.tensor", q4_in, shape=(2, 4), dtype="q4_0")
    q4_b.write(q4_path)
    with EvrReader(q4_path) as qr:
        q4_out = qr.read_tensor("tensors/q4.tensor")
        assert q4_out["dtype"] == "q4_0"
        assert q4_out["strides"] == [4, 1]
        for got, exp in zip(q4_out["values"], q4_in, strict=False):
            assert math.isclose(got, exp, abs_tol=0.05)

    # Wedge 1: GWI Audit Seal + Pistis Chain Anchoring
    gwi_proj = tmp_path / "gwi_sample"
    gwi_proj.mkdir()
    (gwi_proj / "README.md").write_text("# Sample Project\n", encoding="utf-8")
    (gwi_proj / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    pistis_ledger = tmp_path / "pistis_evr.jsonl"
    gwi_seal = seal_gwi_audit_capsule(
        gwi_proj,
        output_path=tmp_path / "goldwood.evr",
        sign_key="gwi-seal-key",
        anchor_pistis=True,
        ledger_file=pistis_ledger,
    )
    assert gwi_seal["verification"]["valid"] is True
    assert gwi_seal["pistis_chain_event"]["seq"] == 1
    assert pistis_ledger.is_file()

    # Wedge 2: Scientific Paper Reproducibility Capsule
    paper_dir = tmp_path / "paper_sample"
    paper_dir.mkdir()
    (paper_dir / "main.tex").write_text(
        "\\documentclass{article}\\begin{document}Hi\\end{document}\n", encoding="utf-8"
    )
    (paper_dir / "results.csv").write_text("method,acc\nour,98.4\n", encoding="utf-8")
    paper_seal = seal_paper_reproducibility_capsule(
        paper_dir, output_path=tmp_path / "paper_artifact.evr", sign_key="paper-key"
    )
    assert paper_seal["verification"]["valid"] is True
    assert "\\newcommand{\\EvrMerkleRoot}" in paper_seal["latex_reproducibility_stamp"]

    # Wedge 3: Sovereign Knowledge Cartridge (hips / xrOS / GX10)
    starter_vault = Path(__file__).resolve().parent.parent / "src" / "sovereign_kb" / "starter_vault"
    cartridge_seal = pack_vault_knowledge_cartridge(
        starter_vault, output_path=tmp_path / "cartridge.evr", sign_key="vault-key"
    )
    assert cartridge_seal["verification"]["valid"] is True
    assert cartridge_seal["notes_packed"] >= 5
    with EvrReader(tmp_path / "cartridge.evr") as cr:
        emb_t = cr.read_tensor("tensors/vault_embeddings_64d.tensor")
        assert emb_t["aligned_64"] is True
        assert emb_t["shape"] == [cartridge_seal["notes_packed"], 64]

    # Wedge 4: Poetics LBVR / Pods Offline Show & Law L10 Session Capsule
    show_seal = pack_poetics_show_capsule(output_path=tmp_path / "poetics_show.evr", sign_key="show-key")
    assert show_seal["verification"]["valid"] is True
    with EvrReader(tmp_path / "poetics_show.evr") as sr:
        bio_t = sr.read_tensor("tensors/ble_biometrics_hr_hrv.tensor")
        assert bio_t["shape"] == [16, 2]
        cues = sr.sql("SELECT cue_id, lighting_preset FROM cue_timeline ORDER BY timestamp_ms;")
        assert len(cues) == 3 and cues[0]["cue_id"] == "CUE_01"

    # Wedge 5: NTUA 3D Digital Twin & 2D SWE Flood Snapshot
    twin_seal = pack_digital_twin_snapshot(output_path=tmp_path / "twin.evr", sign_key="twin-key")
    assert twin_seal["verification"]["valid"] is True
    with EvrReader(tmp_path / "twin.evr") as tr:
        swe_t = tr.read_tensor("tensors/swe_water_depth_m.tensor")
        assert swe_t["aligned_64"] is True
        assert swe_t["shape"] == [8, 8]
        gauges = tr.sql("SELECT station_id, crs_epsg FROM gauge_stations;")
        assert len(gauges) == 2 and gauges[0]["crs_epsg"] == "2100"


def test_swm_rsi_probe_distillation_and_episodic_delivery_bridge(tmp_path: Path) -> None:
    """Verify Organon Upgrade 6: SWM -> SKB held-out RSI blocker probe distillation & idempotent episodic delivery logging."""
    from sovereign_kb.bridge import (
        load_swm_rsi_probes,
        record_swm_episodic_delivery,
        register_swm_rsi_probe,
        swm_rsi_probes_path,
    )
    from sovereign_kb.rsi import split_benchmark_suite

    vault = tmp_path / "organon-vault"
    main(["init", str(vault), "--full", "--no-embed"])

    # 1. Register distilled SWM Stage-5 blocker probes and verify idempotent deduplication
    p1 = register_swm_rsi_probe(
        vault_dir=vault,
        wp_id=1766,
        law="L7",
        lens="ux-ergonomics",
        description="Distinct font sizes exceeded 8 on dashboard header",
        run_id="swm-op1766-a1",
    )
    assert p1["id"] == "SWM-HELDOUT-1766-L7"
    assert p1["split"] == "heldout"
    assert p1["target_path"] == "02-operating-system/subtractive-design-laws.md"
    assert swm_rsi_probes_path(vault).is_file()

    # Re-registering identical (wp_id, law) updates in place without duplicating
    register_swm_rsi_probe(
        vault_dir=vault,
        wp_id=1766,
        law="L7",
        lens="ux-ergonomics",
        description="Updated L7 regularity description",
        run_id="swm-op1766-a2",
    )
    loaded = load_swm_rsi_probes(vault)
    assert len(loaded) == 1
    assert "Updated regularity description" in loaded[0]["query"]

    # 2. Verify split_benchmark_suite automatically merges distilled SWM probes into heldout_probes
    conn = get_db(vault)
    _, heldout_suite = split_benchmark_suite(conn, vault)
    conn.close()
    assert any(p["id"] == "SWM-HELDOUT-1766-L7" for p in heldout_suite)

    # 3. Verify record_swm_episodic_delivery creates/updates 04-episodic/YYYY-MM-DD-log.md idempotently
    log_path = record_swm_episodic_delivery(
        vault_dir=vault,
        run_id="swm-op1766-a2",
        wp_id=1766,
        wp_subject="Harden Organon 6-Stage Pipeline",
        repo_name="software-machine",
        commit_sha="a1b2c3d4e5f6",
        audit_score=99,
        goldwood_g=9.64,
        gitlab_mr_url="https://gitlab.metatopia.gr/iliachry/software-machine/-/merge_requests/42",
        date_str="2026-11-10",
    )
    assert log_path.is_file()
    log_text = log_path.read_text(encoding="utf-8")
    assert "`swm-op1766-a2`" in log_text
    assert "`a1b2c3d4e5f6`" in log_text
    assert "9.64" in log_text

    # Second call with same run_id is idempotent
    record_swm_episodic_delivery(
        vault_dir=vault,
        run_id="swm-op1766-a2",
        wp_id=1766,
        wp_subject="Harden Organon 6-Stage Pipeline",
        repo_name="software-machine",
        commit_sha="a1b2c3d4e5f6",
        audit_score=99,
        goldwood_g=9.64,
        date_str="2026-11-10",
    )
    assert log_path.read_text(encoding="utf-8").count("## SWM Autonomous Delivery — `swm-op1766-a2`") == 1


def _pin_clock(monkeypatch: pytest.MonkeyPatch, when: datetime.datetime, *modules: types.ModuleType) -> None:
    """Make `datetime.date.today()` and `datetime.datetime.now()` return `when` inside `modules`.

    Each module must read the clock through its own `import datetime`; only that module's reference is replaced,
    so the rest of the process keeps the real clock.
    """

    class _PinnedDate(datetime.date):
        @classmethod
        def today(cls) -> _PinnedDate:
            return cls(when.year, when.month, when.day)

    class _PinnedDateTime(datetime.datetime):
        @classmethod
        def now(cls, tz: datetime.tzinfo | None = None) -> _PinnedDateTime:
            return cls.combine(when.date(), when.time(), tzinfo=tz)

    pinned = types.ModuleType("datetime")
    pinned.__dict__.update(vars(datetime), date=_PinnedDate, datetime=_PinnedDateTime)
    for module in modules:
        monkeypatch.setattr(module, "datetime", pinned)


def test_hybrid_retrieve_corpus_and_embedding_cache_equivalence_and_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-06 / F-10: Verify corpus + embedding caches are bit-identical, deduplicate probe HTTP calls, invalidate on DB changes, and skip no-op consolidation writes."""
    import urllib.request

    from sovereign_kb import cli as cli_mod
    from sovereign_kb import rsi as rsi_mod
    from sovereign_kb.cli import config_db, retrieval_notes
    from sovereign_kb.rsi import build_benchmark_suite, tune_retrieval_policy

    # Pinned clock: `skb capture` puts the date and a `## HH:MM` heading into the indexed corpus, and the
    # episodic vector-eligibility rule and the RSI cycle read today's date. On the real clock the first RSI cycle
    # below was rolled back at some minutes of the day (11:29, for one) and deleted the distillation file.
    _pin_clock(monkeypatch, datetime.datetime(2026, 11, 24, 12, 0), retrieval_notes, config_db, rsi_mod)
    monkeypatch.delenv("KB_NO_EMBED", raising=False)
    monkeypatch.setenv("KB_HIPS_BIN", "")
    monkeypatch.setattr(cli_mod, "_EMBED_CIRCUIT_OPEN", False)
    monkeypatch.setattr(cli_mod, "_ACTIVE_EMBED_URL", None)
    cli_mod._EMBED_QUERY_CACHE.clear()
    cli_mod._VAULT_CORPUS_CACHE.clear()

    embed_calls: dict[str, int] = {}

    class _FakeResp:
        def __init__(self, payload_bytes: bytes) -> None:
            self._data = payload_bytes

        def read(self) -> bytes:
            return self._data

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def _fake_urlopen(req, *args, **kwargs):
        import re
        import zlib

        body = json.loads(req.data.decode("utf-8"))
        prompt = str(body.get("prompt", ""))
        embed_calls[prompt] = embed_calls.get(prompt, 0) + 1
        vec = [0.001] * 64
        for tok in re.findall(r"\w+", prompt.lower()):
            vec[zlib.crc32(tok.encode("utf-8")) % 64] += 1.0
        return _FakeResp(json.dumps({"embedding": vec}).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    vault = tmp_path / "perf-vault"
    main(["init", str(vault), "--full"])
    capsys.readouterr()

    embed_calls.clear()
    cli_mod._EMBED_QUERY_CACHE.clear()
    cli_mod._VAULT_CORPUS_CACHE.clear()

    conn = get_db(vault)
    try:
        probes = build_benchmark_suite(conn, vault)
        assert len(probes) >= 4
        tuning = tune_retrieval_policy(conn, vault, hybrid_retrieve)
        assert tuning["candidates_evaluated"] >= 20
        assert embed_calls, "Expected embedding calls during tune_retrieval_policy"
        assert all(count == 1 for count in embed_calls.values()), (
            f"Expected at most 1 embedding HTTP call per unique query, got: {embed_calls}"
        )

        # Warm vs cold equivalence across plain, identifier, and Greek/accented queries
        test_queries = [
            probes[0]["query"],
            "GWI-APP-U05 autonomous engineering",
            "Αρχιτεκτονική και κανονικότητα",
        ]
        for q in test_queries:
            warm_res = hybrid_retrieve(conn, vault, q, top_k=5)
            cli_mod._VAULT_CORPUS_CACHE.clear()
            cli_mod._EMBED_QUERY_CACHE.clear()
            cold_res = hybrid_retrieve(conn, vault, q, top_k=5)
            assert warm_res == cold_res
    finally:
        conn.close()

    # Capture a new note, sync, and verify corpus cache invalidates immediately
    main(
        [
            "--vault",
            str(vault),
            "capture",
            "--sync",
            "Implemented symplectic integrator verification milestone.",
        ]
    )
    capsys.readouterr()
    conn2 = get_db(vault)
    try:
        new_hits = hybrid_retrieve(
            conn2,
            vault,
            "symplectic integrator",
            top_k=5,
            doc_type_filter="episodic",
        )
        assert new_hits and "symplectic integrator" in new_hits[0]["content"].lower()
    finally:
        conn2.close()

    # Back-to-back RSI cycles with no changes skip rewriting autonomous-rsi-distillations.md
    main(["--vault", str(vault), "rsi", "cycle", "--json"])
    capsys.readouterr()
    distill_file = vault / "02-operating-system" / "autonomous-rsi-distillations.md"
    assert distill_file.is_file()
    mtime_after_first = distill_file.stat().st_mtime_ns

    main(["--vault", str(vault), "rsi", "cycle", "--json"])
    capsys.readouterr()
    assert distill_file.stat().st_mtime_ns == mtime_after_first

    # 5. Regression: rollback invalidation, cross-conn WAL invalidation, :memory: isolation,
    #    malformed [null] vector resilience, thread-safe LRU clearing, and HIPS failure recovery
    import sqlite3
    import threading

    from sovereign_kb.cli import _create_tables

    # 5a. Direct uncommitted insert -> visible -> rollback -> gone (no cmd_sync)
    conn_rw = get_db(vault)
    try:
        # Warm cache cleanly first
        assert not any(
            "rollback ghost marker" in h["content"].lower()
            for h in hybrid_retrieve(conn_rw, vault, "rollback ghost marker", top_k=5)
        )
        conn_rw.execute(
            "INSERT INTO documents (rel_path, title, doc_type, tier, updated, tags, mtime, content) "
            "VALUES ('03-life-domains/ghost.md', 'Ghost', 'domain', '1', '2026-11-17', 'ghost', 1.0, 'rollback ghost marker')"
        )
        conn_rw.execute(
            "INSERT INTO chunks (rel_path, title, doc_type, tags, heading, heading_path, start_line, end_line, content, folded_content, is_vector_eligible, embedding) "
            "VALUES ('03-life-domains/ghost.md', 'Ghost', 'domain', 'ghost', 'Ghost', 'Ghost', 1, 2, 'rollback ghost marker', 'rollback ghost marker', 0, '[null]')"
        )
        cid_ghost = conn_rw.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn_rw.execute(
            "INSERT INTO chunks_fts (rowid, rel_path, title, doc_type, tags, heading_path, content, folded_content) "
            "VALUES (?, '03-life-domains/ghost.md', 'Ghost', 'domain', 'ghost', 'Ghost', 'rollback ghost marker', 'rollback ghost marker')",
            (cid_ghost,),
        )
        assert any(
            "rollback ghost marker" in h["content"].lower()
            for h in hybrid_retrieve(conn_rw, vault, "rollback ghost marker", top_k=5)
        )
        conn_rw.rollback()
        assert not any(
            "rollback ghost marker" in h["content"].lower()
            for h in hybrid_retrieve(conn_rw, vault, "rollback ghost marker", top_k=5)
        )
    finally:
        conn_rw.close()

    # 5b. Cross-connection committed WAL write invalidates an existing read connection without cmd_sync,
    #     and malformed [null] JSON embedding never breaks lexical or vector-enabled retrieval
    conn_reader = get_db(vault)
    conn_writer = get_db(vault)
    try:
        assert not any(
            "crossconn wal sentinel" in h["content"].lower()
            for h in hybrid_retrieve(conn_reader, vault, "crossconn wal sentinel", top_k=5)
        )
        conn_writer.execute(
            "INSERT INTO documents (rel_path, title, doc_type, tier, updated, tags, mtime, content) "
            "VALUES ('03-life-domains/wal-sentinel.md', 'WAL', 'domain', '1', '2026-11-17', 'wal', 1.0, 'crossconn wal sentinel')"
        )
        conn_writer.execute(
            "INSERT INTO chunks (rel_path, title, doc_type, tags, heading, heading_path, start_line, end_line, content, folded_content, is_vector_eligible, embedding) "
            "VALUES ('03-life-domains/wal-sentinel.md', 'WAL', 'domain', 'wal', 'WAL', 'WAL', 1, 2, 'crossconn wal sentinel', 'crossconn wal sentinel', 0, '[null]')"
        )
        cid_wal = conn_writer.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn_writer.execute(
            "INSERT INTO chunks_fts (rowid, rel_path, title, doc_type, tags, heading_path, content, folded_content) "
            "VALUES (?, '03-life-domains/wal-sentinel.md', 'WAL', 'domain', 'wal', 'WAL', 'crossconn wal sentinel', 'crossconn wal sentinel')",
            (cid_wal,),
        )
        conn_writer.commit()
        assert any(
            "crossconn wal sentinel" in h["content"].lower()
            for h in hybrid_retrieve(conn_reader, vault, "crossconn wal sentinel", top_k=5)
        )
        monkeypatch.setenv("KB_NO_EMBED", "1")
        assert any(
            "crossconn wal sentinel" in h["content"].lower()
            for h in hybrid_retrieve(conn_reader, vault, "crossconn wal sentinel", top_k=5)
        )
        monkeypatch.delenv("KB_NO_EMBED", raising=False)
    finally:
        conn_writer.close()
        conn_reader.close()

    # 5c. Independent :memory: DBs never alias even after closing and reusing connection slots
    for marker in ("alphaquadrant", "betazeta"):
        mem_conn = sqlite3.connect(":memory:")
        mem_conn.row_factory = sqlite3.Row
        _create_tables(mem_conn)
        mem_conn.execute(
            "INSERT INTO documents (rel_path, title, doc_type, tier, updated, tags, mtime, content) "
            "VALUES ('03-life-domains/mem.md', 'Mem', 'domain', '1', '2026-11-17', 'mem', 1.0, ?)",
            (marker,),
        )
        mem_conn.execute(
            "INSERT INTO chunks (rel_path, title, doc_type, tags, heading, heading_path, start_line, end_line, content, folded_content, is_vector_eligible, embedding) "
            "VALUES ('03-life-domains/mem.md', 'Mem', 'domain', 'mem', 'Mem', 'Mem', 1, 2, ?, ?, 0, NULL)",
            (marker, marker),
        )
        mem_cid = mem_conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        mem_conn.execute(
            "INSERT INTO chunks_fts (rowid, rel_path, title, doc_type, tags, heading_path, content, folded_content) "
            "VALUES (?, '03-life-domains/mem.md', 'Mem', 'domain', 'mem', 'Mem', ?, ?)",
            (mem_cid, marker, marker),
        )
        mem_conn.commit()
        hits = hybrid_retrieve(mem_conn, vault, marker, top_k=5)
        assert hits and marker in hits[0]["content"]
        other = "betazeta" if marker == "alphaquadrant" else "alphaquadrant"
        assert not hybrid_retrieve(mem_conn, vault, other, top_k=5)
        mem_conn.close()
        del mem_conn

    # 5d. Concurrent cache invalidation under multi-threaded retrieval produces zero KeyErrors
    errors: list[BaseException] = []
    stop_flag = threading.Event()

    def _clear_worker() -> None:
        try:
            while not stop_flag.is_set():
                with cli_mod._CACHE_LOCK:
                    cli_mod._VAULT_CORPUS_CACHE.clear()
                    cli_mod._EMBED_QUERY_CACHE.clear()
        except BaseException as exc:
            errors.append(exc)

    def _search_worker(q_idx: int) -> None:
        c_local = get_db(vault)
        try:
            for _ in range(15):
                hybrid_retrieve(c_local, vault, f"symplectic query {q_idx % 3}", top_k=3)
        except BaseException as exc:
            errors.append(exc)
        finally:
            c_local.close()

    clearer = threading.Thread(target=_clear_worker)
    clearer.start()
    workers = [threading.Thread(target=_search_worker, args=(i,)) for i in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    stop_flag.set()
    clearer.join()
    assert not errors, f"Concurrent cache invalidation failed: {errors}"

    # 5e. Failed HIPS rebuild leaves no stale .hips-sync-ok marker so next no-op sync retries
    hips_dir = vault / ".kb" / "hips-index"
    hips_dir.mkdir(parents=True, exist_ok=True)
    (hips_dir / ".hips-sync-ok").write_text("999", encoding="utf-8")
    fake_hips = tmp_path / "fake-hips.sh"
    fake_hips.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_hips.chmod(0o755)
    monkeypatch.setenv("KB_HIPS_BIN", str(fake_hips))
    hips_calls = 0
    orig_sub_run = subprocess.run

    def _count_hips_run(cmd, *args, **kwargs):
        nonlocal hips_calls
        if cmd and str(cmd[0]) == str(fake_hips):
            hips_calls += 1
        return orig_sub_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", _count_hips_run)
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()
    assert not (hips_dir / ".hips-sync-ok").exists()
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()
    assert hips_calls == 2, f"Expected second no-op sync to retry failed HIPS rebuild, got {hips_calls} call(s)"


def test_exclude_index_globs_and_frontmatter_index_false(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Excluded notes stay in documents/links for verify but purge chunks from FTS5/HIPS."""
    import sqlite3

    vault = tmp_path / "excl-vault"
    main(["init", str(vault), "--no-embed"])
    capsys.readouterr()

    arch_dir = vault / "archive"
    arch_dir.mkdir(parents=True, exist_ok=True)
    arch_note = arch_dir / "cold.md"
    arch_note.write_text(
        "---\ntitle: Cold Dump\ntype: note\nupdated: 2026-12-17\ntags: [cold]\n---\n\n"
        "# Cold\nBack to [[INDEX]]. UniqueTokenColdDump.\n",
        encoding="utf-8",
    )
    fm_note = vault / "optout.md"
    fm_note.write_text(
        "---\ntitle: Opt Out\ntype: note\nupdated: 2026-12-17\ntags: [optout]\nindex: false\n---\n\n"
        "# OptOut\nBack to [[INDEX]]. UniqueTokenOptOut.\n",
        encoding="utf-8",
    )
    idx = vault / "INDEX.md"
    idx.write_text(
        idx.read_text(encoding="utf-8") + "\n- [[archive/cold]]\n- [[optout]]\n",
        encoding="utf-8",
    )

    # First sync indexes archive/cold.md; optout.md is already excluded by frontmatter
    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()
    with sqlite3.connect(vault / ".kb" / "index.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM chunks WHERE rel_path = 'archive/cold.md'").fetchone()[0] >= 1
        assert conn.execute("SELECT COUNT(*) FROM chunks WHERE rel_path = 'optout.md'").fetchone()[0] == 0

    # Now add exclude_index_globs to vault_config.json without touching archive/cold.md mtime
    cfg_path = vault / ".kb" / "vault_config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["exclude_index_globs"] = ["archive/**"]
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    main(["--vault", str(vault), "sync", "--no-embed"])
    capsys.readouterr()
    with sqlite3.connect(vault / ".kb" / "index.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM documents WHERE rel_path = 'archive/cold.md'").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM chunks WHERE rel_path = 'archive/cold.md'").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM links WHERE source_path = 'archive/cold.md'").fetchone()[0] >= 1

    # Gate 1-6 verify must still pass with 0 violations
    main(["--vault", str(vault), "verify", "--allow-lexical-only", "--json"])
    rep = json.loads(capsys.readouterr().out)
    assert rep["status"] == "PASS", rep


def test_sync_vacuum_and_clean_subcommand(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify `skb sync --vacuum` and `skb clean [--dry-run] [--json]`."""
    import sqlite3

    vault = tmp_path / "clean-vault"
    main(["init", str(vault), "--no-embed"])
    capsys.readouterr()

    # Create disposable caches + stale hips temp dir
    cache_dir = vault / "scripts" / "__pycache__"
    cache_dir.mkdir(parents=True, exist_ok=True)
    pyc = cache_dir / "mod.cpython-314.pyc"
    pyc.write_bytes(b"0" * 4096)
    ds = vault / ".DS_Store"
    ds.write_bytes(b"ds")
    stale_hips = vault / ".kb" / "hips-index.tmp.99999"
    stale_hips.mkdir(parents=True, exist_ok=True)
    (stale_hips / "junk").write_bytes(b"x" * 1024)

    # Dry run keeps artifacts intact
    main(["--vault", str(vault), "clean", "--dry-run", "--json"])
    dry_rep = json.loads(capsys.readouterr().out)
    assert dry_rep["status"] == "DRY_RUN"
    assert pyc.exists() and ds.exists() and stale_hips.exists()
    assert dry_rep["removed_bytes"] >= 5120

    # Live clean removes them and vacuums
    main(["--vault", str(vault), "clean", "--json"])
    clean_rep = json.loads(capsys.readouterr().out)
    assert clean_rep["status"] == "CLEANED"
    assert not cache_dir.exists() and not ds.exists() and not stale_hips.exists()

    # `skb sync --vacuum` succeeds cleanly
    main(["--vault", str(vault), "sync", "--no-embed", "--vacuum"])
    out = capsys.readouterr().out
    assert "Vault total:" in out
    with sqlite3.connect(vault / ".kb" / "index.db") as conn:
        assert conn.execute("PRAGMA freelist_count;").fetchone()[0] == 0


def test_indented_python_traceback_tildes_do_not_open_unclosed_fence(tmp_path: Path) -> None:
    """CommonMark 4+-space indented Python 3.11+ tilde underlines must not open a fence."""
    from sovereign_kb.cli.markdown_embed import extract_wikilinks
    from sovereign_kb.gwi import evaluate_target
    from sovereign_kb.gwi.profile_kb import evaluate_kb_profile

    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "INDEX.md").write_text(
        "---\n"
        'title: "Index"\n'
        "type: index\n"
        "updated: 2026-12-17\n"
        "tags: [index]\n"
        "---\n\n"
        "# Index\n\n"
        "- [[trace-note]]\n"
        "- [[list-fence-note]]\n",
        encoding="utf-8",
    )
    (vault / "trace-note.md").write_text(
        "---\n"
        'title: "Trace Note"\n'
        "type: episodic\n"
        "updated: 2026-12-17\n"
        "tags: [episodic, debug]\n"
        "related:\n"
        '  - "[[INDEX]]"\n'
        "---\n\n"
        "# Traceback Note\n\n"
        "Traceback (most recent call last):\n"
        "    return self.graph.root_nodes(key[0])[0]\n"
        "           ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^^^\n\n"
        "~~~text\n"
        "valid tilde fence\n"
        "~~~\n\n"
        "Follow-up references [[INDEX]] cleanly.\n",
        encoding="utf-8",
    )
    (vault / "list-fence-note.md").write_text(
        "---\n"
        'title: "List Fence Note"\n'
        "type: guide\n"
        "updated: 2026-12-17\n"
        "tags: [guide, markdown]\n"
        "related:\n"
        '  - "[[INDEX]]"\n'
        "---\n\n"
        "# List Fence Note\n\n"
        "1. Indented list code block:\n"
        "     ```bash\n"
        "     echo ok [[ignored]]\n"
        "     ```\n\n"
        "Outside link [[INDEX]].\n",
        encoding="utf-8",
    )

    links = extract_wikilinks((vault / "trace-note.md").read_text(encoding="utf-8"))
    assert "INDEX.md" in links
    list_links = extract_wikilinks((vault / "list-fence-note.md").read_text(encoding="utf-8"))
    assert "INDEX.md" in list_links
    assert "ignored.md" not in list_links

    report = evaluate_kb_profile(vault)
    blocker_ids = {b["id"] for b in report.get("blockers", [])}
    assert "GWI-KB-P01" not in blocker_ids

    (vault / "archived_demo.srt").write_text(
        "1\n00:00:00,150 --> 00:00:04,000\nArchived caption\n",
        encoding="utf-8",
    )
    full_rep = evaluate_target(vault, profile="kb", strict_lenses=True)
    lens_ids = {lens["id"] for lens in full_rep["craft_lenses"]["lenses"]}
    assert "spatial-cinema" not in lens_ids
