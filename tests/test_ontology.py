"""Tests for the certified vault ontology semantic layer (`skb ontology`, F-25)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from sovereign_kb.cli import cmd_sync, get_db, hybrid_retrieve, main, parse_frontmatter
from sovereign_kb.ontology import (
    certify_term,
    draft_ontology,
    format_grounding_context,
    load_ontology,
    ontology_path,
    resolve_query_terms,
)


def _create_sample_vault(tmp_path: Path) -> Path:
    vault = tmp_path / "vault"
    (vault / "02-operating-system").mkdir(parents=True)
    (vault / "03-life-domains").mkdir(parents=True)
    (vault / "04-episodic").mkdir(parents=True)
    (vault / ".kb").mkdir(parents=True)
    (vault / ".kb" / "no_embed").write_text("1\n", encoding="utf-8")

    (vault / "INDEX.md").write_text(
        "---\ntitle: Index\ntype: moc\nupdated: 2026-11-29\ntags: [moc]\n---\n\n# Index\n",
        encoding="utf-8",
    )
    (vault / "02-operating-system" / "quality-gate.md").write_text(
        "---\n"
        "title: Sovereign Quality Gate (SQG)\n"
        "type: operating-system\n"
        "updated: 2026-11-29\n"
        "tags: [quality, gate]\n"
        "aliases: [quality-barrier, sqg-standard]\n"
        "---\n\n"
        "# Sovereign Quality Gate (SQG)\n\n"
        "A deterministic barrier gate for automated builds.\n\n"
        "**Barrier Multiplier** (`BM`) — Penalizes failing dimensions exponentially.\n\n"
        "See [[compute-grid]] for execution details.\n",
        encoding="utf-8",
    )
    (vault / "03-life-domains" / "compute-grid.md").write_text(
        "---\n"
        "title: Compute Grid\n"
        "type: domain\n"
        "updated: 2026-11-29\n"
        "tags: [compute]\n"
        "aliases:\n"
        "  - worker-mesh\n"
        "  - cluster-alpha\n"
        "---\n\n"
        "# Compute Grid\n\n"
        "Distributed build and inference nodes.\n",
        encoding="utf-8",
    )
    (vault / "04-episodic" / "2026-11-29-log.md").write_text(
        "---\ntitle: Daily Log\ntype: episodic\nupdated: 2026-11-29\ntags: [episodic]\n---\n\n"
        "## 10:00\n- Episodic Noise Term — should not flood non-episodic drafts.\n",
        encoding="utf-8",
    )
    return vault


def test_frontmatter_aliases_inline_and_block() -> None:
    inline_md = "---\ntitle: A\naliases: [alpha-one, 'beta two']\n---\nBody\n"
    meta_inline = parse_frontmatter(inline_md)
    assert meta_inline["aliases"] == ["alpha-one", "beta two"]

    block_md = '---\ntitle: B\naliases:\n  - gamma-node\n  - "delta hub"\n---\nBody\n'
    meta_block = parse_frontmatter(block_md)
    assert meta_block["aliases"] == ["gamma-node", "delta hub"]


def test_ontology_draft_certify_and_preservation(tmp_path: Path) -> None:
    vault = _create_sample_vault(tmp_path)
    summary = draft_ontology(vault)
    assert summary["added_drafts"] >= 3
    assert ontology_path(vault).is_file()

    data = load_ontology(vault)
    terms = data["terms"]
    assert "sovereign-quality-gate" in terms
    sqg = terms["sovereign-quality-gate"]
    assert sqg["status"] == "draft"
    assert "SQG" in sqg["aliases"]
    assert "quality-barrier" in sqg["aliases"]
    assert "barrier-multiplier" in terms
    assert "BM" in terms["barrier-multiplier"]["aliases"]
    assert "daily-log" not in terms  # episodic excluded when non-episodic notes exist

    cert = certify_term(
        vault,
        "sovereign-quality-gate",
        aliases=["SQG-CERT"],
        definition="Certified canonical definition.",
    )
    assert cert["status"] == "certified"
    assert cert["certified_at"] is not None
    assert "SQG-CERT" in cert["aliases"]

    # Re-running draft must preserve certified entries without overwriting or downgrading.
    summary2 = draft_ontology(vault)
    assert summary2["preserved_certified"] >= 1
    data_after = load_ontology(vault)
    sqg_after = data_after["terms"]["sovereign-quality-gate"]
    assert sqg_after["status"] == "certified"
    assert sqg_after["definition"] == "Certified canonical definition."
    assert "SQG-CERT" in sqg_after["aliases"]


def test_ontology_resolve_and_accent_folding(tmp_path: Path) -> None:
    vault = _create_sample_vault(tmp_path)
    draft_ontology(vault)

    # Drafts are excluded by default.
    assert resolve_query_terms(vault, "how does sqg-standard work?") == []
    assert len(resolve_query_terms(vault, "how does sqg-standard work?", include_drafts=True)) == 1

    certify_term(
        vault,
        "Ελληνικός Όρος",
        aliases=["greek-alias", "foo"],
        definition="Accent-folded canonical term.",
        source_notes=["03-life-domains/compute-grid.md"],
    )

    # Accent-insensitive Greek match + word-boundary check (foobar must not match foo).
    assert len(resolve_query_terms(vault, "Τι είναι ο ελληνικος ορος;")) == 1
    assert resolve_query_terms(vault, "foobar should not match") == []
    matches = resolve_query_terms(vault, "check greek-alias status")
    assert len(matches) == 1
    assert matches[0]["matched_on"] == "greek-alias"


def test_ontology_hybrid_retrieval_grounding(tmp_path: Path) -> None:
    vault = _create_sample_vault(tmp_path)
    cmd_sync(argparse.Namespace(vault=str(vault), force=True, no_embed=True, quiet=True))

    # Query using an alias not present in any Markdown file; uncertified -> 0 hits.
    conn = get_db(vault)
    assert hybrid_retrieve(conn, vault, "phantom-alias-xyz", top_k=5) == []
    conn.close()

    # Certify the alias pointing to compute-grid.md -> retrieval surfaces compute-grid.md.
    certify_term(
        vault,
        "Compute Grid",
        aliases=["phantom-alias-xyz"],
        definition="Canonical distributed compute grid.",
        source_notes=["03-life-domains/compute-grid.md"],
    )
    conn = get_db(vault)
    hits = hybrid_retrieve(conn, vault, "phantom-alias-xyz", top_k=5)
    conn.close()
    assert hits
    assert hits[0]["rel_path"] == "03-life-domains/compute-grid.md"


def test_ontology_cli_roundtrip_and_context(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vault = _create_sample_vault(tmp_path)
    v_str = str(vault)

    main(["--vault", v_str, "ontology", "draft", "--json"])
    draft_out = json.loads(capsys.readouterr().out)
    assert draft_out["added_drafts"] >= 3

    main(
        [
            "--vault",
            v_str,
            "ontology",
            "certify",
            "Compute Grid",
            "--alias",
            "grid-omega",
            "--def",
            "Certified grid definition.",
            "--note",
            "03-life-domains/compute-grid.md",
            "--rel",
            "governed_by:sovereign-quality-gate",
            "--json",
        ]
    )
    cert_out = json.loads(capsys.readouterr().out)
    assert cert_out["status"] == "certified"
    assert cert_out["relations"] == [{"predicate": "governed_by", "target": "sovereign-quality-gate"}]

    main(["--vault", v_str, "ontology", "show", "--certified-only", "--json"])
    show_out = json.loads(capsys.readouterr().out)
    assert show_out["count"] == 1

    main(["--vault", v_str, "ontology", "context", "status of grid-omega", "--json"])
    ctx_out = json.loads(capsys.readouterr().out)
    assert ctx_out["count"] == 1
    assert "Certified Ontology Grounding" in ctx_out["context"]
    assert "governed_by->sovereign-quality-gate" in format_grounding_context(ctx_out["matches"])

    main(["--vault", v_str, "ontology", "uncertify", "Compute Grid", "--json"])
    uncert_out = json.loads(capsys.readouterr().out)
    assert uncert_out["status"] == "draft"

    main(["--vault", v_str, "ontology", "remove", "Compute Grid", "--json"])
    rm_out = json.loads(capsys.readouterr().out)
    assert rm_out["removed"] == "Compute Grid"
