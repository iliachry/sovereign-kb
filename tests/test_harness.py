"""Tests for `sovereign_kb.harness` (`skb harness`, F-26)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from sovereign_kb.frontier_organon import compile_organon_prompts
from sovereign_kb.harness import (
    HARNESS_COMPONENTS,
    add_harness_entry,
    analyze_trajectory,
    compose_harness,
    export_harness_context,
    harness_experience_path,
    init_harness,
    load_harness,
    probe_harness_candidate,
    propose_harness_candidates,
    recall_experiences,
    retire_harness_entry,
    score_trajectory_contrast,
    verify_experience_chain,
)


def _make_vault(tmp_path: Path) -> Path:
    vault = tmp_path / "vault"
    vault.mkdir(parents=True, exist_ok=True)
    return vault


def test_init_harness_idempotent_and_discovers_agents_and_compiled_prompts(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "AGENTS.md").write_text(
        "# AGENTS\n\n1. **Deterministic Gate**: Run ./scripts/quality_gate.sh before finishing.\n",
        encoding="utf-8",
    )
    (vault / ".kb").mkdir()
    (vault / ".kb" / "compiled_organon_prompts.json").write_text(
        json.dumps(
            {
                "stages": {
                    "stage3_implement": {
                        "anti_regression_guardrails": ["Enforce zero secret leaks across public repos."]
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    rep1 = init_harness(vault, repo_dir=repo)
    assert rep1["discovered"] == 2
    assert rep1["total_active"] == 2
    assert Path(rep1["manifest_path"]).is_file()

    rep2 = init_harness(vault, repo_dir=repo)
    assert rep2["discovered"] == 0
    assert rep2["total_active"] == 2
    assert rep2["fingerprint"] == rep1["fingerprint"]


def test_add_update_and_retire_all_8_components(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    for comp in HARNESS_COMPONENTS:
        res = add_harness_entry(vault, component=comp, title=f"Rule {comp}", content=f"Content for {comp}")
        assert res["created"] is True
        assert res["entry"]["component"] == comp
        assert res["entry"]["version"] == 1

    # Update bumps version
    upd = add_harness_entry(vault, component="guardrails", title="Rule guardrails", content="Updated content")
    assert upd["created"] is False
    assert upd["entry"]["version"] == 2

    # Retire preserves audit trail
    ret = retire_harness_entry(vault, upd["entry"]["id"], reason="replaced by verified probe")
    assert ret is not None
    assert ret["entry"]["status"] == "retired"
    assert ret["entry"]["retired_reason"] == "replaced by verified probe"

    manifest = load_harness(vault)
    assert len(manifest["components"]["guardrails"]) == 1
    assert manifest["components"]["guardrails"][0]["status"] == "retired"

    with pytest.raises(ValueError, match="Unknown harness component"):
        add_harness_entry(vault, component="invalid_comp", title="Bad", content="Nope")


def test_propose_probe_traces_and_compose_monotonic_non_regression(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    init_harness(vault)

    # Propose 2 candidates (general + domain) for a tool_guidance symptom
    props = propose_harness_candidates(
        vault,
        symptom="tool invocation argument error and timeout on API call",
        scope="api",
        k=2,
    )
    assert props["component"] == "tool_guidance"
    assert props["count"] == 2
    p_good, p_bad = props["proposals"]

    # Trace 1: clear improvement (exit 1 -> 0, tool_errors 3 -> 0)
    b_trace = tmp_path / "base.json"
    c_good_trace = tmp_path / "cand_good.json"
    c_bad_trace = tmp_path / "cand_bad.json"
    b_trace.write_text(
        json.dumps({"exit_code": 1, "tool_errors": 3, "retries": 2, "completed": False}), encoding="utf-8"
    )
    c_good_trace.write_text(
        json.dumps({"exit_code": 0, "tool_errors": 0, "retries": 0, "completed": True}), encoding="utf-8"
    )
    c_bad_trace.write_text(
        json.dumps({"exit_code": 1, "tool_errors": 4, "checks_failed": 2, "completed": False}), encoding="utf-8"
    )

    pr_good = probe_harness_candidate(vault, p_good["id"], baseline_trace=b_trace, candidate_trace=c_good_trace)
    assert pr_good["probe"]["verdict"] == "improved"
    assert pr_good["probe"]["contrast_score"] > 0.5
    assert pr_good["probe"]["hard_regression"] is False

    pr_bad = probe_harness_candidate(vault, p_bad["id"], baseline_trace=b_trace, candidate_trace=c_bad_trace)
    assert pr_bad["probe"]["verdict"] == "regressed"
    assert pr_bad["probe"]["hard_regression"] is True

    # Compose: adopts p_good, rejects p_bad
    comp = compose_harness(vault)
    assert comp["adopted_count"] == 1
    assert comp["rejected_count"] == 1
    assert comp["adopted"][0]["proposal_id"] == p_good["id"]
    assert comp["rejected"][0]["proposal_id"] == p_bad["id"]

    # Manifest now contains the adopted rule
    manifest = load_harness(vault)
    assert any(e["title"] == p_good["patch"]["title"] for e in manifest["components"]["tool_guidance"])

    # Experience chain is valid and recalls the adopted lesson
    chain = verify_experience_chain(vault)
    assert chain["valid"] is True
    assert chain["entries"] == 2

    recalled = recall_experiences(vault, "tool invocation timeout", adopted_only=True)
    assert len(recalled) == 1
    assert recalled[0]["verdict"] == "adopted"


def test_probe_live_commands_with_skb_harness_file_env(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    init_harness(vault)
    props = propose_harness_candidates(vault, symptom="build script missing check", component="scripts", k=1)
    pid = props["proposals"][0]["id"]

    # Script reads SKB_HARNESS_FILE and passes only if the candidate rule is present in `scripts`
    probe_script = tmp_path / "check_harness.py"
    probe_script.write_text(
        "import json, os, sys\n"
        "data = json.load(open(os.environ['SKB_HARNESS_FILE']))\n"
        "scripts = data.get('components', {}).get('scripts', [])\n"
        "if any(e.get('status') == 'active' for e in scripts):\n"
        "    print('PASS: candidate script rule active')\n"
        "    sys.exit(0)\n"
        "print('ERROR: missing candidate script rule')\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    cmd = f"{sys.executable} {probe_script}"
    pr = probe_harness_candidate(vault, pid, baseline_cmd=cmd, candidate_cmd=cmd)
    assert pr["probe"]["mode"] == "commands"
    assert pr["probe"]["baseline"]["exit_code"] == 1
    assert pr["probe"]["candidate"]["exit_code"] == 0
    assert pr["probe"]["verdict"] == "improved"


def test_experience_chain_tamper_detection_and_context_budget(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    init_harness(vault)
    props = propose_harness_candidates(vault, symptom="guardrail regression", component="guardrails", k=1)
    pid = props["proposals"][0]["id"]

    b_trace = tmp_path / "b.log"
    c_trace = tmp_path / "c.log"
    b_trace.write_text("ERROR: failed check\nERROR: failed check\n", encoding="utf-8")
    c_trace.write_text("PASS: all checks succeeded\n", encoding="utf-8")
    probe_harness_candidate(vault, pid, baseline_trace=b_trace, candidate_trace=c_trace)
    compose_harness(vault)

    ctx = export_harness_context(vault, max_chars=240)
    assert len(ctx["text"]) <= 240
    assert ctx["active_count"] == 1
    assert ctx["experience_count"] == 1

    # Tamper with experience JSONL
    exp_file = harness_experience_path(vault)
    raw = exp_file.read_text(encoding="utf-8")
    exp_file.write_text(raw.replace("guardrails", "plugins"), encoding="utf-8")
    chain = verify_experience_chain(vault)
    assert chain["valid"] is False
    assert chain["errors"]


def test_compile_organon_prompts_integrates_adopted_harness_experiences(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    init_harness(vault)
    props = propose_harness_candidates(vault, symptom="guardrail lint failure", component="guardrails", k=1)
    pid = props["proposals"][0]["id"]
    b_trace = tmp_path / "b.log"
    c_trace = tmp_path / "c.log"
    b_trace.write_text("ERROR: lint failed\n", encoding="utf-8")
    c_trace.write_text("PASS: lint passed\n", encoding="utf-8")
    probe_harness_candidate(vault, pid, baseline_trace=b_trace, candidate_trace=c_trace)
    compose_harness(vault)

    ledger = tmp_path / "empty_ledger.jsonl"
    ledger.write_text("", encoding="utf-8")
    compiled = compile_organon_prompts(vault, provenance_ledger_path=ledger)
    assert compiled["empirical_harness_adoptions"] == 1
    assert compiled["objective_j_prompt"] > 0.75
    assert any("lint failure" in g for g in compiled["stages"]["stage3_implement"]["anti_regression_guardrails"])


def test_trajectory_hard_regression_veto() -> None:
    base = analyze_trajectory({"exit_code": 0, "tool_errors": 0, "steps": 10, "completed": True})
    cand = analyze_trajectory({"exit_code": 1, "tool_errors": 0, "steps": 2, "completed": False})
    contrast = score_trajectory_contrast(base, cand)
    assert contrast["hard_regression"] is True
    assert contrast["verdict"] == "regressed"
    assert contrast["contrast_score"] < 0.0


def test_cli_harness_end_to_end(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    (vault / "INDEX.md").write_text("---\ntitle: Index\n---\n# Index\n", encoding="utf-8")

    def run_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "sovereign_kb.cli", "--vault", str(vault), "harness", *cli_args],
            capture_output=True,
            text=True,
            check=False,
        )

    r_init = run_cli("init", "--json")
    assert r_init.returncode == 0, r_init.stderr
    assert json.loads(r_init.stdout)["total_active"] == 0

    r_add = run_cli(
        "add",
        "--component",
        "memory",
        "--title",
        "Check Ontology First",
        "--content",
        "Run skb ontology resolve before searching.",
        "--json",
    )
    assert r_add.returncode == 0, r_add.stderr
    entry_id = json.loads(r_add.stdout)["entry"]["id"]

    r_show = run_cli("show", "--json")
    assert r_show.returncode == 0
    assert json.loads(r_show.stdout)["count"] == 1

    r_ctx = run_cli("context", "--json")
    assert r_ctx.returncode == 0
    assert "Check Ontology First" in json.loads(r_ctx.stdout)["text"]

    r_ver = run_cli("verify", "--json")
    assert r_ver.returncode == 0
    assert json.loads(r_ver.stdout)["valid"] is True

    r_ret = run_cli("retire", entry_id, "--reason", "test complete", "--json")
    assert r_ret.returncode == 0
    assert json.loads(r_ret.stdout)["entry"]["status"] == "retired"
