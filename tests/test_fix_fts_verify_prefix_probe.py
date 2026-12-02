"""F-05 regression: the FTS index check probes a bounded prefix of each chunk, not its whole text.

On 2026-12-02 a sync with nothing to do took 2.8 s on a 202-note / 34 MB vault. `_verify_fts_index`
runs on every sync and accent-folded the entire text of every chunk (about 32 million
`unicodedata.category` calls) only to pick one probe token per chunk. It now reads and folds the
first `_FTS_PROBE_PREFIX_CHARS` characters. A token that touches the cut may be truncated, and a
truncated token does not MATCH, so those chunks fall back to the full text instead of reporting a
healthy index as broken.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from sovereign_kb import cli as cli_mod
from sovereign_kb.cli import sync_hips

PREFIX = sync_hips._FTS_PROBE_PREFIX_CHARS


def _db_with_chunks(tmp_path: Path, bodies: list[str], indexed: list[str] | None = None) -> sqlite3.Connection:
    """A real vault index holding one chunk per body; `indexed` overrides what the FTS table was given."""
    conn = cli_mod.get_db(tmp_path / "vault")
    for i, body in enumerate(bodies):
        cur = conn.execute(
            "INSERT INTO chunks (rel_path, title, doc_type, tags, heading, heading_path, start_line, end_line, "
            "content, folded_content, is_vector_eligible) VALUES (?, 't', 'note', '', 'h', 'h', 1, 2, ?, ?, 0)",
            (f"n{i}.md", body, cli_mod.fold_accents(body)),
        )
        fts_body = indexed[i] if indexed is not None else body
        conn.execute(
            "INSERT INTO chunks_fts (rowid, rel_path, title, doc_type, tags, heading_path, content, folded_content) "
            "VALUES (?, ?, 't', 'note', '', 'h', ?, ?)",
            (cur.lastrowid, f"n{i}.md", fts_body, cli_mod.fold_accents(fts_body)),
        )
    conn.commit()
    return conn


def test_verify_folds_only_a_prefix_of_a_large_chunk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = "Απόφαση architecture " + "λέξη word " * 200_000  # non-ASCII, so folding takes the slow path
    conn = _db_with_chunks(tmp_path, [big, "short note about sqlite"])
    folded_lengths: list[int] = []
    real_fold = sync_hips.fold_accents

    def counting_fold(text: str) -> str:
        folded_lengths.append(len(text))
        return real_fold(text)

    monkeypatch.setattr(sync_hips, "fold_accents", counting_fold)
    sync_hips._verify_fts_index(conn)
    assert len(big) > 100 * PREFIX
    assert folded_lengths and max(folded_lengths) <= PREFIX


def test_verify_does_not_trust_a_token_cut_by_the_prefix(tmp_path: Path) -> None:
    filler = ". " * (PREFIX // 2 - 2)  # no probe token anywhere before the cut
    body = filler + "straddlingtoken and the rest of the chunk"
    assert len(filler) < PREFIX < len(filler) + len("straddlingtoken")
    conn = _db_with_chunks(tmp_path, [body, "second chunk so the index has data"])
    sync_hips._verify_fts_index(conn)  # a truncated `strad…` probe would not MATCH and would raise


def test_verify_falls_back_to_full_text_when_prefix_has_no_token(tmp_path: Path) -> None:
    body = ". " * PREFIX + "latetoken"
    conn = _db_with_chunks(tmp_path, [body, "second chunk so the index has data"])
    sync_hips._verify_fts_index(conn)
    broken = _db_with_chunks(tmp_path / "b", [body, "second chunk"], indexed=[". " * PREFIX + "other", "second chunk"])
    with pytest.raises(sqlite3.DatabaseError):
        sync_hips._verify_fts_index(broken)


def test_verify_still_reports_a_chunk_missing_from_the_fts_index(tmp_path: Path) -> None:
    conn = _db_with_chunks(tmp_path, ["alpha decision", "bravo decision"], indexed=["alpha decision", "unrelated"])
    with pytest.raises(sqlite3.DatabaseError):
        sync_hips._verify_fts_index(conn)
