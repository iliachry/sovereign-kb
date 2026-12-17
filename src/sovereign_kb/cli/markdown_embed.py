"""Markdown parsing, frontmatter/wikilink extraction, chunking, embeddings, and FTS query compiler."""

from __future__ import annotations

import array
import fnmatch
import json
import math
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .config_db import EMBED_MODEL, fold_accents, get_embed_endpoints


def list_vault_md_files(vault_dir: Path) -> list[Path]:
    if not vault_dir.exists():
        return []
    return sorted(
        p for p in vault_dir.rglob("*.md") if not any(part.startswith(".") for part in p.relative_to(vault_dir).parts)
    )


def build_stem_lookup(vault_dir: Path, md_files: list[Path] | None = None) -> dict[str, str]:
    if md_files is None:
        md_files = list_vault_md_files(vault_dir)
    lookup: dict[str, str] = {}
    stem_depths: dict[str, int] = {}
    for p in md_files:
        rel_path_obj = p.relative_to(vault_dir)
        rel = str(rel_path_obj)
        rel_no_ext = str(rel_path_obj.with_suffix(""))
        depth = len(rel_path_obj.parts)
        lookup[rel] = rel
        lookup[rel_no_ext] = rel
        if p.stem not in lookup or depth < stem_depths.get(p.stem, 999):
            lookup[p.stem] = rel
            lookup[f"{p.stem}.md"] = rel
            stem_depths[p.stem] = depth
    return lookup


def _find_frontmatter_end(text: str) -> int:
    """Return index of closing '\\n---\\n' for valid YAML frontmatter, or -1 if absent."""
    if not text.startswith("---\n"):
        return -1
    end = text.find("\n---\n", 4)
    if end == -1 and text.endswith("\n---"):
        end = len(text) - 4
    if end == -1:
        return -1
    block = text[4:end]
    if len(block.splitlines()) > 120:
        return -1
    has_yaml_key = any(":" in ln and not ln.lstrip().startswith(("#", "-")) for ln in block.splitlines())
    return end if has_yaml_key else -1


def parse_frontmatter(text: str) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "title": "",
        "type": "note",
        "tier": "",
        "updated": "",
        "tags": "",
        "tags_list": [],
        "related": [],
        "aliases": [],
        "index": True,
        "has_frontmatter": False,
        "yaml_error": "",
    }
    end = _find_frontmatter_end(text)
    if end == -1:
        return meta

    meta["has_frontmatter"] = True
    block = text[4:end]
    current_list_key: str | None = None
    current_block_key: str | None = None

    for line in block.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        lstripped = line.lstrip(" \t")
        if lstripped.startswith("- ") or lstripped == "-":
            if current_block_key is None and not meta["yaml_error"]:
                meta["yaml_error"] = f"Unexpected YAML list item under inline key: '{line.strip()}'"
            item = lstripped[1:].strip().strip('"').strip("'")
            if not item:
                continue
            if current_list_key == "related":
                meta["related"].append(item)
            elif current_list_key == "tags":
                meta["tags_list"].append(item)
            elif current_list_key == "aliases":
                meta["aliases"].append(item)
            continue

        if ":" in line and not line.startswith((" ", "\t")):
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            current_list_key = None
            if not v or v.startswith("#"):
                current_block_key = k
                if k in ("related", "tags", "aliases"):
                    current_list_key = k
                continue
            current_block_key = None
            v_clean = v.strip('"').strip("'")
            if k == "tags":
                if v.startswith("[") and v.endswith("]"):
                    items = [x.strip().strip('"').strip("'") for x in v[1:-1].split(",") if x.strip()]
                    meta["tags_list"] = items
                    meta["tags"] = ", ".join(items)
                else:
                    meta["tags"] = v_clean
                    meta["tags_list"] = [x.strip() for x in v_clean.split(",") if x.strip()]
            elif k == "related" and v.startswith("[") and v.endswith("]"):
                items = [x.strip().strip('"').strip("'") for x in v[1:-1].split(",") if x.strip()]
                meta["related"] = items
            elif k == "aliases":
                if v.startswith("[") and v.endswith("]"):
                    items = [x.strip().strip('"').strip("'") for x in v[1:-1].split(",") if x.strip()]
                    meta["aliases"] = items
                elif v_clean:
                    meta["aliases"] = [x.strip() for x in v_clean.split(",") if x.strip()]
            elif k == "index":
                meta["index"] = v_clean.lower() not in ("false", "no", "0")
            elif k in ("date", "last_modified", "modified"):
                if not meta["updated"]:
                    meta["updated"] = v_clean
            elif k in meta:
                meta[k] = v_clean
        elif ":" in line and line.startswith((" ", "\t")):
            sub_k, sub_v = line.split(":", 1)
            if not sub_v.strip() or sub_v.strip().startswith("#"):
                current_block_key = sub_k.strip()

    if meta["tags_list"] and not meta["tags"]:
        meta["tags"] = ", ".join(meta["tags_list"])
    return meta


def load_exclude_index_globs(vault_dir: Path) -> tuple[str, ...]:
    """Read optional ``exclude_index_globs`` list from ``<vault_dir>/.kb/vault_config.json``."""
    cfg_path = vault_dir / ".kb" / "vault_config.json"
    if not cfg_path.is_file():
        return ()
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return ()
    raw = data.get("exclude_index_globs")
    if not isinstance(raw, list):
        return ()
    return tuple(str(p).strip().lstrip("/") for p in raw if isinstance(p, str) and p.strip())


def is_doc_chunk_excluded(
    rel_path: str,
    exclude_globs: tuple[str, ...],
    meta: dict[str, Any] | None = None,
) -> bool:
    """Return True if a note should stay in ``documents``/``links`` but skip chunking/FTS/HIPS."""
    if meta is not None and meta.get("index") is False:
        return True
    norm_path = Path(rel_path).as_posix().lstrip("/")
    for pat in exclude_globs:
        if pat.endswith("/**"):
            prefix = pat[:-2]
            if norm_path.startswith(prefix):
                return True
        if fnmatch.fnmatchcase(norm_path, pat):
            return True
    return False


def match_open_fence(line: str) -> tuple[str, int] | None:
    """Match CommonMark opening fence, ignoring 4+-space Python traceback tilde underlines."""
    m = re.match(r"^\s*(`{3,})(.*)$", line)
    if m and "`" not in m.group(2):
        return ("`", len(m.group(1)))
    m = re.match(r"^ {0,3}(~{3,})(.*)$", line)
    if m and "^" not in m.group(2):
        return ("~", len(m.group(1)))
    return None


def is_close_fence(line: str, fence_char: str, fence_len: int) -> bool:
    """Match CommonMark closing fence matching the active fence char and minimum length."""
    pat = r"^\s*(`{3,})\s*$" if fence_char == "`" else r"^ {0,3}(~{3,})\s*$"
    m = re.match(pat, line)
    return bool(m and len(m.group(1)) >= fence_len)


def extract_wikilinks(
    text: str,
    stem_lookup: dict[str, str] | None = None,
    source_rel_path: str | None = None,
) -> list[str]:
    """Extract [[wikilinks]] outside inline/fenced code and normalize to vault rel_path."""
    cleaned_lines = []
    fence_char: str | None = None
    fence_len = 0
    for line in text.splitlines():
        if fence_char is None:
            opened = match_open_fence(line)
            if opened:
                fence_char, fence_len = opened
                continue
        elif is_close_fence(line, fence_char, fence_len):
            fence_char = None
            fence_len = 0
            continue
        if fence_char is None:
            line_no_inline = re.sub(r"`[^`]+`", "", line)
            cleaned_lines.append(line_no_inline)

    cleaned_text = "\n".join(cleaned_lines)
    matches = re.findall(r"\[\[([^\]|#]+)(?:[|#][^\]]*)?\]\]", cleaned_text)
    source_parent = str(Path(source_rel_path).parent) if source_rel_path and "/" in source_rel_path else ""
    out = []
    for m in matches:
        raw = m.strip().rstrip("\\").strip()
        if not raw:
            continue
        if stem_lookup:
            resolved = None
            if source_parent and "/" not in raw:
                local_cand = f"{source_parent}/{raw}"
                resolved = stem_lookup.get(local_cand) or stem_lookup.get(local_cand.removesuffix(".md"))
            if not resolved:
                resolved = stem_lookup.get(raw) or stem_lookup.get(raw.removesuffix(".md"))
            if resolved:
                out.append(resolved)
                continue
        if not raw.endswith(".md"):
            raw += ".md"
        out.append(raw)
    return sorted(set(out))


def split_markdown_chunks(text: str, title: str) -> list[tuple[str, str, int, int, str]]:
    """
    Fence-aware Markdown chunker with H1 > H2 > H3 breadcrumb tracking.
    Returns list of (leaf_heading, heading_path, start_line, end_line, body).
    """
    lines = text.splitlines()
    chunks: list[tuple[str, str, int, int, str]] = []
    current_heading = title or "Overview"
    h_stack: dict[int, str] = {1: current_heading}
    current_path = current_heading
    current_lines: list[str] = []
    start_line = 1

    has_valid_fm = _find_frontmatter_end(text) != -1
    in_frontmatter = False
    fence_char: str | None = None
    fence_len = 0

    for idx, line in enumerate(lines, start=1):
        if idx == 1 and has_valid_fm and line.strip() == "---":
            in_frontmatter = True
            continue
        if in_frontmatter:
            if line.strip() == "---":
                in_frontmatter = False
                start_line = idx + 1
            continue

        if fence_char is None:
            opened = match_open_fence(line)
            if opened:
                fence_char, fence_len = opened
                current_lines.append(line)
                continue
        else:
            if is_close_fence(line, fence_char, fence_len):
                fence_char = None
                fence_len = 0
            current_lines.append(line)
            continue

        if fence_char is None:
            m_head = re.match(r"^(#{1,3})\s+(.+)$", line)
            if m_head:
                body = "\n".join(current_lines).strip()
                if body:
                    chunks.append((current_heading, current_path, start_line, idx - 1, body))
                level = len(m_head.group(1))
                heading_text = m_head.group(2).strip()
                current_heading = heading_text
                h_stack[level] = heading_text
                for deeper in range(level + 1, 4):
                    h_stack.pop(deeper, None)
                crumbs = [h_stack[lvl] for lvl in sorted(h_stack.keys()) if h_stack.get(lvl)]
                dedup_crumbs: list[str] = []
                for c in crumbs:
                    if not dedup_crumbs or dedup_crumbs[-1] != c:
                        dedup_crumbs.append(c)
                current_path = " > ".join(dedup_crumbs)
                current_lines = [line]
                start_line = idx
                continue

        current_lines.append(line)

    body = "\n".join(current_lines).strip()
    if body:
        chunks.append((current_heading, current_path, start_line, len(lines), body))
    return chunks


_CACHE_LOCK = threading.RLock()
_ACTIVE_EMBED_URL: str | None = None
_EMBED_CIRCUIT_OPEN: bool = False
_EMBED_QUERY_CACHE: OrderedDict[tuple[str, tuple[str, ...], int, str], tuple[float, ...]] = OrderedDict()
_EMBED_QUERY_CACHE_MAX = 512


def unit_vector_blob(raw: bytes | bytearray | str | list[float] | None) -> bytes | None:
    """Return a unit-normalized float32 BLOB, or None for malformed/non-finite/zero vectors.

    `.kb/index.db` is shared with me-kb's `kb_cli.py` (schema v3), which requires every
    stored embedding to have norm 1. Raw Ollama vectors are not normalized.
    """
    if raw is None:
        return None
    try:
        if isinstance(raw, (bytes, bytearray)):
            if not raw or len(raw) % 4:
                return None
            arr = array.array("f", bytes(raw))
        elif isinstance(raw, str):
            floats = json.loads(raw)
            if not isinstance(floats, list) or not floats:
                return None
            arr = array.array("f", floats)
        elif isinstance(raw, list):
            if not raw:
                return None
            arr = array.array("f", raw)
        else:
            return None
    except (ValueError, TypeError):
        return None
    if not all(math.isfinite(x) for x in arr):
        return None
    norm_sq = sum(x * x for x in arr)
    if not math.isfinite(norm_sq) or norm_sq <= 1e-12:
        return None
    norm = math.sqrt(norm_sq)
    if abs(norm - 1.0) > 1e-4:
        arr = array.array("f", [x / norm for x in arr])
    return arr.tobytes()


def get_embedding(text: str) -> list[float] | None:
    global _ACTIVE_EMBED_URL, _EMBED_CIRCUIT_OPEN
    _pkg: Any = sys.modules.get("sovereign_kb.cli")
    _circuit = getattr(_pkg, "_EMBED_CIRCUIT_OPEN", _EMBED_CIRCUIT_OPEN) if _pkg is not None else _EMBED_CIRCUIT_OPEN
    _active = getattr(_pkg, "_ACTIVE_EMBED_URL", _ACTIVE_EMBED_URL) if _pkg is not None else _ACTIVE_EMBED_URL
    if os.environ.get("KB_NO_EMBED") == "1" or _circuit:
        return None

    endpoints = tuple(get_embed_endpoints())
    cache_key = (EMBED_MODEL, endpoints, id(urllib.request.urlopen), text[:3600])
    with _CACHE_LOCK:
        cached_vec = _EMBED_QUERY_CACHE.get(cache_key)
        if cached_vec is not None:
            _EMBED_QUERY_CACHE.move_to_end(cache_key)
            return list(cached_vec)

    candidates = [_active] if _active else list(endpoints)

    for url in candidates:
        if not url:
            continue
        for limit in (3600, 1800):
            payload = json.dumps({"model": EMBED_MODEL, "prompt": text[:limit]}).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=6) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    vec = data.get("embedding")
                    if isinstance(vec, list) and len(vec) > 0:
                        _ACTIVE_EMBED_URL = url
                        if _pkg is not None:
                            _pkg._ACTIVE_EMBED_URL = url
                        with _CACHE_LOCK:
                            _EMBED_QUERY_CACHE[cache_key] = tuple(float(x) for x in vec)
                            _EMBED_QUERY_CACHE.move_to_end(cache_key)
                            if len(_EMBED_QUERY_CACHE) > _EMBED_QUERY_CACHE_MAX:
                                _EMBED_QUERY_CACHE.popitem(last=False)
                        return vec
            except urllib.error.HTTPError:
                continue
            except Exception:
                if (_pkg is not None and getattr(_pkg, "_ACTIVE_EMBED_URL", None) == url) or _ACTIVE_EMBED_URL == url:
                    _ACTIVE_EMBED_URL = None
                    if _pkg is not None:
                        _pkg._ACTIVE_EMBED_URL = None
                break
    if not _circuit:
        _EMBED_CIRCUIT_OPEN = True
        if _pkg is not None:
            _pkg._EMBED_CIRCUIT_OPEN = True
        print(
            "[skb] Notice: Local embedding endpoint (Ollama) not reachable; indexing with SQLite FTS5 lexical search (pass --no-embed to silence).",
            file=sys.stderr,
        )
    return None


def cosine_sim(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=False))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def compile_fts_query(query: str) -> tuple[str, list[str]]:
    """
    Compile user query into safe FTS5 syntax while preserving hyphenated/dotted identifiers
    (e.g. 'api-gateway' -> '"api gateway"' OR "api" OR "gateway") and Greek/Latin accent folding.
    """
    clauses: list[str] = []
    exact_identifiers: list[str] = []

    for raw_tok in query.split():
        clean_raw = raw_tok.strip(".,;!?()[]{}<>\"'")
        if not clean_raw:
            continue

        if any(sep in clean_raw for sep in ("-", ".", "_", "/", ":")) or (
            any(c.isdigit() for c in clean_raw) and any(c.isalpha() for c in clean_raw)
        ):
            if len(clean_raw) >= 2:
                exact_identifiers.append(clean_raw.lower())

        sub_parts = [p for p in re.findall(r"\w+", clean_raw) if len(p) >= 2 or p.isdigit()]
        if not sub_parts:
            continue

        if len(sub_parts) > 1:
            phrase = " ".join(sub_parts)
            clauses.append(f'"{phrase}"')
            folded_phrase = fold_accents(phrase)
            if folded_phrase != phrase.lower():
                clauses.append(f'"{folded_phrase}"')
            for sp in sub_parts:
                if len(sp) >= 2:
                    clauses.append(f'"{sp}"')
        else:
            tok = sub_parts[0]
            clauses.append(f'"{tok}"')
            folded_tok = fold_accents(tok)
            if folded_tok != tok.lower():
                clauses.append(f'"{folded_tok}"')

    seen: set[str] = set()
    dedup_clauses = []
    for c in clauses:
        if c not in seen:
            seen.add(c)
            dedup_clauses.append(c)

    return " OR ".join(dedup_clauses), exact_identifiers


def _is_vault_no_embed(vault_dir: Path, explicit_flag: bool = False) -> bool:
    if explicit_flag or os.environ.get("KB_NO_EMBED") == "1":
        return True
    vcfg = vault_dir / ".kb" / "vault_config.json"
    if vcfg.is_file():
        try:
            return bool(json.loads(vcfg.read_text(encoding="utf-8")).get("no_embed", False))
        except Exception:
            return False
    return False
