"""Pure-stdlib certified semantic ontology layer (`skb ontology`, F-25).

Implements a *Draft -> Certify -> Resolve/Expose* semantic map stored in
``<vault>/.kb/ontology.json`` without modifying user Markdown files.
Only ``status == "certified"`` entries affect ``hybrid_retrieve()`` query
expansion and source-note boosting.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from .cli.config_db import _vault_lock, fold_accents, resolve_vault_dir
from .cli.markdown_embed import (
    _find_frontmatter_end,
    build_stem_lookup,
    extract_wikilinks,
    list_vault_md_files,
    parse_frontmatter,
)

SCHEMA_VERSION = 1

# Mtime-keyed cache: {str(ontology_path): (mtime_ns, certified_entries_tuple)}
_CERTIFIED_CACHE: dict[str, tuple[int, tuple[dict[str, Any], ...]]] = {}

_PAREN_ACRONYM_RE = re.compile(r"([A-Za-z][A-Za-z0-9\s\-/]{2,60}?)\s*\(\s*`?([A-Za-z0-9][A-Za-z0-9\-_+]{1,18})`?\s*\)")
_BOLD_DEF_RE = re.compile(
    r"^\s*(?:[-*]\s+)?\*\*([^*\n]{2,64})\*\*(?:\s*\(\s*`?([^()`\n]{1,24})`?\s*\))?\s*(?:—|--|:|-)\s+(.{8,240})$"
)
_HEADING_RE = re.compile(r"^#{1,3}\s+(.+?)\s*$")


def ontology_path(vault_dir: Path) -> Path:
    """Return the path to ``<vault>/.kb/ontology.json``."""
    return vault_dir / ".kb" / "ontology.json"


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _slugify(text: str) -> str:
    folded = fold_accents(text).strip()
    slug = re.sub(r"[^a-z0-9]+", "-", folded).strip("-")
    return slug or "term"


def _empty_ontology() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": _utc_now_iso(),
        "terms": {},
    }


def _dedupe_strs(items: list[str] | tuple[str, ...] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items or ():
        s = str(raw).strip()
        if not s:
            continue
        key = fold_accents(s)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def _dedupe_relations(rels: list[dict[str, str]] | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for r in rels or ():
        pred = str(r.get("predicate", "related_to")).strip() or "related_to"
        tgt = _slugify(str(r.get("target", "")))
        if not tgt or tgt == "term":
            continue
        key = (pred, tgt)
        if key not in seen:
            seen.add(key)
            out.append({"predicate": pred, "target": tgt})
    return out


def _normalize_term_record(slug: str, rec: dict[str, Any]) -> dict[str, Any]:
    canonical = str(rec.get("canonical") or slug).strip()
    status = str(rec.get("status") or "draft").strip().lower()
    if status not in ("draft", "certified"):
        status = "draft"
    aliases = _dedupe_strs([a for a in rec.get("aliases", []) if fold_accents(str(a)) != fold_accents(canonical)])
    return {
        "slug": _slugify(slug),
        "canonical": canonical,
        "aliases": aliases,
        "definition": str(rec.get("definition") or "").strip(),
        "source_notes": _dedupe_strs(rec.get("source_notes", [])),
        "relations": _dedupe_relations(rec.get("relations", [])),
        "status": status,
        "certified_at": rec.get("certified_at") if status == "certified" else None,
    }


def load_ontology(vault_dir: Path) -> dict[str, Any]:
    """Load ``.kb/ontology.json`` or return an empty v1 structure."""
    path = ontology_path(vault_dir)
    if not path.is_file():
        return _empty_ontology()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return _empty_ontology()
        raw_terms = raw.get("terms", {})
        terms: dict[str, Any] = {}
        if isinstance(raw_terms, dict):
            for slug, rec in raw_terms.items():
                if isinstance(rec, dict):
                    norm = _normalize_term_record(str(slug), rec)
                    terms[norm["slug"]] = norm
        return {
            "schema_version": int(raw.get("schema_version", SCHEMA_VERSION)),
            "updated_at": str(raw.get("updated_at") or _utc_now_iso()),
            "terms": terms,
        }
    except Exception:
        return _empty_ontology()


def save_ontology(vault_dir: Path, data: dict[str, Any]) -> Path:
    """Persist ``.kb/ontology.json`` atomically and invalidate the certified cache."""
    path = ontology_path(vault_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "updated_at": _utc_now_iso(),
        "terms": dict(sorted(data.get("terms", {}).items())),
    }
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)
    _CERTIFIED_CACHE.pop(str(path), None)
    return path


def load_certified_index(vault_dir: Path) -> tuple[dict[str, Any], ...]:
    """Return mtime-cached tuple of certified term records (empty if absent)."""
    path = ontology_path(vault_dir)
    if not path.is_file():
        _CERTIFIED_CACHE.pop(str(path), None)
        return ()
    try:
        mtime_ns = path.stat().st_mtime_ns
    except OSError:
        return ()
    key = str(path)
    cached = _CERTIFIED_CACHE.get(key)
    if cached is not None and cached[0] == mtime_ns:
        return cached[1]
    data = load_ontology(vault_dir)
    certified = tuple(rec for rec in data["terms"].values() if rec.get("status") == "certified")
    _CERTIFIED_CACHE[key] = (mtime_ns, certified)
    return certified


def _strip_frontmatter_and_fences(text: str) -> str:
    end = _find_frontmatter_end(text)
    body = text[end + 5 :] if end != -1 else text
    out_lines: list[str] = []
    in_fence = False
    for line in body.splitlines():
        if re.match(r"^\s*(?:```|~~~)", line):
            in_fence = not in_fence
            continue
        if not in_fence:
            out_lines.append(line)
    return "\n".join(out_lines)


def _first_prose_sentence(body: str) -> str:
    for line in body.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ">", "|", "-", "*", "`", "![", "[[")):
            continue
        cleaned = re.sub(r"\[\[([^\]|]+)(?:\|([^\]]+))?\]\]", lambda m: m.group(2) or m.group(1), s)
        cleaned = re.sub(r"`([^`]+)`", r"\1", cleaned).strip()
        if len(cleaned) >= 16:
            return cleaned[:220]
    return ""


def _add_candidate(
    candidates: dict[str, dict[str, Any]],
    canonical: str,
    *,
    aliases: list[str] | None = None,
    definition: str = "",
    source_note: str = "",
    relations: list[dict[str, str]] | None = None,
) -> str:
    clean_canon = re.sub(r"\s+", " ", canonical).strip(" :-–—`*")
    if len(clean_canon) < 2:
        return ""
    slug = _slugify(clean_canon)
    if slug == "term":
        return ""
    entry = candidates.setdefault(
        slug,
        {
            "slug": slug,
            "canonical": clean_canon,
            "aliases": [],
            "definition": "",
            "source_notes": [],
            "relations": [],
            "status": "draft",
            "certified_at": None,
        },
    )
    if aliases:
        entry["aliases"] = _dedupe_strs(
            [*entry["aliases"], *[a for a in aliases if fold_accents(a) != fold_accents(entry["canonical"])]]
        )
    if definition and not entry["definition"]:
        entry["definition"] = definition.strip()[:240]
    if source_note:
        entry["source_notes"] = _dedupe_strs([*entry["source_notes"], source_note])
    if relations:
        entry["relations"] = _dedupe_relations([*entry["relations"], *relations])
    return slug


def draft_ontology(vault_dir: Path, *, max_terms: int = 200) -> dict[str, Any]:
    """Scan non-episodic Markdown notes and draft candidate terms into ``.kb/ontology.json``.

    Existing entries with ``status == "certified"`` are never overwritten or downgraded.
    """
    md_files = list_vault_md_files(vault_dir)
    stem_lookup = build_stem_lookup(vault_dir, md_files)
    candidates: dict[str, dict[str, Any]] = {}
    link_in_degree: Counter[str] = Counter()
    doc_links: dict[str, list[str]] = {}
    doc_slugs: dict[str, str] = {}

    non_episodic = [p for p in md_files if not str(p.relative_to(vault_dir)).startswith("04-episodic/")]
    scan_files = non_episodic if non_episodic else md_files

    for p in scan_files:
        rel = str(p.relative_to(vault_dir))
        text = p.read_text(encoding="utf-8", errors="replace")
        meta = parse_frontmatter(text)
        body = _strip_frontmatter_and_fences(text)

        links = extract_wikilinks(text, stem_lookup=stem_lookup, source_rel_path=rel)
        doc_links[rel] = links
        for tgt in links:
            if tgt != rel:
                link_in_degree[tgt] += 1

        title = str(meta.get("title") or p.stem).strip()
        fm_aliases = [str(a) for a in meta.get("aliases", []) if str(a).strip()]
        m_title = _PAREN_ACRONYM_RE.search(title)
        title_canon = title
        extra_aliases = list(fm_aliases)
        if m_title:
            title_canon = m_title.group(1).strip()
            extra_aliases.append(m_title.group(2).strip())

        if rel != "INDEX.md":
            doc_slug = _add_candidate(
                candidates,
                title_canon,
                aliases=extra_aliases,
                definition=_first_prose_sentence(body),
                source_note=rel,
            )
            if doc_slug:
                doc_slugs[rel] = doc_slug

        for line in body.splitlines():
            m_head = _HEADING_RE.match(line)
            if m_head:
                heading_txt = m_head.group(1).strip()
                m_acr = _PAREN_ACRONYM_RE.search(heading_txt)
                if m_acr:
                    _add_candidate(
                        candidates,
                        m_acr.group(1),
                        aliases=[m_acr.group(2)],
                        source_note=rel,
                    )
                continue

            m_bold = _BOLD_DEF_RE.match(line)
            if m_bold:
                b_term = m_bold.group(1).strip()
                b_alias = m_bold.group(2).strip("` ") if m_bold.group(2) else ""
                b_def = m_bold.group(3).strip()
                b_aliases = [b_alias] if b_alias else []
                m_b_acr = _PAREN_ACRONYM_RE.search(b_term)
                if m_b_acr:
                    b_term = m_b_acr.group(1).strip()
                    b_aliases.append(m_b_acr.group(2).strip())
                _add_candidate(
                    candidates,
                    b_term,
                    aliases=b_aliases,
                    definition=b_def,
                    source_note=rel,
                )

    for src_rel, src_slug in doc_slugs.items():
        rels = [
            {"predicate": "links_to", "target": doc_slugs[tgt]}
            for tgt in doc_links.get(src_rel, ())
            if tgt in doc_slugs and tgt != src_rel and link_in_degree.get(tgt, 0) >= 2
        ]
        if rels and src_slug in candidates:
            candidates[src_slug]["relations"] = _dedupe_relations([*candidates[src_slug]["relations"], *rels])

    with _vault_lock(vault_dir):
        existing = load_ontology(vault_dir)
        terms = existing["terms"]
        added = 0
        updated_drafts = 0
        preserved_certified = 0

        ranked_candidates = sorted(
            candidates.values(),
            key=lambda c: (1 if c["aliases"] else 0, 1 if c["definition"] else 0, len(c["source_notes"])),
            reverse=True,
        )[: max(1, max_terms)]

        for cand in ranked_candidates:
            slug = cand["slug"]
            if slug in terms:
                if terms[slug].get("status") == "certified":
                    preserved_certified += 1
                    continue
                terms[slug] = _normalize_term_record(slug, cand)
                updated_drafts += 1
            else:
                terms[slug] = _normalize_term_record(slug, cand)
                added += 1

        existing["terms"] = terms
        saved_path = save_ontology(vault_dir, existing)

    return {
        "vault": str(vault_dir),
        "ontology_path": str(saved_path),
        "added_drafts": added,
        "updated_drafts": updated_drafts,
        "preserved_certified": preserved_certified,
        "total_terms": len(terms),
        "certified_count": sum(1 for t in terms.values() if t.get("status") == "certified"),
    }


def _find_term_slug(terms: dict[str, Any], term_or_slug: str) -> str:
    direct = _slugify(term_or_slug)
    if direct in terms:
        return direct
    folded = fold_accents(term_or_slug).strip()
    for slug, rec in terms.items():
        if fold_accents(rec.get("canonical", "")) == folded:
            return slug
    return direct


def _parse_relations(rel_args: list[str] | None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for raw in rel_args or ():
        if ":" in raw:
            pred, tgt = raw.split(":", 1)
            out.append({"predicate": pred.strip() or "related_to", "target": _slugify(tgt)})
        else:
            out.append({"predicate": "related_to", "target": _slugify(raw)})
    return out


def certify_term(
    vault_dir: Path,
    term: str,
    *,
    aliases: list[str] | None = None,
    definition: str | None = None,
    source_notes: list[str] | None = None,
    relations: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Promote an existing draft or create a new certified ontology term."""
    with _vault_lock(vault_dir):
        data = load_ontology(vault_dir)
        terms = data["terms"]
        slug = _find_term_slug(terms, term)
        existing = terms.get(slug, {})
        canonical = str(existing.get("canonical") or term.strip() or slug)
        merged_aliases = _dedupe_strs([*(existing.get("aliases") or []), *(aliases or [])])
        merged_notes = _dedupe_strs([*(existing.get("source_notes") or []), *(source_notes or [])])
        merged_rels = _dedupe_relations([*(existing.get("relations") or []), *(relations or [])])
        final_def = definition.strip() if definition is not None else str(existing.get("definition") or "")

        rec = _normalize_term_record(
            slug,
            {
                "slug": slug,
                "canonical": canonical,
                "aliases": merged_aliases,
                "definition": final_def,
                "source_notes": merged_notes,
                "relations": merged_rels,
                "status": "certified",
                "certified_at": _utc_now_iso(),
            },
        )
        terms[slug] = rec
        data["terms"] = terms
        save_ontology(vault_dir, data)
    return rec


def uncertify_term(vault_dir: Path, term: str) -> dict[str, Any] | None:
    """Demote a certified term back to draft status."""
    with _vault_lock(vault_dir):
        data = load_ontology(vault_dir)
        terms = data["terms"]
        slug = _find_term_slug(terms, term)
        if slug not in terms:
            return None
        terms[slug]["status"] = "draft"
        terms[slug]["certified_at"] = None
        save_ontology(vault_dir, data)
        return terms[slug]


def remove_term(vault_dir: Path, term: str) -> bool:
    """Delete a term from ``.kb/ontology.json``."""
    with _vault_lock(vault_dir):
        data = load_ontology(vault_dir)
        terms = data["terms"]
        slug = _find_term_slug(terms, term)
        if slug not in terms:
            return False
        del terms[slug]
        save_ontology(vault_dir, data)
        return True


def resolve_query_terms(vault_dir: Path, query: str, *, include_drafts: bool = False) -> list[dict[str, Any]]:
    """Match query text against certified (or draft) ontology terms using word-boundary accent folding."""
    if not query or not query.strip():
        return []
    if include_drafts:
        candidates = tuple(load_ontology(vault_dir)["terms"].values())
    else:
        candidates = load_certified_index(vault_dir)
    if not candidates:
        return []

    folded_q = fold_accents(query)
    matched: list[tuple[int, dict[str, Any]]] = []
    for rec in candidates:
        surface_forms = _dedupe_strs([rec.get("canonical", ""), *rec.get("aliases", [])])
        best_len = 0
        matched_form = ""
        for form in surface_forms:
            f_form = fold_accents(form).strip()
            if len(f_form) < 2:
                continue
            pattern = rf"(?<!\w){re.escape(f_form)}(?!\w)"
            if re.search(pattern, folded_q) and len(f_form) > best_len:
                best_len = len(f_form)
                matched_form = form
        if best_len > 0:
            item = dict(rec)
            item["matched_on"] = matched_form
            matched.append((best_len, item))

    matched.sort(key=lambda pair: (-pair[0], pair[1]["slug"]))
    return [pair[1] for pair in matched]


def format_grounding_context(matches: list[dict[str, Any]]) -> str:
    """Format matched ontology terms into a compact grounding block for AI agents."""
    if not matches:
        return ""
    lines = ["=== Certified Ontology Grounding ==="]
    for m in matches:
        aliases_str = f" (aliases: {', '.join(m['aliases'])})" if m.get("aliases") else ""
        lines.append(f"- {m['canonical']}{aliases_str} [{m['status']}]")
        if m.get("definition"):
            lines.append(f"  definition: {m['definition']}")
        if m.get("source_notes"):
            lines.append(f"  sources: {', '.join(m['source_notes'])}")
        if m.get("relations"):
            rel_txt = ", ".join(f"{r['predicate']}->{r['target']}" for r in m["relations"])
            lines.append(f"  relations: {rel_txt}")
    return "\n".join(lines)


def register_ontology_subparser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    show_all_aliases: bool = False,
) -> None:
    """Register the `skb ontology` subcommand group."""
    p_ont = (
        sub.add_parser(
            "ontology",
            help="Manage certified vault semantic layer (draft, certify, show, resolve, context)",
        )
        if show_all_aliases
        else sub.add_parser("ontology")
    )
    ont_sub = p_ont.add_subparsers(dest="ontology_cmd", metavar="{draft,certify,uncertify,remove,show,resolve,context}")

    p_draft = ont_sub.add_parser("draft", help="Extract candidate terms from vault Markdown into .kb/ontology.json")
    p_draft.add_argument("--max-terms", type=int, default=200, help="Maximum drafted terms to retain (default: 200)")
    p_draft.add_argument("--json", action="store_true", help="Emit JSON output")

    p_cert = ont_sub.add_parser("certify", help="Certify a term with canonical aliases, definition, and source notes")
    p_cert.add_argument("term", help="Term name or slug to certify")
    p_cert.add_argument("--alias", action="append", default=[], help="Alias to associate (repeatable)")
    p_cert.add_argument("--def", dest="definition", default=None, help="Canonical 1-2 sentence definition")
    p_cert.add_argument("--note", action="append", default=[], help="Authoritative source note rel_path (repeatable)")
    p_cert.add_argument("--rel", action="append", default=[], help="Relation as predicate:target-slug (repeatable)")
    p_cert.add_argument("--json", action="store_true", help="Emit JSON output")

    p_uncert = ont_sub.add_parser("uncertify", help="Demote a certified term back to draft status")
    p_uncert.add_argument("term", help="Term name or slug")
    p_uncert.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rm = ont_sub.add_parser("remove", help="Remove a term from .kb/ontology.json")
    p_rm.add_argument("term", help="Term name or slug")
    p_rm.add_argument("--json", action="store_true", help="Emit JSON output")

    p_show = ont_sub.add_parser("show", help="List terms in .kb/ontology.json")
    p_show.add_argument("--certified-only", action="store_true", help="Show only certified terms")
    p_show.add_argument("--drafts-only", action="store_true", help="Show only draft terms")
    p_show.add_argument("--json", action="store_true", help="Emit JSON output")

    p_res = ont_sub.add_parser("resolve", help="Resolve query text against certified ontology terms")
    p_res.add_argument("query", nargs="+", help="Query string to resolve")
    p_res.add_argument("--include-drafts", action="store_true", help="Also match uncertified draft terms")
    p_res.add_argument("--json", action="store_true", help="Emit JSON output")

    p_ctx = ont_sub.add_parser("context", help="Render compact ontology grounding block for a query")
    p_ctx.add_argument("query", nargs="+", help="Query string to ground")
    p_ctx.add_argument("--include-drafts", action="store_true", help="Also match uncertified draft terms")
    p_ctx.add_argument("--json", action="store_true", help="Emit JSON output")


def cmd_ontology(args: argparse.Namespace) -> None:
    """Execute `skb ontology` subcommands."""
    vault_dir = resolve_vault_dir(getattr(args, "vault", None), must_exist=True)
    subcmd = getattr(args, "ontology_cmd", None) or "show"
    as_json = bool(getattr(args, "json", False))

    if subcmd == "draft":
        rep = draft_ontology(vault_dir, max_terms=int(getattr(args, "max_terms", 200)))
        if as_json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
        else:
            print(
                f"[skb ontology draft] added={rep['added_drafts']} updated={rep['updated_drafts']} "
                f"preserved_certified={rep['preserved_certified']} total={rep['total_terms']}"
            )
        return

    if subcmd == "certify":
        rec = certify_term(
            vault_dir,
            args.term,
            aliases=getattr(args, "alias", []),
            definition=getattr(args, "definition", None),
            source_notes=getattr(args, "note", []),
            relations=_parse_relations(getattr(args, "rel", [])),
        )
        if as_json:
            print(json.dumps(rec, indent=2, ensure_ascii=False))
        else:
            print(f"[skb ontology certify] {rec['slug']} ({rec['canonical']}) -> certified")
        return

    if subcmd == "uncertify":
        rec_or_none = uncertify_term(vault_dir, args.term)
        if rec_or_none is None:
            print(f"[skb ontology] Term '{args.term}' not found.", file=sys.stderr)
            sys.exit(1)
        if as_json:
            print(json.dumps(rec_or_none, indent=2, ensure_ascii=False))
        else:
            print(f"[skb ontology uncertify] {rec_or_none['slug']} -> draft")
        return

    if subcmd == "remove":
        removed = remove_term(vault_dir, args.term)
        if not removed:
            print(f"[skb ontology] Term '{args.term}' not found.", file=sys.stderr)
            sys.exit(1)
        if as_json:
            print(json.dumps({"removed": args.term}, indent=2))
        else:
            print(f"[skb ontology remove] Removed '{args.term}'")
        return

    if subcmd in ("resolve", "context"):
        query = " ".join(args.query)
        include_drafts = bool(getattr(args, "include_drafts", False))
        matches = resolve_query_terms(vault_dir, query, include_drafts=include_drafts)
        context_block = format_grounding_context(matches)
        if as_json:
            print(
                json.dumps(
                    {
                        "query": query,
                        "count": len(matches),
                        "matches": matches,
                        "context": context_block,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        elif subcmd == "context":
            print(context_block if context_block else "No certified ontology matches.")
        else:
            if not matches:
                print(f"No ontology matches for: {query}")
            else:
                for m in matches:
                    print(
                        f"- {m['canonical']} [{m['status']}] matched_on='{m['matched_on']}' sources={m['source_notes']}"
                    )
        return

    data = load_ontology(vault_dir)
    terms = list(data["terms"].values())
    if getattr(args, "certified_only", False):
        terms = [t for t in terms if t.get("status") == "certified"]
    elif getattr(args, "drafts_only", False):
        terms = [t for t in terms if t.get("status") == "draft"]

    if as_json:
        print(
            json.dumps(
                {
                    "vault": str(vault_dir),
                    "schema_version": data["schema_version"],
                    "count": len(terms),
                    "terms": terms,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        cert_n = sum(1 for t in data["terms"].values() if t.get("status") == "certified")
        print(f"=== Vault Ontology ({len(data['terms'])} terms, {cert_n} certified) ===")
        for t in terms:
            al = f" aliases={t['aliases']}" if t.get("aliases") else ""
            print(f"  [{t['status']:9s}] {t['slug']} :: {t['canonical']}{al}")
