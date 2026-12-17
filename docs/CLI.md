# Full CLI Reference — Power-User & Experimental Commands

The everyday memory commands (`skb init`, `skb capture`, `skb search`, `skb ask`, `skb sync`, `skb verify`, `skb push`, `skb dashboard`, `skb me`, `skb status`) are in the [README](../README.md#-everyday-cli-commands). None of the commands below are needed to use `skb` as a memory; they are optional subsystems that ship in the same package.

`skb search` also accepts `--jepa`, which fuses a fifth latent channel from the [vault JEPA model](JEPA.md) into the ranking.

| What you want to do | Command |
| :--- | :--- |
| Print zero-context-tax Creative Mode Resumption Packet(s) (`all`, `math`, `compute`, `spatial`, `writing`) | `skb resume math` |
| Build polyglot AST/SCIP symbol & call graph and slice $k$-hop dependency subgraphs | `skb code-graph . -q "compute_goldwood_index"` |
| Run AST mutation kill-ratio probe, property-fuzz check (`GWI-SCI-06`) & formal proof verifier (`GWI-SCI-07`) | `skb falsify . --run-mutations` |
| Audit 3D Gaussian Splatting (`.ply`, `.splat`, `.ksplat`, `.spz`) assets for WebXR/Quest 3 budgets | `skb splat .` |
| Train and query the Unified Vault JEPA world model (`train`, `predict`, `plan`, `search`, `gaps`, `surprise`, `bench`, `hjepa`, `soar`, `heal`, `code`, `status`) | `skb jepa status` |
| Build privacy-filtered datasets, train 4 sovereign vault models & serve warm Critic/Embedder (`datasets`, `embedder`, `critic`, `nanolm`, `serve`, `audit`, `search`) | `skb train datasets --track retrieval` |
| Draft, certify, resolve, and export compact agent grounding context for vault terms (`skb ontology draft`, `skb ontology certify`, `skb ontology uncertify`, `skb ontology remove`, `skb ontology show`, `skb ontology resolve`, `skb ontology context`) | `skb ontology show` |
| Manage 8-component agent harness, run contrastive Propose-Probe-Compose loops, recall SHA-256-chained experiences, and export compact context (`skb harness init`, `skb harness show`, `skb harness add`, `skb harness retire`, `skb harness propose`, `skb harness probe`, `skb harness compose`, `skb harness recall`, `skb harness verify`, `skb harness context`) | `skb harness show` |
| Run Autonomous Human-Like Video Playback Audit (native `.mp4` stream to Bedrock Nova Pro + Triad keyframes) | `skb video audit artifacts/walkthrough_compressed.mp4` |
| Run pre-seal cross-lineage adversarial challenge, independence calibration (`N_eff >= 1.80`), and human adjudication (`skb elenchus` / `organon elenchus`) | `skb elenchus run .` |
| Run the Unified Sovereign Organon CLI (`organon status`, `organon showcase`, `organon task`, `organon elenchus`, `organon finish`, `organon sync-state`, `organon chain`, `organon evr`) | `organon status --all-nodes` |
| Run Pistis On-Chain Bilateral Negotiation, RFC 6962 Merkle Anchor, PhD Tokenomics & Software Aristocracy (`skb chain` / `organon chain`) | `organon chain full-suite` |
| Pack, inspect, search, query via SQL, zero-copy `mmap` tensors, Merkle-verify, and seal GWI/Paper/Vault/Show/Twin `.evr` ("Everything" v1.0) capsules (`evr`, `skb evr`, `organon evr`, `evr seal-gwi --require-elenchus`, `evr seal-paper`, `evr pack-vault`, `evr pack-show`, `evr pack-twin`, `skb gwi audit --seal --require-elenchus`) | `evr bench` |
| Generate a 0600 `.evr` signing key, register trusted signers, seal with `--key-file`, and require a registry-trusted signature (`evr keygen --name NAME [--out PATH] [--print-key]`, `evr trust add <keyfile> [--name]`, `evr trust list`, `evr trust remove <key_id>`, `evr verify --require-trusted`) | `evr keygen --name me` |

| Run any command with `--help` for its flags. Subsystem guides: [Architecture](ARCHITECTURE.md), [GWI](GWI.md), [Scaffolding](SCAFFOLDING.md), [RSI & Soar](RSI.md), [JEPA](JEPA.md), [Training](TRAINING.md). The complete feature-to-test mapping is in the [Feature Catalog](FEATURE_CATALOG.md).

## Vault Hygiene, Compaction & Hot-Index Exclusion

- **Clean local caches & compact SQLite (`skb clean`)**: `skb clean [--dry-run] [--json]` removes untracked `__pycache__`, `*.pyc`, `.pytest_cache`, `.ruff_cache`, `.DS_Store`, and stale `.kb/hips-*.tmp.*`/`.old.*` artifacts, runs `PRAGMA wal_checkpoint(TRUNCATE)` + `VACUUM` on `.kb/index.db`, and reports large untracked media or worktree advisories without deleting user files.
- **Upgrade local checkout & tool install (`skb upgrade`)**: `skb upgrade [--check] [--dry-run] [--no-fetch] [--json]` fetches `gitlab`/`origin`, fast-forwards clean checkouts, and reinstalls the `uv tool` copy when behind or stale.
- **Explicit compaction (`skb sync --vacuum`)**: Forces WAL checkpoint + `VACUUM` after indexing (auto-compaction also runs whenever freelist pages exceed `4 MiB` and `10%` of `.kb/index.db`).
- **Hot-index exclusion (`exclude_index_globs` & `index: false`)**: Add `"exclude_index_globs": ["archive/**"]` to `.kb/vault_config.json` (or `index: false` in a note's YAML frontmatter) to keep notes in `documents`/`links` for Gate 1–3 verification while excluding their chunks from FTS5, vectors, and HIPS.
