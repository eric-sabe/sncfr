# ADR-0005: Knowledge Base Markdown Synchronization and Conversion Engine

- **Status**: Accepted
- **Date**: 2026-12-14
- **Spec**: [`docs/specs/kb-markdown-sync.md`](../specs/kb-markdown-sync.md) (§Requirements 2–6, §Architecture)

## Context

ServiceNow Knowledge Base articles are stored as HTML blobs edited in a rich-text editor. Authors who want Git history, pull-request review, bulk linting, or agent-assisted editing cannot work on HTML blobs cleanly without a deterministic local Markdown representation and a conflict-aware sync workflow.

Three foundational design choices govern the `sncfr kb` namespace:

1. **Conversion engine**: whether to shell out to Pandoc or build a native Rust HTML $\leftrightarrow$ GFM pipeline.
2. **Local representation and determinism**: how articles, metadata, attachments, and sync baselines live on disk so Git diffs stay clean and safe against hostile inputs.
3. **Baseline and conflict model**: how local and remote edits are compared without trusting files inside a shared repository as evidence of ServiceNow state.

## Decision

### 1. Conversion Engine: Native Rust over Pandoc (OQ-KB-1)

We use native Rust libraries rather than shelling out to Pandoc at runtime:

- **GFM parse and render**: `comrak` (CommonMark + GFM compliant, deterministic output, preserves raw HTML for downstream sanitization).
- **HTML parsing**: `scraper` (`0.23`, wrapping `html5ever` + `ego-tree`). Chosen over `markup5ever_rcdom` because `markup5ever_rcdom` only publishes `-unofficial` prereleases on crates.io, whereas `scraper` provides a stable, safe DOM tree over `html5ever` with `Html::parse_fragment`.
- **Editor-profile sanitization**: `ammonia` (allowlist sanitizer built on `html5ever`), producing a crate-private `SanitizedBody` type.
- **YAML parsing (`serde_yaml` 0.9)**: kept for 0.3.0 to avoid churn across existing output serialization; all KB YAML inputs pass a strict pre-parse guard rejecting inputs over 1 MiB, YAML anchors/aliases, and custom tags (`KB-CONV-11`). Replacing archived `serde_yaml` is tracked as a post-0.3.0 maintenance task.

**Why not Pandoc at runtime?**
- `sncfr` ships as a single static binary for locked-down corporate workstations where installing external binaries (and GPL-licensed Pandoc) is often blocked.
- Round-trip fidelity requires per-element structured findings (`<kind>:<path>`, severity, origin) whenever an HTML construct cannot map cleanly to GFM or is stripped by the editor profile. Pandoc's `-t gfm` drops or flattens unsupported HTML silently without structured diagnostics.
- Pandoc remains available only as an opt-in cross-check in the developer test suite (`SNCFR_PANDOC_XCHECK=1`), never in CI or runtime execution.

### 2. Local Sync Model and Determinism (KB-LOC-1..10, AN-KB-5)

Each article lives in `<root>/<number>/` containing:
- `article.md` (editable GFM; absent for unsupported wiki or Markdown-type bodies),
- `metadata.yaml` (`servicenow` identity block, `title`, pack-mapped `fields`, `read_restricted`, and local-only `management` block),
- `original.html` (or `original.wiki` / `original-body.txt`, exact remote body),
- `assets/` (sanitized, collision-free attachment files),
- `.snkb-state.json` (deterministic sync baseline, committed to Git; holds no article text, credentials, cookies, tokens, or user display names).

Every file written by `sncfr kb` is deterministic (UTF-8, LF, single trailing newline, fixed key ordering, no wall-clock timestamps that change when remote state is unchanged) and rewritten only when its content changes. Pulling an unchanged article twice leaves every file byte-identical.

Writes stage into a sibling directory with random name and exclusive creation, then swap atomically with `.snkb-state.json` renamed last. On Unix, directories are `0700` and files `0600`. Every read and write inside an article directory uses handle-relative no-follow I/O (`openat` + `O_NOFOLLOW`) and holds an advisory lock (`.snkb.lock`).

A `CONVERTER_VERSION` constant is recorded in `.snkb-state.json`. Upgrading the converter never flags untouched files as local edits; `status` and `diff` report converter drift explicitly.

### 3. Baseline and Conflict Model (KB-CONF-1..7, AN-KB-7)

Files in an article directory may come from a shared Git repository and are treated as untrusted input (ADV-2), never as proof of remote ServiceNow state:

- For offline commands (`kb validate`, `kb diff --offline`), `original.html` is used as the baseline only after its SHA-256 matches `.snkb-state.json` (exit `2` `KB_BASELINE_TAMPERED` otherwise).
- For `kb push`, the baseline record is re-read from ServiceNow in the same invocation; its canonical hash must match sync state, and the preview diff is built from the instance-fetched body.
- Conflict checks inspect both the baseline record and the push target (draft) record. Any canonical body or mapped metadata divergence causes exit `10` (`SYNC_CONFLICT`) with zero mutating requests.
- `sncfr` never auto-merges. `kb refresh` writes the changed remote record into `.snkb-remote/` without modifying `article.md`; after the author merges manually, `kb refresh --mark-merged` re-reads the remote record from ServiceNow (never trusting `.snkb-remote/` files), warns about any unmerged remote hunks, and advances the baseline.

## Consequences

- Authors get clean, reviewable Git diffs and offline fidelity validation without external runtime dependencies.
- Collaborators share `.snkb-state.json` in Git so conflicts are caught across machines without leaking credentials or article prose in state files.
- Hostile HTML and hostile repository commits (symlinks, tampered baselines, hidden prompt-injection content) are bounded and rejected before any network write.
