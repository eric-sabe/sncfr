# `sncfr kb` — Knowledge Base Markdown Sync Guide

`sncfr kb` exports ServiceNow Knowledge Base articles into deterministic local Markdown directories, validates HTML $\leftrightarrow$ Markdown round-trip fidelity offline, detects remote/local conflicts, and pushes reviewed revisions back to existing ServiceNow **Draft** versions.

## Quickstart

```bash
# 1. Export an article (creates ./knowledge/KB0001234/ in `imported` mode)
sncfr kb pull KB0001234

# 2. Validate offline HTML <-> Markdown round-trip fidelity
sncfr kb validate KB0001234

# 3. Inspect versions, freshness, and 5-category diff
sncfr kb status KB0001234
sncfr kb diff KB0001234

# 4. To push revisions:
#    a) In ServiceNow UI, open KB0001234 and click "Checkout" to create a Draft version.
#    b) In ./knowledge/KB0001234/metadata.yaml, set `management.mode: managed` (or `git-managed`).
#    c) Edit ./knowledge/KB0001234/article.md and preview the push (read-only):
sncfr kb push KB0001234

# 5. Commit the previewed plan to the Draft version:
sncfr kb push KB0001234 --write --plan <sha256>

# 6. Open the printed ServiceNow URL and click "Submit for review" when ready.
```

## Recommended `.gitignore`

Commit `article.md`, `metadata.yaml`, `original.html`, `assets/`, and `.snkb-state.json` (the conflict baseline). Ignore transient files:

```gitignore
**/.snkb-remote/
**/.snkb.lock
.snkb-bulk.json
```

> [!WARNING]
> Do not commit articles marked `read_restricted: true` or `read_restricted: unknown` to a shared or public repository. Bulk export (`sncfr kb pull --knowledge-base <kb> --all`) skips them by default unless `--include-restricted` is passed.

## Documentation Map

- [`metadata-schema.md`](metadata-schema.md) — `metadata.yaml` and `.snkb-state.json` schemas, management modes, and freshness fields.
- [`limitations.md`](limitations.md) — HTML $\leftrightarrow$ Markdown conversion boundaries, editor-profile allowlist, Knowledge Blocks, and finding severities.
- [`api-notes.md`](api-notes.md) — Verified ServiceNow Table API & Attachment API behavior (from [ADR-0006](../adr/0006-kb-live-api-spike.md)).

---

## Extension Points for Autonomous Maintenance Tools (`KB-EXT-1`)

0.3.0 intentionally stops at deterministic sync and draft pushes; autonomous maintenance workflows (freshness triage, link checkers, automated PR openers) can build cleanly on `sncfr kb`'s stable file formats and `--json` contracts:

1. **Freshness & ownership inventory**: Read `management.owner`, `management.last_verified`, `management.review_cycle_days`, and `management.verification_status` directly from `<root>/<number>/metadata.yaml`, or run `sncfr kb status --all --json` (which computes `due_on` and `overdue: bool` and batches remote lookups at 1 query per 100 articles).
2. **Offline drift & fidelity checks in CI**: Run `sncfr kb validate <dir> --json` (exit `11` on error-severity findings) and `sncfr kb diff <dir> --offline --json` (zero network requests; compares local `article.md`, `metadata.yaml`, and `assets/` against `.snkb-state.json`).
3. **Sync state & conflict baselines**: `.snkb-state.json` carries a versioned `"schema": 1` contract with `converter`, `remote` (`sys_id`, `version`, `workflow_state`, `sys_mod_count`, `body_sha256_canonical`), `local`, `findings`, `attachments`, and `pending_push`.
4. **Safe human-in-the-loop push**: Automation can run `sncfr kb push <dir> --json` (read-only) to produce a deterministic `plan_hash`, diff hunks, and findings for review, and only invoke `--write --plan <plan_hash>` after explicit human approval.
