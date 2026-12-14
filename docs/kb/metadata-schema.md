# Knowledge Base Local Metadata Schema (`metadata.yaml` & `.snkb-state.json`)

Every exported Knowledge Base article lives in `<root>/<number>/` with deterministic UTF-8, LF-terminated files.

## `metadata.yaml`

```yaml
# Editable: title, fields, management. The servicenow block is identity; if you edit it, kb push refuses.
servicenow:
  number: KB0001234
  sys_id: 9f1c00000000000000000000000000e2
  class: kb_knowledge
  article_type: html
  knowledge_base: IT Self-Service
  knowledge_base_sys_id: 0a1b0000000000000000000000000001
  category: Network
  category_sys_id: 0a1b0000000000000000000000000002
  version: "2.0"
  workflow_state: published
title: Configure the VPN client
fields: {}
read_restricted: false
management:
  mode: imported
  owner: null
  last_verified: null
  review_cycle_days: 90
  verification_status: unverified
```

- **`servicenow`** (read-only identity): Editing any key here causes `kb push` to exit `2` (`KB_IDENTITY_MISMATCH`).
- **`title`**: Maps to `short_description` on `kb_knowledge`.
- **`fields`**: Pack-mapped metadata fields (`[kb.metadata_fields]`), sorted by key.
- **`read_restricted`**: `true | false | unknown` (KB-EXP-11). Bulk export skips `true` and `unknown` by default unless `--include-restricted` is passed.
- **`management`** (local-only): Never sent to ServiceNow, excluded from change detection, and preserved verbatim by every `kb pull` (including `--force`).
  - `mode`: `imported` (default; push refused), `managed` (push allowed; clean pull updates), or `git-managed` (push allowed; pull never rewrites `article.md`).
- Unknown top-level keys are preserved across rewrites. YAML anchors (`&`), aliases (`*`), merge keys (`<<:`), and custom tags (`!`) are rejected.

## `.snkb-state.json`

Committed to Git so collaborators share the sync baseline. Contains schema version, converter version, remote identity/version/`sys_mod_count`/`sys_updated_on`, raw and canonical body SHA-256 hashes, local hashes, condensed findings, attachment manifest, and `pending_push` (if any). It never contains article prose, credentials, cookies, tokens, or user display names.

> [!NOTE]
> Committing `.snkb-state.json` discloses sanitized attachment file names (and remote names when they differ).

## Recommended `.gitignore` Entries

```gitignore
**/.snkb-remote/
**/.snkb.lock
.snkb-bulk.json
```
