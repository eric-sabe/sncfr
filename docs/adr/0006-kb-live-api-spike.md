# ADR-0006: Knowledge Base Live API Spike Findings (Item S.1)

- **Status**: Accepted (Part 1 read-only verified; Part 2 draft-write checks pending)
- **Date**: 2026-12-14
- **Spec**: [`docs/specs/kb-markdown-sync.md`](../specs/kb-markdown-sync.md) (§ServiceNow API facts, item S.1)
- **Issue**: `#86`

## Context

`sncfr` 0.3.0's Knowledge Base Markdown sync specification identified 25 platform facts (`F-1` to `F-25`), of which 15 (`F-2`, `F-5`, `F-9`, `F-11`, `F-12`, `F-13`, `F-14`, `F-16`, `F-18` to `F-25`, plus `read_restricted` fields) could not be confirmed from public ServiceNow documentation alone. Item S.1 verifies these against a live ServiceNow instance as a non-admin user before enabling live `kb push --write` (phase P7).

All observed forms below have been reduced to their structural shapes with real hostnames, KB numbers, `sys_id`s, user identities, and prose removed (KB-TEST-5).

---

## Verified Behavior (Part 1 — Read-Only, 2026-12-14)

Tested against a live ServiceNow instance with `sncfr 0.3.0-dev` (commit `56b5330`, `ootb` pack `0.2.0`).

| Fact | Verified Structural Finding |
|---|---|
| **F-2** (`article_type`, body columns) | Column on `kb_knowledge` is `article_type`. `sys_choice` raw $\to$ display values: `text` $\to$ `HTML` (raw value is `text`, not `html`), `wiki` $\to$ `Wiki`, `markdown` $\to$ `Markdown` (choices present, inactive on tested instance). `sys_documentation` lists body columns `text` ("Article body"), `wiki` ("Wiki"), and `markdown` ("Markdown"), plus `editor_type` (`TinyMCE`, `ECE`). Runtime Markdown-type storage could not be observed because 0 live rows had `article_type=markdown`. |
| **F-5** (`workflow_state`) | Column on `kb_knowledge` is `workflow_state`. All 7 `sys_choice` (`language=en`) raw $\to$ display values: `draft` $\to$ `Draft`, `review` $\to$ `Review`, `scheduled_publish` $\to$ `Scheduled Publish`, `published` $\to$ `Published`, `outdated` $\to$ `Outdated`, `pending_retirement` $\to$ `Pending retirement`, `retired` $\to$ `Retired`. Live rows observed in `draft`, `published`, and `outdated`. |
| **F-13** (standard template columns) | All four child tables exist in `sys_db_object` (`super_class=kb_knowledge`). Ordered HTML body columns confirmed in both `sys_documentation` and `kb_article_template_definition` (`column_type=html`): `kb_template_faq`: `kb_question`, `kb_answer`; `kb_template_how_to`: `kb_introduction`, `kb_instructions`; `kb_template_what_is`: `kb_introduction`, `kb_explanation`; `kb_template_kcs_article`: `kb_issue`, `kb_environment`, `kb_cause`, `kb_resolution`. |
| **F-14** (Knowledge Block HTML) | `kb_knowledge_block` extends `kb_knowledge` (own column `sys_id` only). Observed block reference skeleton in `kb_knowledge.text`: `<div id="kbblock_KBB0001234_<epoch_ms>_kbblock" class="kb-block-content-item mceNonEditable" style="..."><div class="block-info" style="..."><number><span class="block-info" style="..."><prose></span></div></div>`. Identity relies on outer `id` (`kbblock_*`) and `class` (`kb-block-content-item`). |
| **F-16** (embedded image URLs) | Observed `<img src="...">` shapes in `kb_knowledge.text`: `/sys_attachment.do?sys_id=<32hex>`, `sys_attachment.do?sys_id=<32hex>` (relative without leading `/`; raw HTML also uses entity-encoded `&#61;` for `=`), `<origin>/<32hex>.iix`, `<origin>/<32hex>.iix?t=large`, `data:image/png;base64,...`, `data:image/jpeg;base64,...`, and relative paths (`../graphics/<file>`, `<file>`). `/api/now/attachment/<32hex>/file` had 0 occurrences. |
| **F-18** (`kb_knowledge` core columns) | Confirmed column names and JSON shapes: `latest` (`"true"`/`"false"`), `kb_knowledge_base` (reference `{value, display_value}`), `kb_category` (reference `{value, display_value}`), `version` (**reference to `kb_version`**: `value` is a 32-hex `kb_version` `sys_id` and `display_value` is the version number like `"2.0"`), `sys_mod_count` (string integer), `sys_class_name` (class name). |
| **F-20** (`sys_attachment.hash`) | Populated and readable by non-admin as a 64-hex string. Verified across 5 downloaded attachments that `sys_attachment.hash` equals the exact SHA-256 of the downloaded bytes (5/5 matched). |
| **F-21** (attachment download side-effects) | Downloading 5 attachments via `/api/now/attachment/<32hex>/file` left `kb_knowledge.sys_view_count` and `sys_mod_count` unchanged and created 0 `sysevent` rows (`nameLIKEattachment`). `kb_use` and `sys_audit` returned 403 for a non-admin, so rows in those tables could not be inspected directly. |
| **F-25** (child table inheritance) | Querying `kb_knowledge` with child template columns (`kb_question`, `kb_answer`) omits them; confirmed the same Table API inheritance rule on `incident` vs `task`. Template reads and writes must target `sys_class_name`. |
| **`read_restricted`** | `kb_knowledge` has `roles`, `can_read_user_criteria`, and `cannot_read_user_criteria` (all readable by non-admin). `kb_knowledge_base` has none of those columns; KB-level criteria live in `kb_uc_can_read_mtom` and `kb_uc_cannot_read_mtom`, both returning 403 to a non-admin. `kb_category` has no restriction columns. When article-level fields are empty and the KB-level M2M tables are 403, `read_restricted` must be recorded as `unknown`. |

### Live Defects Identified in 0.3.0-dev (Fixed in Item 7.0)

1. `parse_kb_row` read `version.value` (a `kb_version` `sys_id`) instead of `version.display_value` (the version number `"2.0"`).
2. `read_restricted` evaluated to `false` without probing `kb_uc_can_read_mtom` / `kb_uc_cannot_read_mtom` (which return 403 to non-admins and should yield `unknown` when article-level fields are empty).
3. `sncfr doctor` probed `kb_knowledge` with `sysparm_limit=1` and no filter; row-level ACLs hiding row 1 caused an empty `sample_row` and omitted the `[kb].field_names`, `sys_attachment`, and `read_restricted` checks.
4. `select_version` exited 2 (`KB_AMBIGUOUS_VERSION`) on an article whose older `outdated` versions belonged to a previous knowledge base after the article moved, even when a single `published` (`latest=true`) version existed.
5. `sncfr schema kb_knowledge --choices workflow_state` returned `{}` when `sys_dictionary` returned 0 rows under non-admin ACLs, even though `sys_choice` was readable.

---

## Unverified Assumptions (Pending Part 2 — Mutating Draft Checks)

These facts remain **unverified** until Part 2 runs against a throwaway checked-out draft article; **live `kb push --write` (items 7.1–7.3) remains gated** until Part 2 completes and updates this ADR:

- **F-9**: Whether clicking **Checkout** in the ServiceNow UI calls any clean REST endpoint or only a UI form action.
- **F-11**: Whether Table API `PATCH` on a published record is blocked or subject to `glide.knowman.versioning.minor_edit_fields` (`sys_properties` returned 0 rows for non-admin).
- **F-12**: Whether Table API `PATCH` of `text` on a Draft updates only the draft without triggering a workflow transition.
- **F-19**: Whether ServiceNow's server-side HTML sanitizer alters/strips elements on save.
- **F-22**: Whether a Table API `PATCH` increments `sys_mod_count` by exactly `+1`.
- **F-23 / F-24**: Whether uploading/removing an attachment changes the parent draft's `sys_mod_count` or `sys_updated_on`.

## Consequences

- Item **7.0 (`#105`)** can immediately apply all Part 1 findings: populate the 4 standard templates and `body_field.markdown` in `ootb.pack.toml`, update Knowledge Block recognition/sanitization to the real `kbblock_*` / `kb-block-content-item` skeleton, and fix defects #1–#4 above.
- Items **7.1–7.3 (`#106`–`#108`)** stay gated behind `KB_PUSH_WRITE_UNAVAILABLE` until Part 2 verifies `F-12`, `F-19`, `F-22`, `F-23`, and `F-24` on a throwaway draft.
