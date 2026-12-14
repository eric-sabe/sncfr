# ServiceNow Knowledge Base API Integration Notes

Summary of verified ServiceNow Table API & Attachment API behavior for `sncfr kb` (derived from [`docs/adr/0006-kb-live-api-spike.md`](../adr/0006-kb-live-api-spike.md), item S.1 Parts 1 & 2).

## `kb_knowledge` Schema & Field Shapes

- **Table**: `/api/now/table/kb_knowledge` (always queried with `sysparm_display_value=all`, `sysparm_exclude_reference_link=true`, `sysparm_no_count=true`).
- **`article_type`**: Raw values are `text` (display: `HTML`), `wiki` (`Wiki`), and `markdown` (`Markdown`). Body columns documented on `kb_knowledge`: `text`, `wiki`, `markdown`.
- **`workflow_state`**: Raw values (`language=en`): `draft`, `review`, `scheduled_publish`, `published`, `outdated`, `pending_retirement`, `retired`.
- **`version`**: Reference field pointing to `kb_version`. Always read `version.display_value` (e.g. `"2.0"`), **never** `version.value` (which is a 32-hex `kb_version` `sys_id`).
- **`latest`**: String `"true"` or `"false"`.
- **`kb_knowledge_base` / `kb_category`**: Reference fields (`value` = 32-hex `sys_id`, `display_value` = title).
- **Moved articles**: When an article moves to a new knowledge base, older `outdated` versions may still reference the previous knowledge base. Version resolution only treats multiple *non-outdated* rows across knowledge bases as ambiguous.

## Template Child Tables (`F-13`, `F-25`)

Template body columns are omitted when querying `kb_knowledge` directly; reads and writes must target `sys_class_name`:

| Template class | Ordered HTML body columns |
|---|---|
| `kb_template_faq` | `kb_question`, `kb_answer` |
| `kb_template_how_to` | `kb_introduction`, `kb_instructions` |
| `kb_template_what_is` | `kb_introduction`, `kb_explanation` |
| `kb_template_kcs_article` | `kb_issue`, `kb_environment`, `kb_cause`, `kb_resolution` |

## Embedded Images & Knowledge Blocks (`F-14`, `F-16`)

- **Attachment URL shapes observed**:
  - `/sys_attachment.do?sys_id=<32hex>` and `sys_attachment.do?sys_id=<32hex>` (with or without leading `/`; entity-encoded `&#61;` decoded by `html5ever`)
  - `<origin>/<32hex>.iix` and `<origin>/<32hex>.iix?t=large`
- **Knowledge Block reference skeleton**:
  ```html
  <div id="kbblock_KBB0001234_<epoch_ms>_kbblock" class="kb-block-content-item mceNonEditable">
    <div class="block-info">KBB0001234<span class="block-info"><prose></span></div>
  </div>
  ```
  `sncfr` preserves Knowledge Blocks verbatim as raw HTML with a `knowledge-block:` warning and keeps `div[id]` for `kbblock_*` through the sanitizer.

## Attachments & Read Restrictions (`F-20`, `F-21`, `KB-EXP-11`)

- **`sys_attachment.hash`**: Populated and readable by non-admins; verified to equal the exact lowercase hex SHA-256 of the attachment bytes.
- **Download side-effects**: `GET /api/now/attachment/<sys_id>/file` does not change `sys_view_count` or `sys_mod_count` and writes no `sysevent` row.
- **Read restrictions**: Article-level fields `roles`, `can_read_user_criteria`, and `cannot_read_user_criteria` are readable on `kb_knowledge`. KB-level criteria live in `kb_uc_can_read_mtom` and `kb_uc_cannot_read_mtom` (typically 403 for non-admins); when article-level fields are empty and those M2M tables are unreadable, `read_restricted` is recorded as `unknown`.

## Draft Writes & Attachment Uploads (`F-12`, `F-19`, `F-22`, `F-23`, `F-24`)

- **Draft `PATCH`**: `PATCH /api/now/table/kb_knowledge/<sys_id>` (or `<sys_class_name>/<sys_id>` for templates) updates the draft in place with zero workflow transition and increments `sys_mod_count` by exactly `+1` (`F-12`, `F-22`). Writing to a KB without `Can Contribute` returns HTTP 403 (`Check User CanContribute To Kb`).
- **Server-side HTML sanitizer (`F-19`)**: ServiceNow appends `nofollow` to `a[target]` (`rel="noopener noreferrer nofollow"`) and strips custom `data-*` attributes, while preserving standard GFM elements and Knowledge Block `<div id="kbblock_..." class="kb-block-content-item mceNonEditable">` markup verbatim.
- **Attachment upload side-effect (`F-23`, `F-24`)**: Each `POST /api/now/attachment/file` (`table_name=kb_knowledge`, `table_sys_id=<draft_sys_id>`, `file_name=<name>`) **increments** the parent draft's `sys_mod_count` by `+1`, updates `sys_updated_on`, and populates `sys_attachment.hash` with the SHA-256 of the uploaded bytes. `kb push --write` accounts for `+uploaded_count` when re-reading the draft before `PATCH`.
