# ADR-0002: Compile-Time Read-Only Default and Validated Dry-Run Previews

- **Status**: Accepted
- **Date**: 2026-10-22

## Context

`sncfr` is designed for both human users and autonomous AI agents exploring and handling production ServiceNow tickets. An agent exploring a queue must never accidentally modify a ticket, post a public customer comment instead of an internal work note, or change ticket state unless explicitly instructed and authorized.

## Decision

1. **Read-Only by Default at the Type Level**:
   - Separate the HTTP client into `ReadOnlyClient` (capable only of `GET`, `HEAD`, and verified `GET`-only `/api/now/batch` calls) and `MutatingClient`.
   - `MutatingClient` requires a `WritePermit` token that can only be constructed when `--write` (`-w`) is explicitly passed on the CLI **and** neither `SNCFR_READ_ONLY=1` nor profile `read_only = true` is active.
2. **Validated Dry-Run Preview by Default**:
   - Invoking any mutating command (`comment`, `note`, `update`, `create`, `attach`, `approve`) without `--write` executes a **Validated Dry-Run Preview** using `ReadOnlyClient`:
     - Fetches the target record and validates all field names, `sys_choice` labels, and user/group references against the live instance.
     - Renders a clear Before $\to$ After diff and prints the exact `--write` command to commit the change.
3. **No Record Deletion**:
   - `sncfr` never exposes `DELETE` operations on ticket records.

## Consequences

- AI agents can safely test and preview mutations (verifying field mappings and choice values against the live instance) before asking the user or passing `--write`.
- Users who only want to monitor/browse tickets can set `read_only = true` in their profile (or `SNCFR_READ_ONLY=1`) for a hard guarantee that no write request can ever leave the process.

## Amendment (2026-10-28, release 0.2.0)

See [`docs/specs/brownfield-instance-support.md`](../specs/brownfield-instance-support.md) (§Write gate, §Field typing and value resolution).

- **UNVERIFIABLE outcome, exit 8.** Validation now has a third outcome besides valid and invalid: a value that cannot be confirmed against an active pack or instance metadata. Examples are `sys_choice` that is unreadable or empty, a field whose type cannot be determined, a field name unknown to the dictionary, sample record, and pack, a `draft` pack, or a pack that contradicts the instance. A dry-run with such a field still prints its preview but exits `8`. `--write` sends **zero** mutating requests unless every such field is named in `--allow-unverified`, which takes explicit names only and no wildcard. This replaces 0.1.x's fail-open behavior, where unconfirmable values were sent raw.
- **Write path at the type level.** `MutatingClient` accepts only an `AuthorizedPayload`, and `MutatingClient::authorize` is its only constructor. The payload is bound to a method and path, and every mutation in an invocation is checked before the first request is sent. Dry-run and `--write` share one check function, so they cannot drift.
- **Post-write check, exit 9.** After a PATCH/POST, the returned record is compared with what was sent. A field that comes back with a different value means the instance silently ignored it (an unknown field, a write ACL, or a business rule). That is reported as `not_applied` with exit `9` `WRITE_NOT_APPLIED`. A field absent from the response is reported as `unconfirmed`, and the exit stays 0.
- **No silent targets.** User, group, and approval references never resolve by picking one of several matches. More than one candidate is exit `2` with the candidates listed.
- **Deferred targets (CAT-3).** A write to a record that an earlier write in the same invocation creates (the requested item an order creates, for `catalog order --fill-ritm`) uses a deferred target. It is authorized with every other mutation before anything is sent, so an unverifiable fill value blocks the order itself. After the earlier writes it is bound to exactly one sys_id (`AuthorizedPayload::bind`), and an unbound deferred payload cannot be sent. If no single record qualifies, the deferred write is skipped and the exact follow-up command is printed.

## Amendment (2026-12-14, release 0.3.0)

See [`docs/specs/kb-markdown-sync.md`](../specs/kb-markdown-sync.md) (§Requirements 4, 7, §Write path).

- **`kb push` target rule (AN-KB-2, KB-PUSH-4, KB-PUSH-13).** `kb push` never modifies a published article in place and never sends `DELETE`. Its only mutating targets are the single `kb_knowledge` version of the same article number, knowledge base, class, and article type whose `workflow_state` is in the merged pack's `kb.editable_states` (default `["draft"]`, never `published`), plus new/changed image attachments uploaded to that draft. The PATCH body is constructed only from a crate-private `SanitizedBody` (`VerifiedMutation::kb_revision`), and `--write` requires `--plan <sha256>` matching the dry-run preview's recomputed plan hash (exit `10` on mismatch, exit `2` `KB_PLAN_REQUIRED` if omitted).
- **Fidelity gate and `--accept-loss` (AN-KB-3, KB-VAL-6).** Any error-severity fidelity finding (`roundtrip`, `sanitizer`, or `local`) not explicitly named in `--accept-loss <id,...>` blocks `kb push` with exit `11` (`FIDELITY_LOSS`) and zero mutating requests. `--accept-loss` accepts only `roundtrip` and `sanitizer` finding IDs; passing `'*'` or a `local` finding ID exits `2` (`KB_ACCEPT_LOSS_INVALID`).
- **Post-write check deviation for KB body fields (KB-PUSH-9).** After a `kb push --write` PATCH, `sncfr` compares the canonical hash of the returned body against what was sent (fetching the record once if the PATCH response omits the body). Unlike 0.2.0's NA-17 rule for ticket fields—where an absent field is reported as `unconfirmed` with exit `0`—an unconfirmed KB body, a canonical mismatch (`not_applied`, e.g. stripped by the instance sanitizer), or a `concurrent_write` (`sys_mod_count` not equal to re-read + 1) exits `9`, does **not** advance the local baseline, and records `pending_push` in `.snkb-state.json`. An unconfirmed article body can never become the sync baseline.
