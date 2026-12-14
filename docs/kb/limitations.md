# Knowledge Base Conversion Limitations & Canonicalization Rules

`sncfr kb` converts ServiceNow HTML articles to GitHub-Flavored Markdown (GFM) and back offline. Every lossy or non-GFM construct produces a structured finding (`id`, `severity`, `origin`, `message`); nothing is dropped silently.

## Canonicalization Rules ("Harmless" Normalization)

`sncfr kb validate` and `sncfr kb diff` compare HTML documents by their **canonical tree** (`src/kb/canonical.rs`), not raw byte equality. Differences that disappear under these rules are reported as `conversion-only`, never as editorial changes or fidelity errors:

| Rule | Example before | Canonical form |
|---|---|---|
| Collapse whitespace runs (outside `<pre>`) | `<p>Hello   \n  world</p>` | `<p>Hello world</p>` |
| Trim whitespace at block boundaries | `<p>  Hello  </p>` | `<p>Hello</p>` |
| Decode HTML entities | `A&nbsp;&amp;&nbsp;B` | `A & B` |
| Sort attributes by name | `<a title="T" href="/x">` | `<a href="/x" title="T">` |
| Unify `<b>`/`<strong>` and `<i>`/`<em>` | `<b>Bold</b> <i>Italic</i>` | `<strong>Bold</strong> <em>Italic</em>` |
| Unwrap attribute-less `<span>` and `<font>` | `<span>text</span>` | `text` |
| Remove empty `<p>` and trailing `<br>` in blocks | `<p>Hi<br></p><p> </p>` | `<p>Hi</p>` |
| Normalize attachment URL forms | `/<id>.iix`, `/api/now/attachment/<id>/file`, `/sys_attachment.do?sys_id=<id>` | `attachment:<id>` |

## Known Conversion Limitations

- **Complex tables (`colspan`, `rowspan`, `<caption>`)**: GFM pipe tables cannot represent merged cells. Such tables are preserved verbatim as raw HTML in `article.md` with a `warning` finding (`raw-html:table.N`).
- **Unsupported HTML elements (e.g. `<details>`, `<summary>`)**: Kept as raw HTML in `article.md` with a `raw-html:<path>` warning. If the editor profile does not allow the element, the sanitizer removes it with an error finding (`sanitized:<path>`) when it carries text or media.
- **Disallowed active content**: `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<form>`, event handlers (`on*`), and `javascript:`/`vbscript:` URLs are always dropped with an `error` finding (`dropped:<path>`).
- **Inline `style` attributes**: Removed with a `warning` finding (`style-removed:<path>`). Styles that hide text (`display:none`, `visibility:hidden`, `font-size:0`) also emit `hidden-content:<path>`.
- **Knowledge blocks**: Preserved verbatim as raw HTML with a `knowledge-block:<path>` warning and never expanded.
- **Wiki and Markdown-type articles**: Exported read-only (`original.wiki` / metadata-only); `kb push` refuses them with `KB_UNSUPPORTED_BODY`.
