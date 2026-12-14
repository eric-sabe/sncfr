//! Example Corp Knowledge Base wiremock harness (KB-TEST-2, KB-TEST-5).
//!
//! Fictional data only (`example.service-now.com`, synthetic KB numbers starting at `KB0001234`).

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

pub const KB_BASE_SYS_ID: &str = "0a1b0000000000000000000000000001";
pub const KB_BASE_BULK_SYS_ID: &str = "0a1b0000000000000000000000000009";
pub const KB_CAT_NETWORK_SYS_ID: &str = "0a1b0000000000000000000000000002";

pub const KB0001234_V1_SYS_ID: &str = "9f1c00000000000000000000000000e1";
pub const KB0001234_V2_SYS_ID: &str = "9f1c00000000000000000000000000e2";
pub const KB0001234_DRAFT_SYS_ID: &str = "7d4e00000000000000000000000000a9";

pub const ATT_NET_V2_SYS_ID: &str = "1a2b0000000000000000000000000001";
pub const ATT_VPN_V2_SYS_ID: &str = "1a2b0000000000000000000000000002";
pub const ATT_NET_DRAFT_SYS_ID: &str = "2a2b0000000000000000000000000001";
pub const ATT_VPN_DRAFT_SYS_ID: &str = "2a2b0000000000000000000000000002";
pub const ATT_FORBIDDEN_SYS_ID: &str = "1a2b0000000000000000000000000003";

/// Minimal valid 1x1 PNG bytes for attachment fixtures.
pub const SAMPLE_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB4, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N',
    b'D', 0xAE, 0x42, 0x60, 0x82,
];

/// Scenarios mounted onto a wiremock server for KB tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KbScenario {
    /// Standard KB0001234 with 1.0 outdated, 2.0 published latest, 2.01 draft (attachments copied).
    Standard,
    /// `kb_knowledge` returns 403 Forbidden.
    Forbidden,
    /// Attachments include one 403 and one colliding name.
    AttachmentEdgeCases,
    /// Bulk knowledge base with 250 articles for keyset paging tests.
    Bulk250,
    /// KB-level user-criteria M2M tables return 403 Forbidden (non-admin ACL, ADR-0006).
    KbMtomForbidden,
}

fn dv(value: &str, display: &str) -> Value {
    json!({ "value": value, "display_value": display })
}

#[allow(clippy::too_many_arguments)]
fn kb_row(
    sys_id: &str,
    number: &str,
    version: &str,
    workflow_state: &str,
    latest: bool,
    mod_count: u64,
    text: &str,
    kb_sys_id: &str,
    kb_title: &str,
) -> Value {
    json!({
        "sys_id": dv(sys_id, sys_id),
        "number": dv(number, number),
        "short_description": dv("Configure the VPN client", "Configure the VPN client"),
        "text": dv(text, text),
        "sys_class_name": dv("kb_knowledge", "Knowledge"),
        "article_type": dv("text", "HTML"),
        "kb_knowledge_base": dv(kb_sys_id, kb_title),
        "kb_category": dv(KB_CAT_NETWORK_SYS_ID, "Network"),
        // ADR-0006 F-18: `version` is a reference to `kb_version` (raw value = 32-hex sys_id, display = "2.0").
        "version": dv("a0b10000000000000000000000000001", version),
        "workflow_state": dv(workflow_state, workflow_state),
        "latest": dv(if latest { "true" } else { "false" }, if latest { "true" } else { "false" }),
        "sys_mod_count": dv(&mod_count.to_string(), &mod_count.to_string()),
        "sys_updated_on": dv("2026-11-30 17:04:11", "2026-11-30 17:04:11"),
        "roles": dv("", ""),
        "can_read_user_criteria": dv("", ""),
        "cannot_read_user_criteria": dv("", ""),
    })
}

struct KbTableResponder {
    scenario: KbScenario,
}

impl Respond for KbTableResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if self.scenario == KbScenario::Forbidden {
            return ResponseTemplate::new(403).set_body_json(json!({
                "error": { "message": "User Not Authorized", "detail": "ACL restricted on kb_knowledge" }
            }));
        }
        let q = req
            .url
            .query_pairs()
            .find(|(k, _)| k == "sysparm_query")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();

        if self.scenario == KbScenario::Bulk250 && q.contains(KB_BASE_BULK_SYS_ID) {
            let limit: usize = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "sysparm_limit")
                .and_then(|(_, v)| v.parse().ok())
                .unwrap_or(100);
            let after = q
                .split("sys_id>")
                .nth(1)
                .map(|s| s.split('^').next().unwrap_or("").to_string());
            let mut rows = Vec::new();
            for i in 1..=250usize {
                let sid = format!("b000000000000000000000000000{i:04}");
                if let Some(ref cursor) = after
                    && sid.as_str() <= cursor.as_str()
                {
                    continue;
                }
                let num = format!("KB000{:04}", 2000 + i);
                rows.push(kb_row(
                    &sid,
                    &num,
                    "1.0",
                    "published",
                    true,
                    1,
                    &format!("<p>Bulk article {num}.</p>"),
                    KB_BASE_BULK_SYS_ID,
                    "Bulk Knowledge Base",
                ));
                if rows.len() >= limit {
                    break;
                }
            }
            return ResponseTemplate::new(200).set_body_json(json!({ "result": rows }));
        }

        let v2_html = format!(
            "<h2>VPN Setup</h2><p>Follow these steps.</p><p><img src=\"/sys_attachment.do?sys_id={ATT_NET_V2_SYS_ID}\" alt=\"Network diagram\"></p><p>See <a href=\"kb_view.do?sysparm_article=KB0001100\">KB0001100</a>.</p>"
        );
        let draft_html = format!(
            "<h2>VPN Setup</h2><p>Follow these steps.</p><p><img src=\"/sys_attachment.do?sys_id={ATT_NET_DRAFT_SYS_ID}\" alt=\"Network diagram\"></p><p>See <a href=\"kb_view.do?sysparm_article=KB0001100\">KB0001100</a>.</p>"
        );

        let rows = vec![
            kb_row(
                KB0001234_DRAFT_SYS_ID,
                "KB0001234",
                "2.01",
                "draft",
                false,
                1,
                &draft_html,
                KB_BASE_SYS_ID,
                "IT Self-Service",
            ),
            kb_row(
                KB0001234_V2_SYS_ID,
                "KB0001234",
                "2.0",
                "published",
                true,
                14,
                &v2_html,
                KB_BASE_SYS_ID,
                "IT Self-Service",
            ),
            kb_row(
                KB0001234_V1_SYS_ID,
                "KB0001234",
                "1.0",
                "outdated",
                false,
                8,
                "<p>Old version.</p>",
                KB_BASE_SYS_ID,
                "IT Self-Service",
            ),
        ];

        ResponseTemplate::new(200).set_body_json(json!({ "result": rows }))
    }
}

/// Mounts KB mock endpoints for `scenario` on `server`.
pub async fn mount_kb(server: &MockServer, scenario: KbScenario) {
    Mock::given(method("GET"))
        .and(path("/api/now/table/kb_knowledge"))
        .respond_with(KbTableResponder { scenario })
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("/api/now/table/kb_knowledge/{KB0001234_V2_SYS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": kb_row(
                KB0001234_V2_SYS_ID,
                "KB0001234",
                "2.0",
                "published",
                true,
                14,
                &format!(
                    "<h2>VPN Setup</h2><p>Follow these steps.</p><p><img src=\"/sys_attachment.do?sys_id={ATT_NET_V2_SYS_ID}\" alt=\"Network diagram\"></p><p>See <a href=\"kb_view.do?sysparm_article=KB0001100\">KB0001100</a>.</p>"
                ),
                KB_BASE_SYS_ID,
                "IT Self-Service",
            )
        })))
        .mount(server)
        .await;

    if scenario == KbScenario::Bulk250 {
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                r"^/api/now/table/kb_knowledge/b000000000000000000000000000[0-9]{4}$",
            ))
            .respond_with(|req: &Request| {
                let sid = req.url.path().rsplit('/').next().unwrap_or("");
                let idx: usize = sid[28..].parse().unwrap_or(1);
                let num = format!("KB000{:04}", 2000 + idx);
                ResponseTemplate::new(200).set_body_json(json!({
                    "result": kb_row(
                        sid,
                        &num,
                        "1.0",
                        "published",
                        true,
                        1,
                        &format!("<p>Bulk article {num}.</p>"),
                        KB_BASE_BULK_SYS_ID,
                        "Bulk Knowledge Base",
                    )
                }))
            })
            .mount(server)
            .await;
    }

    Mock::given(method("GET"))
        .and(path(format!("/api/now/table/kb_knowledge/{KB0001234_DRAFT_SYS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": kb_row(
                KB0001234_DRAFT_SYS_ID,
                "KB0001234",
                "2.01",
                "draft",
                false,
                1,
                &format!(
                    "<h2>VPN Setup</h2><p>Follow these steps.</p><p><img src=\"/sys_attachment.do?sys_id={ATT_NET_DRAFT_SYS_ID}\" alt=\"Network diagram\"></p><p>See <a href=\"kb_view.do?sysparm_article=KB0001100\">KB0001100</a>.</p>"
                ),
                KB_BASE_SYS_ID,
                "IT Self-Service",
            )
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/now/table/sys_attachment"))
        .respond_with(ResponseTemplate::new(200).set_body_json(match scenario {
            KbScenario::AttachmentEdgeCases => json!({
                "result": [
                    {
                        "sys_id": dv(ATT_NET_V2_SYS_ID, ATT_NET_V2_SYS_ID),
                        "file_name": dv("network-diagram.png", "network-diagram.png"),
                        "content_type": dv("image/png", "image/png"),
                        "size_bytes": dv(&SAMPLE_PNG.len().to_string(), &SAMPLE_PNG.len().to_string()),
                        "hash": dv("", "")
                    },
                    {
                        "sys_id": dv(ATT_FORBIDDEN_SYS_ID, ATT_FORBIDDEN_SYS_ID),
                        "file_name": dv("secret.png", "secret.png"),
                        "content_type": dv("image/png", "image/png"),
                        "size_bytes": dv("100", "100"),
                        "hash": dv("", "")
                    }
                ]
            }),
            _ => json!({
                "result": [
                    {
                        "sys_id": dv(ATT_NET_V2_SYS_ID, ATT_NET_V2_SYS_ID),
                        "file_name": dv("network-diagram.png", "network-diagram.png"),
                        "content_type": dv("image/png", "image/png"),
                        "size_bytes": dv(&SAMPLE_PNG.len().to_string(), &SAMPLE_PNG.len().to_string()),
                        "hash": dv("", "")
                    }
                ]
            }),
        }))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/api/now/attachment/".to_string() + ATT_NET_V2_SYS_ID + "/file",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(SAMPLE_PNG.to_vec()),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/api/now/attachment/".to_string() + ATT_FORBIDDEN_SYS_ID + "/file",
        ))
        .respond_with(ResponseTemplate::new(403))
        .mount(server)
        .await;

    // ADR-0006: KB-level read restriction lives in `kb_uc_can_read_mtom` / `kb_uc_cannot_read_mtom`.
    for mtom in ["kb_uc_can_read_mtom", "kb_uc_cannot_read_mtom"] {
        let resp = if scenario == KbScenario::KbMtomForbidden {
            ResponseTemplate::new(403).set_body_json(json!({
                "error": { "message": "User Not Authorized", "detail": "ACL restricted" }
            }))
        } else {
            ResponseTemplate::new(200).set_body_json(json!({ "result": [] }))
        };
        Mock::given(method("GET"))
            .and(path(format!("/api/now/table/{mtom}")))
            .respond_with(resp)
            .mount(server)
            .await;
    }
}

/// Behavior mode for the stateful P7 `kb push --write` wiremock server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushMockMode {
    /// Normal draft PATCH (+1 mod_count, F-22) and attachment upload (+1 mod_count, F-23).
    Success,
    /// Server HTML sanitizer strips a paragraph on PATCH -> triggers exit 9 + `pending_push`.
    SanitizerStripped,
    /// Concurrent write bumps `sys_mod_count` by +2 on PATCH -> triggers exit 9 `concurrent_write`.
    ConcurrentWrite,
}

pub const ATT_UPLOADED_SYS_ID: &str = "3a2b0000000000000000000000000001";

#[derive(Debug, Clone)]
struct DraftState {
    text: String,
    short_description: String,
    workflow_state: String,
    sys_mod_count: u64,
}

/// Mounts a stateful KB mock server for P7 `kb push --write` tests (models ADR-0006 F-12/19/20/22/23).
pub async fn mount_kb_push_stateful(server: &MockServer, mode: PushMockMode) {
    use std::sync::{Arc, Mutex};

    let png_hash = sncfr::kb::model::sha256_hex(SAMPLE_PNG);
    let v2_html = format!(
        "<h2>VPN Setup</h2><p>Follow these steps.</p><p><img src=\"/sys_attachment.do?sys_id={ATT_NET_V2_SYS_ID}\" alt=\"Network diagram\"></p><p>See <a href=\"kb_view.do?sysparm_article=KB0001100\">KB0001100</a>.</p>"
    );
    let draft_html = format!(
        "<h2>VPN Setup</h2><p>Follow these steps.</p><p><img src=\"/sys_attachment.do?sys_id={ATT_NET_DRAFT_SYS_ID}\" alt=\"Network diagram\"></p><p>See <a href=\"kb_view.do?sysparm_article=KB0001100\">KB0001100</a>.</p>"
    );

    let state = Arc::new(Mutex::new(DraftState {
        text: draft_html,
        short_description: "Configure the VPN client".to_string(),
        workflow_state: "draft".to_string(),
        sys_mod_count: 1,
    }));

    // GET /api/now/table/kb_knowledge
    let st_list = state.clone();
    let v2_html_list = v2_html.clone();
    Mock::given(method("GET"))
        .and(path("/api/now/table/kb_knowledge"))
        .respond_with(move |_req: &Request| {
            let d = st_list.lock().unwrap().clone();
            let mut draft = kb_row(
                KB0001234_DRAFT_SYS_ID,
                "KB0001234",
                "2.01",
                &d.workflow_state,
                false,
                d.sys_mod_count,
                &d.text,
                KB_BASE_SYS_ID,
                "IT Self-Service",
            );
            draft["short_description"] = dv(&d.short_description, &d.short_description);
            let rows = vec![
                draft,
                kb_row(
                    KB0001234_V2_SYS_ID,
                    "KB0001234",
                    "2.0",
                    "published",
                    true,
                    14,
                    &v2_html_list,
                    KB_BASE_SYS_ID,
                    "IT Self-Service",
                ),
            ];
            ResponseTemplate::new(200).set_body_json(json!({ "result": rows }))
        })
        .mount(server)
        .await;

    // GET /api/now/table/kb_knowledge/<V2>
    let v2_html_get = v2_html.clone();
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/now/table/kb_knowledge/{KB0001234_V2_SYS_ID}"
        )))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "result": kb_row(
                    KB0001234_V2_SYS_ID,
                    "KB0001234",
                    "2.0",
                    "published",
                    true,
                    14,
                    &v2_html_get,
                    KB_BASE_SYS_ID,
                    "IT Self-Service",
                )
            }))
        })
        .mount(server)
        .await;

    // GET /api/now/table/kb_knowledge/<DRAFT>
    let st_get = state.clone();
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/now/table/kb_knowledge/{KB0001234_DRAFT_SYS_ID}"
        )))
        .respond_with(move |_req: &Request| {
            let d = st_get.lock().unwrap().clone();
            let mut draft = kb_row(
                KB0001234_DRAFT_SYS_ID,
                "KB0001234",
                "2.01",
                &d.workflow_state,
                false,
                d.sys_mod_count,
                &d.text,
                KB_BASE_SYS_ID,
                "IT Self-Service",
            );
            draft["short_description"] = dv(&d.short_description, &d.short_description);
            ResponseTemplate::new(200).set_body_json(json!({ "result": draft }))
        })
        .mount(server)
        .await;

    // PATCH /api/now/table/kb_knowledge/<DRAFT>
    let st_patch = state.clone();
    Mock::given(method("PATCH"))
        .and(path(format!(
            "/api/now/table/kb_knowledge/{KB0001234_DRAFT_SYS_ID}"
        )))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let mut d = st_patch.lock().unwrap();
            if let Some(t) = body.get("text").and_then(|v| v.as_str()) {
                d.text = match mode {
                    PushMockMode::SanitizerStripped => "<p>Sanitizer altered body.</p>".to_string(),
                    _ => t.to_string(),
                };
            }
            if let Some(sd) = body.get("short_description").and_then(|v| v.as_str()) {
                d.short_description = sd.to_string();
            }
            d.sys_mod_count += match mode {
                PushMockMode::ConcurrentWrite => 2,
                _ => 1,
            };
            let mut draft = kb_row(
                KB0001234_DRAFT_SYS_ID,
                "KB0001234",
                "2.01",
                &d.workflow_state,
                false,
                d.sys_mod_count,
                &d.text,
                KB_BASE_SYS_ID,
                "IT Self-Service",
            );
            draft["short_description"] = dv(&d.short_description, &d.short_description);
            ResponseTemplate::new(200).set_body_json(json!({ "result": draft }))
        })
        .mount(server)
        .await;

    // POST /api/now/attachment/file (ADR-0006 F-20 & F-23: increments draft sys_mod_count by +1!)
    let st_upload = state.clone();
    Mock::given(method("POST"))
        .and(path("/api/now/attachment/file"))
        .respond_with(move |req: &Request| {
            let mut d = st_upload.lock().unwrap();
            d.sys_mod_count += 1;
            let fname = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "file_name")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_else(|| "upload.png".to_string());
            let hash = sncfr::kb::model::sha256_hex(&req.body);
            ResponseTemplate::new(201).set_body_json(json!({
                "result": {
                    "sys_id": ATT_UPLOADED_SYS_ID,
                    "file_name": fname,
                    "content_type": "image/png",
                    "size_bytes": req.body.len().to_string(),
                    "hash": hash,
                }
            }))
        })
        .mount(server)
        .await;

    // GET /api/now/table/sys_attachment (returns V2 or Draft copied attachment with matching SHA-256 hash)
    let png_hash_att = png_hash.clone();
    Mock::given(method("GET"))
        .and(path("/api/now/table/sys_attachment"))
        .respond_with(move |req: &Request| {
            let q = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "sysparm_query")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            let att_id = if q.contains(KB0001234_DRAFT_SYS_ID) {
                ATT_NET_DRAFT_SYS_ID
            } else {
                ATT_NET_V2_SYS_ID
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "result": [
                    {
                        "sys_id": dv(att_id, att_id),
                        "file_name": dv("network-diagram.png", "network-diagram.png"),
                        "content_type": dv("image/png", "image/png"),
                        "size_bytes": dv(&SAMPLE_PNG.len().to_string(), &SAMPLE_PNG.len().to_string()),
                        "hash": dv(&png_hash_att, &png_hash_att)
                    }
                ]
            }))
        })
        .mount(server)
        .await;

    // Attachment download endpoints
    for att_id in [ATT_NET_V2_SYS_ID, ATT_NET_DRAFT_SYS_ID] {
        Mock::given(method("GET"))
            .and(path(format!("/api/now/attachment/{att_id}/file")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/png")
                    .set_body_bytes(SAMPLE_PNG.to_vec()),
            )
            .mount(server)
            .await;
    }

    for mtom in ["kb_uc_can_read_mtom", "kb_uc_cannot_read_mtom"] {
        Mock::given(method("GET"))
            .and(path(format!("/api/now/table/{mtom}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "result": [] })))
            .mount(server)
            .await;
    }
}
