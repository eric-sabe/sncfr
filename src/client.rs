use crate::cli::Cli;
use crate::config::ResolvedProfile;
use crate::error::SncfrError;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::header::{ACCEPT, CONTENT_TYPE, COOKIE, HeaderMap, HeaderName, HeaderValue, LOCATION};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use url::Url;

/// Capability token required at compile time to construct a [`MutatingClient`].
///
/// Per `docs/SPEC.md` Section 4.1 and `docs/adr/0002-read-only-default-validated-dry-run.md`,
/// `WritePermit` has a private field and can only be issued by [`WritePermit::issue`].
#[derive(Debug)]
pub struct WritePermit {
    _private: (),
}

impl WritePermit {
    /// Evaluates whether the invocation is authorized to perform mutations against ServiceNow:
    /// - If `--write` was **not** passed on the CLI: returns `Ok(None)` (caller runs in Read-Only or Validated Dry-Run mode).
    /// - If `--write` **was** passed while `--read-only` (`SNCFR_READ_ONLY`) or profile `read_only = true` is set:
    ///   returns `Err(SncfrError::ReadOnlyLocked)` (exit code 6).
    /// - Otherwise: returns `Ok(Some(WritePermit))`.
    pub fn issue(cli: &Cli, profile: Option<&ResolvedProfile>) -> Result<Option<Self>, SncfrError> {
        if !cli.command.requests_write() {
            return Ok(None);
        }

        if cli.read_only {
            return Err(SncfrError::ReadOnlyLocked {
                reason: "`--read-only` / `SNCFR_READ_ONLY` is active while `--write` was requested"
                    .to_string(),
            });
        }

        if let Some(prof) = profile
            && let Some(reason) = &prof.read_only_lock_reason
        {
            return Err(SncfrError::ReadOnlyLocked {
                reason: reason.clone(),
            });
        }

        Ok(Some(Self { _private: () }))
    }
}

/// Authentication material attached to outbound ServiceNow REST requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAuth {
    /// Corporate SSO browser session (`Cookie` header + `X-UserToken: <g_ck>`).
    SsoSession {
        cookie: String,
        user_token: Option<String>,
    },
    /// ServiceNow Inbound REST API Key (default header `x-sn-apikey`).
    ApiKey { header_name: String, token: String },
    /// HTTP Basic Authentication.
    Basic { username: String, password: String },
    /// OAuth 2.0 Bearer Token.
    Bearer { token: String },
}

impl ClientAuth {
    fn debug_summary(&self) -> String {
        match self {
            Self::SsoSession { cookie, user_token } => format!(
                "sso-session ({}, X-UserToken={})",
                crate::log::summarize_cookie_names(cookie),
                crate::log::redact_token(user_token.as_deref())
            ),
            Self::ApiKey { header_name, token } => format!(
                "api-key (header={header_name}, token={})",
                crate::log::redact_token(Some(token))
            ),
            Self::Basic { username, .. } => format!("basic (username={username})"),
            Self::Bearer { token } => {
                format!("bearer (token={})", crate::log::redact_token(Some(token)))
            }
        }
    }

    fn apply(&self, req: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder, SncfrError> {
        match self {
            Self::SsoSession { cookie, user_token } => {
                let cookie_val =
                    HeaderValue::from_str(cookie).map_err(|e| SncfrError::InvalidArgs {
                        message: format!("Invalid characters in session Cookie header: {e}"),
                        remediation: Some(
                            "Re-run `sncfr auth login` or `sncfr auth import`.".to_string(),
                        ),
                    })?;
                let mut builder = req.header(COOKIE, cookie_val);
                if let Some(token) = user_token
                    && !token.trim().is_empty()
                {
                    let token_val = HeaderValue::from_str(token.trim()).map_err(|e| {
                        SncfrError::InvalidArgs {
                            message: format!("Invalid characters in X-UserToken header: {e}"),
                            remediation: Some(
                                "Re-run `sncfr auth login` or `sncfr auth import`.".to_string(),
                            ),
                        }
                    })?;
                    builder = builder.header("X-UserToken", token_val);
                }
                Ok(builder)
            }
            Self::ApiKey { header_name, token } => {
                let name = HeaderName::from_bytes(header_name.as_bytes()).map_err(|e| {
                    SncfrError::InvalidArgs {
                        message: format!("Invalid API key header name '{header_name}': {e}"),
                        remediation: None,
                    }
                })?;
                let val = HeaderValue::from_str(token).map_err(|e| SncfrError::InvalidArgs {
                    message: format!("Invalid characters in API key token: {e}"),
                    remediation: None,
                })?;
                Ok(req.header(name, val))
            }
            Self::Basic { username, password } => Ok(req.basic_auth(username, Some(password))),
            Self::Bearer { token } => Ok(req.bearer_auth(token)),
        }
    }
}

/// Read-only ServiceNow HTTP client (`docs/SPEC.md` Section 4.1).
///
/// Capable only of `GET`, `HEAD`, and verified `GET`-only `/api/now/batch` requests.
#[derive(Debug, Clone)]
pub struct ReadOnlyClient {
    base_url: Url,
    http: reqwest::Client,
    auth: ClientAuth,
    /// Timeout, retry, and rate-limit rules (SAFE-9, PERF-6), shared by clones.
    policy: std::sync::Arc<crate::policy::RequestPolicy>,
    /// This instance's cache, for recording capability observations the client makes itself
    /// (CAP-4). `None` in tests that don't need it.
    cache: Option<crate::cache::InstanceCache>,
}

/// A single read-only (`GET`) sub-request inside a `/api/now/batch` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchGetSubRequest {
    /// Unique correlation ID within the batch (e.g., `"ticket"`, `"journal"`, `"attachments"`).
    pub id: String,
    /// Relative path and query string on the instance (e.g., `"/api/now/table/incident?sysparm_limit=1"`).
    pub url: String,
}

impl BatchGetSubRequest {
    /// A GET sub-request; Table API URLs get the read defaults ([`table_read_defaults`]).
    pub fn new(id: impl Into<String>, url: impl Into<String>) -> Self {
        let mut url: String = url.into();
        if url.starts_with("/api/now/table/") {
            for (k, v) in table_read_defaults(&url, &[]) {
                url.push(if url.contains('?') { '&' } else { '?' });
                url.push_str(&format!("{k}={v}"));
            }
        }
        Self { id: id.into(), url }
    }
}

/// Parameters every Table API read sends unless the caller set them (PERF-1, PERF-4):
/// `sysparm_no_count=true` (counting huge tables times out; pass `sysparm_no_count=false` for a
/// total) and `sysparm_exclude_reference_link=true` (pass `false` where reference links are
/// needed, e.g. field-type inference).
pub fn table_read_defaults(
    path: &str,
    query: &[(&str, &str)],
) -> Vec<(&'static str, &'static str)> {
    if !path.starts_with("/api/now/table/") {
        return Vec::new();
    }
    let set = |k: &str| query.iter().any(|(q, _)| *q == k) || path.contains(&format!("{k}="));
    let mut out = Vec::new();
    if !set("sysparm_no_count") {
        out.push(("sysparm_no_count", "true"));
    }
    if !set("sysparm_exclude_reference_link") {
        out.push(("sysparm_exclude_reference_link", "true"));
    }
    out
}

#[derive(Debug, Serialize)]
struct WireBatchEnvelope<'a> {
    batch_request_id: &'a str,
    rest_requests: Vec<WireBatchGetItem<'a>>,
}

#[derive(Debug, Serialize)]
struct WireBatchGetItem<'a> {
    id: &'a str,
    method: &'static str,
    url: String,
    exclude_response_headers: bool,
    headers: [WireBatchHeader; 1],
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct WireBatchHeader {
    pub name: String,
    pub value: String,
}

/// Decoded response from `/api/now/batch`.
#[derive(Debug, Clone, Deserialize)]
pub struct BatchResponse {
    pub batch_request_id: Option<String>,
    #[serde(default)]
    pub serviced_requests: Vec<ServicedSubResponse>,
    #[serde(default)]
    pub unserviced_requests: Vec<serde_json::Value>,
}

impl BatchResponse {
    /// Looks up a serviced sub-response by its request `id`.
    pub fn get(&self, id: &str) -> Option<&ServicedSubResponse> {
        self.serviced_requests.iter().find(|r| r.id == id)
    }
}

/// How [`ReadOnlyClient::get_all`] fetched its sub-requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchPath {
    Batch,
    /// Batch not tried (capability record).
    Skipped,
    /// Batch tried and failed.
    Fallback(BatchFailure),
}

/// Why `/api/now/batch` failed, and what that implies for the capability record (CAP-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFailure {
    pub http_status: Option<u16>,
    /// `Some` when the failure is persistent (record it); `None` for transient failures.
    pub persistent: Option<(crate::capabilities::CapState, crate::capabilities::CapHint)>,
}

impl BatchFailure {
    fn classify(err: &SncfrError) -> Self {
        use crate::capabilities::{CapHint, CapState};
        match err {
            SncfrError::NetworkOrInstance {
                status: Some(400),
                message,
                ..
            } if message
                .to_ascii_lowercase()
                .contains("does not represent any resource") =>
            {
                Self {
                    http_status: Some(400),
                    persistent: Some((CapState::Unavailable, CapHint::UriNotResource)),
                }
            }
            SncfrError::NotFound { .. } => Self {
                http_status: Some(404),
                persistent: Some((CapState::Unavailable, CapHint::UriNotResource)),
            },
            SncfrError::AclForbidden { .. } => Self {
                http_status: Some(403),
                persistent: Some((CapState::Unauthorized, CapHint::Acl)),
            },
            SncfrError::NetworkOrInstance { status, .. } => Self {
                http_status: *status,
                persistent: None,
            },
            _ => Self {
                http_status: None,
                persistent: None,
            },
        }
    }
}

/// Individual sub-response returned inside `serviced_requests` from `/api/now/batch`.
#[derive(Debug, Clone, Deserialize)]
pub struct ServicedSubResponse {
    pub id: String,
    pub status_code: u16,
    #[serde(default)]
    pub status_text: Option<String>,
    /// Base64-encoded response payload.
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub execution_time: Option<u64>,
}

impl ServicedSubResponse {
    /// Returns `true` if this sub-request was denied by ServiceNow ACLs (`403 Forbidden`).
    pub const fn is_forbidden(&self) -> bool {
        self.status_code == 403
    }

    /// Returns `true` if this sub-request succeeded (`2xx`).
    pub const fn is_success(&self) -> bool {
        self.status_code >= 200 && self.status_code < 300
    }

    /// Base64-decodes and deserializes the JSON body of this sub-response.
    pub fn decode_json<T: DeserializeOwned>(&self) -> Result<T, SncfrError> {
        if self.status_code == 401 {
            return Err(SncfrError::AuthExpired {
                instance: self.id.clone(),
            });
        }
        if self.status_code == 403 {
            return Err(SncfrError::AclForbidden {
                resource: self.id.clone(),
                details: self
                    .error_message
                    .clone()
                    .or_else(|| self.status_text.clone())
                    .unwrap_or_else(|| "Sub-request returned 403 Forbidden".to_string()),
            });
        }
        if self.status_code == 404 {
            return Err(SncfrError::NotFound {
                identifier: self.id.clone(),
                table: None,
            });
        }
        if !self.is_success() {
            return Err(SncfrError::NetworkOrInstance {
                message: format!(
                    "Batch sub-request '{}' failed with HTTP {}: {}",
                    self.id,
                    self.status_code,
                    self.error_message
                        .as_deref()
                        .or(self.status_text.as_deref())
                        .unwrap_or("unknown error")
                ),
                status: Some(self.status_code),
                remediation: None,
            });
        }

        let encoded = self.body.as_deref().unwrap_or("");
        // ServiceNow's Batch API may wrap base64 across lines; filter out ASCII whitespace first.
        let cleaned: String = encoded
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let bytes =
            BASE64_STANDARD
                .decode(&cleaned)
                .map_err(|e| SncfrError::NetworkOrInstance {
                    message: format!(
                        "Failed to decode base64 body for batch sub-request '{}': {e}",
                        self.id
                    ),
                    status: Some(self.status_code),
                    remediation: None,
                })?;

        serde_json::from_slice(&bytes).map_err(|e| SncfrError::NetworkOrInstance {
            message: format!(
                "Failed to parse JSON body for batch sub-request '{}': {e}",
                self.id
            ),
            status: Some(self.status_code),
            remediation: None,
        })
    }
}

impl ReadOnlyClient {
    /// Creates a new [`ReadOnlyClient`] configured with OS native root certificates (`rustls-tls-native-roots`).
    pub fn new(base_url: Url, auth: ClientAuth) -> Result<Self, SncfrError> {
        let mut default_headers = HeaderMap::new();
        default_headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        let http = reqwest::Client::builder()
            .user_agent(concat!("sncfr/", env!("CARGO_PKG_VERSION")))
            .default_headers(default_headers)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| SncfrError::NetworkOrInstance {
                message: format!("Failed to initialize HTTP/TLS client: {e}"),
                status: None,
                remediation: None,
            })?;

        Ok(Self {
            base_url,
            http,
            auth,
            policy: crate::policy::current(),
            cache: None,
        })
    }

    /// Attaches the instance cache so the client can record capability observations.
    #[must_use]
    pub fn with_cache(mut self, cache: crate::cache::InstanceCache) -> Self {
        self.cache = Some(cache);
        self
    }

    /// The API family of `path` when it is not the Table API (`sn_sc`, `sn_chg_rest`, ...).
    fn api_family(path: &str) -> Option<&str> {
        let rest = path.strip_prefix("/api/")?;
        let family = rest.split('/').next()?;
        (family != "now").then_some(family)
    }

    /// CAP-4: a 401 (or login page) from a non-Table API family is only an expired session if a
    /// Table API probe sent *after* it also fails. A JSON 2xx probe means this account just isn't
    /// authorized for that family (NA-6).
    async fn classify_family_auth_failure(&self, path: &str, err: SncfrError) -> SncfrError {
        let (SncfrError::AuthExpired { .. }, Some(family)) = (&err, Self::api_family(path)) else {
            return err;
        };
        let probe_path = "/api/now/table/sys_user";
        let probe: Result<serde_json::Value, SncfrError> = match self.endpoint_url(probe_path) {
            Ok(url) => match self
                .send(crate::policy::RequestKind::Read, probe_path, || {
                    self.auth.apply(
                        self.http
                            .get(url.clone())
                            .query(&[("sysparm_limit", "1"), ("sysparm_fields", "sys_id")]),
                    )
                })
                .await
            {
                Ok(resp) => self.decode_json_response(resp, probe_path, true).await,
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match probe {
            Ok(_) => {
                crate::debug_log!(
                    "auth",
                    "401 from /api/{family}/ but the Table API works: family unauthorized"
                );
                if family == "sn_sc"
                    && let Some(cache) = &self.cache
                {
                    use crate::capabilities::{
                        CapHint, CapSource, CapState, Capability, CapabilityRecord,
                    };
                    CapabilityRecord::observe(
                        cache,
                        Capability::CatalogApi,
                        CapState::Unauthorized,
                        CapSource::Probe,
                        Some(401),
                        Some(CapHint::Acl),
                    );
                }
                SncfrError::ApiFamilyUnauthorized {
                    family: family.to_string(),
                    resource: path.to_string(),
                }
            }
            Err(_) => err,
        }
    }

    /// Replaces the request policy (tests use fast retry waits).
    #[must_use]
    pub fn with_policy(mut self, policy: crate::policy::RequestPolicy) -> Self {
        self.policy = std::sync::Arc::new(policy);
        self
    }

    /// Sends one request under the policy: per-request timeout, rate limit, and `Retry-After`
    /// retries per [`crate::policy::RequestKind`]. A write that fails after it may have been sent
    /// (timeout, reset) is `WRITE_OUTCOME_UNKNOWN` and is never retried (NA-7).
    async fn send(
        &self,
        kind: crate::policy::RequestKind,
        resource: &str,
        make: impl Fn() -> Result<reqwest::RequestBuilder, SncfrError>,
    ) -> Result<reqwest::Response, SncfrError> {
        let mut attempt: u8 = 0;
        let mut waited = Duration::ZERO;
        loop {
            self.policy.acquire().await;
            let req = make()?.timeout(self.policy.timeout);
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) if kind.is_write() && !e.is_connect() && !e.is_builder() => {
                    crate::debug_log!("http", "write to '{resource}' failed after send: {e}");
                    return Err(SncfrError::WriteOutcomeUnknown {
                        resource: resource.to_string(),
                    });
                }
                Err(e) => return Err(self.map_reqwest_error(e)),
            };
            if resp.status().as_u16() != 429 {
                return Ok(resp);
            }
            let json_body = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let wait = self.policy.retry_wait(
                retry_after.as_deref(),
                attempt,
                std::time::SystemTime::now(),
            );
            if attempt < kind.retries_on_429(json_body) && waited + wait <= self.policy.retry_budget
            {
                crate::debug_log!(
                    "http",
                    "429 on '{resource}'; retrying in {}ms",
                    wait.as_millis()
                );
                tokio::time::sleep(wait).await;
                waited += wait;
                attempt += 1;
                continue;
            }
            return Err(SncfrError::RateLimited {
                resource: resource.to_string(),
                retry_after_secs: wait.as_secs().max(1),
            });
        }
    }

    /// Returns the base instance [`Url`].
    pub const fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Promotes this [`ReadOnlyClient`] into a [`MutatingClient`] using a verified [`WritePermit`].
    pub fn into_mutating(self, permit: WritePermit) -> MutatingClient {
        MutatingClient::new(self, permit)
    }

    /// Performs an authenticated `GET` request and deserializes the JSON response.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, SncfrError> {
        let url = self.endpoint_url(path)?;
        let logged_query: Vec<(&str, &str)> = if path.starts_with("/api/now/table/sys_user") {
            query
                .iter()
                .map(|(k, v)| {
                    if *k == "sysparm_query" {
                        (*k, "(redacted)")
                    } else {
                        (*k, *v)
                    }
                })
                .collect()
        } else {
            query.to_vec()
        };
        crate::debug_log!(
            "http",
            "GET {url} query={logged_query:?} auth=[{}]",
            self.auth.debug_summary()
        );
        let started = Instant::now();
        let defaults = table_read_defaults(path, query);
        let resp = self
            .send(crate::policy::RequestKind::Read, path, || {
                self.auth
                    .apply(self.http.get(url.clone()).query(query).query(&defaults))
            })
            .await?;
        crate::debug_log!(
            "http",
            "GET {path} -> HTTP {} ({}ms)",
            resp.status(),
            started.elapsed().as_millis()
        );
        match self.decode_json_response(resp, path, true).await {
            Err(err) => Err(self.classify_family_auth_failure(path, err).await),
            ok => ok,
        }
    }

    /// Like [`Self::get_json`], also returning the `X-Total-Count` header. Sends
    /// `sysparm_no_count=false` so the instance computes it (PERF-2).
    pub async fn get_json_with_total<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<(T, Option<u64>), SncfrError> {
        let url = self.endpoint_url(path)?;
        let mut q: Vec<(&str, &str)> = query.to_vec();
        q.push(("sysparm_no_count", "false"));
        let defaults = table_read_defaults(path, &q);
        crate::debug_log!("http", "GET (with total) {url}");
        let resp = self
            .send(crate::policy::RequestKind::Read, path, || {
                self.auth
                    .apply(self.http.get(url.clone()).query(&q).query(&defaults))
            })
            .await?;
        let total = resp
            .headers()
            .get("x-total-count")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let body = self.decode_json_response(resp, path, true).await?;
        Ok((body, total))
    }

    /// Performs an authenticated `GET` request and returns the raw response bytes (e.g., for attachment downloads).
    pub async fn get_bytes(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<Vec<u8>, SncfrError> {
        let url = self.endpoint_url(path)?;
        crate::debug_log!(
            "http",
            "GET (bytes) {url} query={query:?} auth=[{}]",
            self.auth.debug_summary()
        );
        let started = Instant::now();
        let resp = self
            .send(crate::policy::RequestKind::Read, path, || {
                self.auth.apply(
                    self.http
                        .get(url.clone())
                        .header(ACCEPT, "*/*")
                        .query(query),
                )
            })
            .await?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "GET (bytes) {path} -> HTTP {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            return Err(self.map_error_status(resp, path, true).await);
        }
        let bytes = resp.bytes().await.map_err(|e| self.map_reqwest_error(e))?;
        Ok(bytes.to_vec())
    }

    /// Streams an authenticated `GET` response and aborts as soon as more than `cap` bytes are
    /// received, regardless of `Content-Length` (KB-ATT-5, CT-KB-101).
    ///
    /// Returns `Ok(Ok(bytes))` when within `cap`, `Ok(Err(read_so_far))` when the stream exceeds
    /// `cap`, and `Err(SncfrError)` on HTTP or transport errors.
    pub async fn get_bytes_capped(
        &self,
        path: &str,
        query: &[(&str, &str)],
        cap: u64,
    ) -> Result<Result<Vec<u8>, u64>, SncfrError> {
        let url = self.endpoint_url(path)?;
        crate::debug_log!(
            "http",
            "GET (bytes-capped cap={cap}) {path} auth=[{}]",
            self.auth.debug_summary()
        );
        let started = Instant::now();
        let mut resp = self
            .send(crate::policy::RequestKind::Read, path, || {
                self.auth.apply(
                    self.http
                        .get(url.clone())
                        .header(ACCEPT, "*/*")
                        .query(query),
                )
            })
            .await?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "GET (bytes-capped) {path} -> HTTP {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if !status.is_success() {
            return Err(self.map_error_status(resp, path, true).await);
        }
        let mut out = Vec::new();
        let mut total: u64 = 0;
        while let Some(chunk) = resp.chunk().await.map_err(|e| self.map_reqwest_error(e))? {
            total = total.saturating_add(chunk.len() as u64);
            if total > cap {
                return Ok(Err(total));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(Ok(out))
    }

    /// Performs an authenticated `HEAD` request and returns the HTTP status code.
    pub async fn head(&self, path: &str, query: &[(&str, &str)]) -> Result<u16, SncfrError> {
        let url = self.endpoint_url(path)?;
        crate::debug_log!(
            "http",
            "HEAD {url} query={query:?} auth=[{}]",
            self.auth.debug_summary()
        );
        let started = Instant::now();
        let resp = self
            .send(crate::policy::RequestKind::Read, path, || {
                self.auth.apply(self.http.head(url.clone()).query(query))
            })
            .await?;
        let status = resp.status();
        crate::debug_log!(
            "http",
            "HEAD {path} -> HTTP {status} ({}ms)",
            started.elapsed().as_millis()
        );
        if status.as_u16() == 401 || status.is_redirection() {
            return Err(SncfrError::AuthExpired {
                instance: self.base_url.as_str().trim_end_matches('/').to_string(),
            });
        }
        Ok(status.as_u16())
    }

    /// Executes multiple read-only (`GET`) REST requests in a single round-trip via `/api/now/batch`.
    ///
    /// At the type level, [`BatchGetSubRequest`] only permits `GET` sub-requests.
    pub async fn batch_get(
        &self,
        batch_request_id: &str,
        requests: &[BatchGetSubRequest],
    ) -> Result<BatchResponse, SncfrError> {
        let url = self.endpoint_url("/api/now/batch")?;
        let sub_ids: Vec<&str> = requests.iter().map(|r| r.id.as_str()).collect();
        crate::debug_log!(
            "http",
            "POST {url} batch_id='{batch_request_id}' sub_requests={sub_ids:?} auth=[{}]",
            self.auth.debug_summary()
        );
        let envelope = WireBatchEnvelope {
            batch_request_id,
            rest_requests: requests
                .iter()
                .map(|r| WireBatchGetItem {
                    id: &r.id,
                    method: "GET",
                    url: sanitize_batch_sub_url(&r.url),
                    exclude_response_headers: true,
                    headers: [WireBatchHeader {
                        name: "Accept".to_string(),
                        value: "application/json".to_string(),
                    }],
                })
                .collect(),
        };

        let started = Instant::now();
        // A batch of GET sub-requests is a read, so it may be retried.
        let resp = self
            .send(crate::policy::RequestKind::Read, "/api/now/batch", || {
                self.auth.apply(self.http.post(url.clone()).json(&envelope))
            })
            .await?;
        crate::debug_log!(
            "http",
            "POST /api/now/batch -> HTTP {} ({}ms)",
            resp.status(),
            started.elapsed().as_millis()
        );
        let raw_val: serde_json::Value = self
            .decode_json_response(resp, "/api/now/batch", true)
            .await?;
        let target_val = raw_val
            .get("result")
            .filter(|v| v.is_object())
            .unwrap_or(&raw_val);
        let batch: BatchResponse = serde_json::from_value(target_val.clone()).map_err(|e| {
            SncfrError::NetworkOrInstance {
                message: format!("Failed to parse BatchResponse from '/api/now/batch': {e}"),
                status: Some(200),
                remediation: None,
            }
        })?;
        for sub in &batch.serviced_requests {
            crate::debug_log!(
                "batch",
                "Sub-request '{}' -> status={} time={:?}ms",
                sub.id,
                sub.status_code,
                sub.execution_time
            );
        }
        Ok(batch)
    }

    /// Executes multiple read-only (`GET`) sub-requests via `/api/now/batch`, automatically degrading
    /// to concurrent individual `GET` requests if `/api/now/batch` is ACL-restricted or unavailable on the instance.
    pub async fn batch_get_with_fallback(
        &self,
        batch_request_id: &str,
        requests: &[BatchGetSubRequest],
    ) -> Result<BatchResponse, SncfrError> {
        self.get_all(batch_request_id, requests, true)
            .await
            .map(|(resp, _)| resp)
    }

    /// Fetches every sub-request (ADR-0003 amendment): through `/api/now/batch` when `try_batch`
    /// (the capability record says it may work), otherwise — or when batch fails — as concurrent
    /// GETs. A failed sub-request becomes a non-2xx sub-response (403/404/408 for a timeout, or
    /// 500) so each section degrades on its own; only an expired session fails the call.
    pub async fn get_all(
        &self,
        batch_request_id: &str,
        requests: &[BatchGetSubRequest],
        try_batch: bool,
    ) -> Result<(BatchResponse, BatchPath), SncfrError> {
        let path = if try_batch {
            match self.batch_get(batch_request_id, requests).await {
                Ok(batch) => return Ok((batch, BatchPath::Batch)),
                Err(err @ (SncfrError::AuthExpired { .. } | SncfrError::AuthRequired { .. })) => {
                    return Err(err);
                }
                Err(err) => {
                    crate::debug_log!(
                        "batch",
                        "/api/now/batch unavailable ({err}); falling back to {} concurrent GET requests",
                        requests.len()
                    );
                    BatchPath::Fallback(BatchFailure::classify(&err))
                }
            }
        } else {
            crate::debug_log!(
                "batch",
                "batch skipped (capability record); using concurrent GETs"
            );
            BatchPath::Skipped
        };
        let futures = requests
            .iter()
            .map(|sub_req| self.execute_fallback_sub_get(sub_req));
        let results = futures_util::future::join_all(futures).await;
        let mut serviced_requests = Vec::with_capacity(results.len());
        for (sub_req, res) in requests.iter().zip(results) {
            let sub = match res {
                Ok(sub) => sub,
                Err(err @ (SncfrError::AuthExpired { .. } | SncfrError::AuthRequired { .. })) => {
                    return Err(err);
                }
                Err(err) => ServicedSubResponse {
                    id: sub_req.id.clone(),
                    status_code: match &err {
                        SncfrError::AclForbidden { .. } => 403,
                        SncfrError::NotFound { .. } => 404,
                        SncfrError::TimedOut { .. } => 408,
                        SncfrError::NetworkOrInstance {
                            status: Some(code), ..
                        } => *code,
                        _ => 500,
                    },
                    status_text: None,
                    body: None,
                    error_message: Some(err.to_string()),
                    execution_time: None,
                },
            };
            serviced_requests.push(sub);
        }
        Ok((
            BatchResponse {
                batch_request_id: Some(batch_request_id.to_string()),
                serviced_requests,
                unserviced_requests: Vec::new(),
            },
            path,
        ))
    }

    async fn execute_fallback_sub_get(
        &self,
        sub_req: &BatchGetSubRequest,
    ) -> Result<ServicedSubResponse, SncfrError> {
        let sanitized = sanitize_batch_sub_url(&sub_req.url);
        let url = self.endpoint_url(&sanitized)?;
        crate::debug_log!("http", "GET (batch-fallback '{}') {url}", sub_req.id);
        let started = Instant::now();
        let resp = self
            .send(crate::policy::RequestKind::Read, &sanitized, || {
                self.auth.apply(self.http.get(url.clone()))
            })
            .await?;
        let status = resp.status();
        let code = status.as_u16();
        let elapsed_ms = started.elapsed().as_millis() as u64;
        crate::debug_log!(
            "http",
            "GET (batch-fallback '{}') -> HTTP {status} ({elapsed_ms}ms)",
            sub_req.id
        );

        if code == 401 || status.is_redirection() {
            return Err(SncfrError::AuthExpired {
                instance: self.base_url.as_str().trim_end_matches('/').to_string(),
            });
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        if status.is_success() && content_type.contains("text/html") {
            return Err(SncfrError::AuthExpired {
                instance: self.base_url.as_str().trim_end_matches('/').to_string(),
            });
        }

        let status_text = status.canonical_reason().map(str::to_string);
        let bytes = resp.bytes().await.map_err(|e| self.map_reqwest_error(e))?;
        let encoded_body = BASE64_STANDARD.encode(&bytes);
        let error_message = if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes);
            extract_servicenow_error_detail(&text).or_else(|| status_text.clone())
        } else {
            None
        };

        Ok(ServicedSubResponse {
            id: sub_req.id.clone(),
            status_code: code,
            status_text,
            body: Some(encoded_body),
            error_message,
            execution_time: Some(elapsed_ms),
        })
    }

    /// Joins `path` onto the instance URL. Every request goes through here, so this is where
    /// table names are checked and requests are pinned to the instance's origin (NA-13): a path
    /// can never send the session's cookies or tokens to another host.
    fn endpoint_url(&self, path: &str) -> Result<Url, SncfrError> {
        crate::untrusted::check_api_path(path)?;
        let url = self
            .base_url
            .join(path)
            .map_err(|e| SncfrError::InvalidArgs {
                message: format!("Invalid endpoint path '{path}': {e}"),
                remediation: None,
            })?;
        if url.origin() != self.base_url.origin() {
            return Err(SncfrError::InvalidArgs {
                message: format!(
                    "Refusing to send a request outside the instance origin ({})",
                    self.base_url.origin().ascii_serialization()
                ),
                remediation: None,
            });
        }
        Ok(url)
    }

    fn map_reqwest_error(&self, err: reqwest::Error) -> SncfrError {
        if err.is_timeout() {
            return SncfrError::TimedOut {
                resource: err.url().map_or_else(String::new, |u| u.path().to_string()),
                timeout_secs: self.policy.timeout.as_secs(),
            };
        }
        SncfrError::NetworkOrInstance {
            message: format!(
                "Request to '{}' failed: {err}",
                self.base_url.as_str().trim_end_matches('/')
            ),
            status: err.status().map(|s| s.as_u16()),
            remediation: Some(
                "Check network connectivity, VPN/proxy settings, and run `sncfr doctor`."
                    .to_string(),
            ),
        }
    }

    /// `log_body`: whether an error body may be logged (`false` for writes: their responses can
    /// echo submitted values).
    async fn decode_json_response<T: DeserializeOwned>(
        &self,
        resp: reqwest::Response,
        resource: &str,
        log_body: bool,
    ) -> Result<T, SncfrError> {
        let status = resp.status();
        if !status.is_success() {
            return Err(self.map_error_status(resp, resource, log_body).await);
        }

        // Guard against SSO/IdP 200 OK HTML login pages when session cookies expire
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        if content_type.contains("text/html") {
            return Err(SncfrError::AuthExpired {
                instance: self.base_url.as_str().trim_end_matches('/').to_string(),
            });
        }

        let bytes = resp.bytes().await.map_err(|e| self.map_reqwest_error(e))?;
        serde_json::from_slice(&bytes).map_err(|e| SncfrError::NetworkOrInstance {
            message: format!("Failed to deserialize JSON from '{resource}': {e}"),
            status: Some(status.as_u16()),
            remediation: None,
        })
    }

    async fn map_error_status(
        &self,
        resp: reqwest::Response,
        resource: &str,
        log_body: bool,
    ) -> SncfrError {
        let status = resp.status();
        let code = status.as_u16();
        let instance = self.base_url.as_str().trim_end_matches('/').to_string();
        let location = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body_text = resp.text().await.unwrap_or_default();
        let body_preview: String = if log_body {
            body_text.chars().take(300).collect()
        } else {
            "(write response; not logged)".to_string()
        };

        crate::debug_log!(
            "http",
            "Error response on '{resource}': HTTP {status} location={location:?} body_preview={body_preview:?}"
        );

        // Redirects (301/302/307 to /login.do or IdP) or 401 indicate expired/invalid auth
        if code == 401 || status.is_redirection() {
            return SncfrError::AuthExpired { instance };
        }

        let sn_detail = extract_servicenow_error_detail(&body_text).unwrap_or_else(|| {
            status
                .canonical_reason()
                .unwrap_or("HTTP error")
                .to_string()
        });

        match code {
            403 => SncfrError::AclForbidden {
                resource: resource.to_string(),
                details: sn_detail,
            },
            404 => SncfrError::NotFound {
                identifier: resource.to_string(),
                table: None,
            },
            429 => SncfrError::NetworkOrInstance {
                message: format!(
                    "Rate limited (429 Too Many Requests) on '{resource}': {sn_detail}"
                ),
                status: Some(429),
                remediation: Some("Wait briefly and retry the command.".to_string()),
            },
            _ => SncfrError::NetworkOrInstance {
                message: format!("HTTP {code} on '{resource}': {sn_detail}"),
                status: Some(code),
                remediation: None,
            },
        }
    }
}

/// Mutating ServiceNow HTTP client (`docs/SPEC.md` Section 4.1).
///
/// Can only be constructed by presenting a [`WritePermit`]. Exposes `POST`, `PATCH`, and
/// attachment upload operations. Intentionally exposes **no `DELETE` operations**.
/// The write gate (`src/write_gate.rs`): the only public way to send a mutating request.
#[path = "write_gate.rs"]
pub mod write_gate;

#[derive(Debug)]
pub struct MutatingClient {
    read_only: ReadOnlyClient,
    _permit: WritePermit,
}

impl MutatingClient {
    /// Constructs a [`MutatingClient`] from a [`ReadOnlyClient`] and a verified [`WritePermit`].
    pub const fn new(read_only: ReadOnlyClient, permit: WritePermit) -> Self {
        Self {
            read_only,
            _permit: permit,
        }
    }

    /// Borrows the underlying [`ReadOnlyClient`].
    pub const fn read_only(&self) -> &ReadOnlyClient {
        &self.read_only
    }

    /// Sends an authenticated `POST` request with a JSON payload (e.g., creating a ticket or catalog order).
    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
        body: &B,
    ) -> Result<T, SncfrError> {
        let url = self.read_only.endpoint_url(path)?;
        let ro = &self.read_only;
        let resp = ro
            .send(crate::policy::RequestKind::Post, path, || {
                ro.auth
                    .apply(ro.http.post(url.clone()).query(query).json(body))
            })
            .await?;
        match self.read_only.decode_json_response(resp, path, false).await {
            Err(err) => Err(self.read_only.classify_family_auth_failure(path, err).await),
            ok => ok,
        }
    }

    /// Sends an authenticated `PATCH` request with a JSON payload (e.g., updating ticket fields, comments, or work notes).
    async fn patch_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
        body: &B,
    ) -> Result<T, SncfrError> {
        let url = self.read_only.endpoint_url(path)?;
        let ro = &self.read_only;
        let resp = ro
            .send(crate::policy::RequestKind::Patch, path, || {
                ro.auth
                    .apply(ro.http.patch(url.clone()).query(query).json(body))
            })
            .await?;
        self.read_only.decode_json_response(resp, path, false).await
    }

    /// Uploads a binary attachment to a ticket record via `POST /api/now/attachment/file`.
    async fn upload_attachment<T: DeserializeOwned>(
        &self,
        table_name: &str,
        table_sys_id: &str,
        file_name: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<T, SncfrError> {
        let path = "/api/now/attachment/file";
        let url = self.read_only.endpoint_url(path)?;
        let query = [
            ("table_name", table_name),
            ("table_sys_id", table_sys_id),
            ("file_name", file_name),
        ];
        let ro = &self.read_only;
        let resp = ro
            .send(crate::policy::RequestKind::Post, path, || {
                ro.auth.apply(
                    ro.http
                        .post(url.clone())
                        .query(&query)
                        .header(CONTENT_TYPE, content_type)
                        .body(bytes.clone()),
                )
            })
            .await?;
        self.read_only.decode_json_response(resp, path, false).await
    }
}

fn sanitize_batch_sub_url(raw: &str) -> String {
    raw.replace('^', "%5E").replace(' ', "%20")
}

fn extract_servicenow_error_detail(body: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(body).ok()?;
    let err_obj = val.get("error")?;
    let msg = err_obj
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let detail = err_obj.get("detail").and_then(|v| v.as_str()).unwrap_or("");
    match (msg.is_empty(), detail.is_empty()) {
        (true, true) => None,
        (false, true) => Some(msg.to_string()),
        (true, false) => Some(detail.to_string()),
        (false, false) => Some(format!("{msg} ({detail})")),
    }
}

/// Extracts the raw internal `value` of a field from a ServiceNow JSON record (handles both
/// `sysparm_display_value=all` `{ display_value, value }` objects and plain string scalars).
pub fn extract_field_value(record: &serde_json::Value, field: &str) -> Option<String> {
    let f = record.get(field)?;
    if let Some(s) = f.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
        return None;
    }
    if let Some(obj) = f.as_object() {
        if let Some(v) = obj.get("value").and_then(|v| v.as_str()) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some(dv) = obj.get("display_value").and_then(|v| v.as_str()) {
            let trimmed = dv.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Extracts the human-readable `display_value` of a field from a ServiceNow JSON record.
pub fn extract_field_display(record: &serde_json::Value, field: &str) -> Option<String> {
    let f = record.get(field)?;
    if let Some(s) = f.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
        return None;
    }
    if let Some(obj) = f.as_object() {
        if let Some(dv) = obj.get("display_value").and_then(|v| v.as_str()) {
            let trimmed = dv.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some(v) = obj.get("value").and_then(|v| v.as_str()) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Extracts `(display_value, value)` from a ServiceNow JSON record field if non-empty.
pub fn extract_field_pair(record: &serde_json::Value, field: &str) -> Option<(String, String)> {
    let disp = extract_field_display(record, field)?;
    let val = extract_field_value(record, field).unwrap_or_else(|| disp.clone());
    Some((disp, val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, AuthMethod, ProfileConfig};
    use clap::Parser;
    use std::collections::BTreeMap;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn write_permit_enforces_dry_run_and_read_only_locks() {
        let mut cfg = AppConfig {
            default_profile: Some("prod".to_string()),
            profiles: BTreeMap::new(),
        };
        cfg.profiles.insert(
            "prod".to_string(),
            ProfileConfig {
                instance: "https://mycompany.service-now.com".to_string(),
                auth_method: AuthMethod::Sso,
                username: None,
                read_only: false,
                views: BTreeMap::new(),
                ..Default::default()
            },
        );

        // 1. Dry-run invocation (no --write): returns Ok(None)
        let dry_cli =
            Cli::try_parse_from(["sncfr", "comment", "INC0010042", "Hello"]).expect("parse");
        let prof = cfg.resolve_profile(&dry_cli).expect("profile");
        assert!(WritePermit::issue(&dry_cli, Some(&prof)).unwrap().is_none());

        // 2. Explicit --write with unlocked profile: returns Ok(Some(WritePermit))
        let write_cli = Cli::try_parse_from(["sncfr", "comment", "INC0010042", "Hello", "--write"])
            .expect("parse");
        assert!(
            WritePermit::issue(&write_cli, Some(&prof))
                .unwrap()
                .is_some()
        );

        // 3. Explicit --write with profile read_only = true: returns Err(ReadOnlyLocked) (exit code 6)
        cfg.profiles.get_mut("prod").unwrap().read_only = true;
        let locked_prof = cfg.resolve_profile(&write_cli).expect("locked profile");
        let err = WritePermit::issue(&write_cli, Some(&locked_prof)).unwrap_err();
        assert_eq!(err.code().exit_code(), 6);
    }

    #[tokio::test]
    async fn read_only_client_sends_sso_headers_and_maps_status_codes() {
        let server = MockServer::start().await;
        let base_url = Url::parse(&server.uri()).expect("mock url");
        let client = ReadOnlyClient::new(
            base_url,
            ClientAuth::SsoSession {
                cookie: "JSESSIONID=abc; glide_user_route=glide.123".to_string(),
                user_token: Some("g_ck_token_xyz".to_string()),
            },
        )
        .expect("client");

        // 200 OK JSON
        Mock::given(method("GET"))
            .and(path("/api/now/table/incident"))
            .and(header(
                "Cookie",
                "JSESSIONID=abc; glide_user_route=glide.123",
            ))
            .and(header("X-UserToken", "g_ck_token_xyz"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "result": [{ "number": "INC0010042" }] })),
            )
            .mount(&server)
            .await;

        let val: serde_json::Value = client
            .get_json("/api/now/table/incident", &[("sysparm_limit", "1")])
            .await
            .expect("200 OK");
        assert_eq!(val["result"][0]["number"], "INC0010042");

        // 403 Forbidden -> AclForbidden (exit code 4)
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_journal_field"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": {
                    "message": "Insufficient rights to query records",
                    "detail": "Access to api 'api/now/table/sys_journal_field' has been refused"
                }
            })))
            .mount(&server)
            .await;

        let err_403 = client
            .get_json::<serde_json::Value>("/api/now/table/sys_journal_field", &[])
            .await
            .unwrap_err();
        assert_eq!(err_403.code().exit_code(), 4);

        // 302 Redirect to IdP / login.do -> AuthExpired (exit code 3)
        Mock::given(method("GET"))
            .and(path("/api/now/table/task"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("Location", "https://idp.example.com/sso"),
            )
            .mount(&server)
            .await;

        let err_302 = client
            .get_json::<serde_json::Value>("/api/now/table/task", &[])
            .await
            .unwrap_err();
        assert_eq!(err_302.code().exit_code(), 3);
    }

    #[tokio::test]
    async fn batch_get_decodes_multiline_base64_and_handles_partial_acl_403() {
        let server = MockServer::start().await;
        let base_url = Url::parse(&server.uri()).expect("mock url");
        let client = ReadOnlyClient::new(
            base_url,
            ClientAuth::ApiKey {
                header_name: "x-sn-apikey".to_string(),
                token: "secret-key".to_string(),
            },
        )
        .expect("client");

        let ticket_json = r#"{"result":[{"number":"INC0010042","sys_id":"abc"}]}"#;
        let b64_ticket = BASE64_STANDARD.encode(ticket_json);
        // Insert a newline in the middle of base64 to simulate ServiceNow's wrapped base64 output
        let wrapped_b64 = format!("{}\n{}", &b64_ticket[..12], &b64_ticket[12..]);

        Mock::given(method("POST"))
            .and(path("/api/now/batch"))
            .and(header("x-sn-apikey", "secret-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "batch_request_id": "dossier-1",
                "serviced_requests": [
                    {
                        "id": "ticket",
                        "status_code": 200,
                        "status_text": "OK",
                        "body": wrapped_b64,
                        "execution_time": 9
                    },
                    {
                        "id": "journal",
                        "status_code": 403,
                        "status_text": "Forbidden",
                        "error_message": "ACL restricted",
                        "execution_time": 2
                    }
                ],
                "unserviced_requests": []
            })))
            .mount(&server)
            .await;

        let batch = client
            .batch_get(
                "dossier-1",
                &[
                    BatchGetSubRequest::new("ticket", "/api/now/table/incident?sysparm_limit=1"),
                    BatchGetSubRequest::new(
                        "journal",
                        "/api/now/table/sys_journal_field?sysparm_limit=10",
                    ),
                ],
            )
            .await
            .expect("batch_get succeeds even when a sub-request is 403");

        let ticket_sub = batch.get("ticket").expect("ticket sub");
        assert!(ticket_sub.is_success());
        let decoded: serde_json::Value = ticket_sub.decode_json().expect("decode ticket json");
        assert_eq!(decoded["result"][0]["number"], "INC0010042");

        let journal_sub = batch.get("journal").expect("journal sub");
        assert!(journal_sub.is_forbidden());
        let journal_err = journal_sub.decode_json::<serde_json::Value>().unwrap_err();
        assert_eq!(journal_err.code().exit_code(), 4);
    }

    #[tokio::test]
    async fn mutating_client_executes_patch_and_attachment_upload_with_write_permit() {
        let server = MockServer::start().await;
        let base_url = Url::parse(&server.uri()).expect("mock url");
        let ro_client = ReadOnlyClient::new(
            base_url,
            ClientAuth::Bearer {
                token: "oauth-token".to_string(),
            },
        )
        .expect("client");

        let cli = Cli::try_parse_from(["sncfr", "comment", "INC0010042", "Fixed", "--write"])
            .expect("parse");
        let permit = WritePermit::issue(&cli, None)
            .expect("no lock")
            .expect("write permit issued");
        let mutating = ro_client.into_mutating(permit);

        Mock::given(method("PATCH"))
            .and(path("/api/now/table/incident/sys123"))
            .and(header("Authorization", "Bearer oauth-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "result": { "sys_id": "sys123" } })),
            )
            .mount(&server)
            .await;

        let updated: serde_json::Value = mutating
            .patch_json(
                "/api/now/table/incident/sys123",
                &[],
                &serde_json::json!({ "comments": "Fixed" }),
            )
            .await
            .expect("patch_json");
        assert_eq!(updated["result"]["sys_id"], "sys123");

        Mock::given(method("POST"))
            .and(path("/api/now/attachment/file"))
            .and(query_param("table_name", "incident"))
            .and(query_param("table_sys_id", "sys123"))
            .and(query_param("file_name", "crash.log"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({ "result": { "file_name": "crash.log" } })),
            )
            .mount(&server)
            .await;

        let uploaded: serde_json::Value = mutating
            .upload_attachment(
                "incident",
                "sys123",
                "crash.log",
                "text/plain",
                b"panic at line 42".to_vec(),
            )
            .await
            .expect("upload_attachment");
        assert_eq!(uploaded["result"]["file_name"], "crash.log");
    }

    #[tokio::test]
    async fn refuses_paths_that_leave_the_instance_origin() {
        // CT-70 (NA-13): no path can carry the session to another host.
        let server = MockServer::start().await;
        let client = ReadOnlyClient::new(
            Url::parse(&server.uri()).expect("url"),
            ClientAuth::ApiKey {
                header_name: "x-sn-apikey".to_string(),
                token: "k".to_string(),
            },
        )
        .expect("client");
        for path in [
            "https://evil.example/api/now/table/incident",
            "//evil.example/api/now/table/incident",
            "/api/now/table/../../sys_user",
        ] {
            let err = client
                .get_json::<serde_json::Value>(path, &[])
                .await
                .unwrap_err();
            assert_eq!(err.code().exit_code(), 2, "{path}");
        }
        assert!(
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty()
        );
    }

    fn policy_client(server: &MockServer, timeout_ms: u64) -> ReadOnlyClient {
        ReadOnlyClient::new(
            Url::parse(&server.uri()).expect("url"),
            ClientAuth::ApiKey {
                header_name: "x-sn-apikey".to_string(),
                token: "k".to_string(),
            },
        )
        .expect("client")
        .with_policy(crate::policy::RequestPolicy::fast_for_tests(
            Duration::from_millis(timeout_ms),
        ))
    }

    fn write_permit() -> WritePermit {
        let cli =
            Cli::try_parse_from(["sncfr", "comment", "INC0010042", "x", "--write"]).expect("parse");
        WritePermit::issue(&cli, None)
            .expect("no lock")
            .expect("permit")
    }

    async fn count(server: &MockServer, m: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.method.as_str() == m)
            .count()
    }

    #[tokio::test]
    async fn reads_retry_after_a_429_with_retry_after() {
        // CT-24
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/incident"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "1"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/incident"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "result": [] })),
            )
            .mount(&server)
            .await;
        let v: serde_json::Value = policy_client(&server, 1000)
            .get_json("/api/now/table/incident", &[])
            .await
            .expect("retried");
        assert_eq!(v["result"], serde_json::json!([]));
        assert_eq!(count(&server, "GET").await, 2);
    }

    #[tokio::test]
    async fn huge_retry_after_is_clamped_and_ends_in_rate_limited() {
        // CT-25 (integration half; the clamp itself is unit-tested in policy.rs)
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "99999"))
            .mount(&server)
            .await;
        let started = std::time::Instant::now();
        let err = policy_client(&server, 1000)
            .get_json::<serde_json::Value>("/api/now/table/incident", &[])
            .await
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "waits are clamped"
        );
        assert_eq!(err.code().exit_code(), 7);
        let env = err.to_envelope();
        assert!(env.error.retry_after_secs.is_some());
    }

    #[tokio::test]
    async fn patch_retries_once_on_an_instance_429_but_post_never_retries() {
        // CT-26, CT-26b (NA-7)
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "1")
                    .set_body_json(serde_json::json!({ "error": { "message": "Rate limit" } })),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "result": {} })),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "1")
                    .set_body_json(serde_json::json!({ "error": {} })),
            )
            .mount(&server)
            .await;
        let mutating = policy_client(&server, 1000).into_mutating(write_permit());
        let _: serde_json::Value = mutating
            .patch_json(
                "/api/now/table/incident/abc",
                &[],
                &serde_json::json!({ "x": "1" }),
            )
            .await
            .expect("patch retried once");
        assert_eq!(count(&server, "PATCH").await, 2);

        let err = mutating
            .post_json::<_, serde_json::Value>(
                "/api/now/table/incident",
                &[],
                &serde_json::json!({}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code().exit_code(), 7);
        assert_eq!(count(&server, "POST").await, 1, "a create is never retried");
    }

    #[tokio::test]
    async fn a_write_that_times_out_after_sending_has_an_unknown_outcome() {
        // CT-26c (NA-7)
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(500)))
            .mount(&server)
            .await;
        let mutating = policy_client(&server, 100).into_mutating(write_permit());
        let err = mutating
            .patch_json::<_, serde_json::Value>(
                "/api/now/table/incident/abc",
                &[],
                &serde_json::json!({}),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code().as_str(), "WRITE_OUTCOME_UNKNOWN");
        assert_eq!(err.code().exit_code(), 7);
        assert_eq!(count(&server, "PATCH").await, 1);
    }

    async fn family_server(probe: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/sn_sc/servicecatalog/items"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_user"))
            .respond_with(probe)
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn a_family_401_with_a_working_table_api_is_unauthorized_not_expired() {
        // CT-22a (CAP-4)
        let server = family_server(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "result": [] })),
        )
        .await;
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = crate::cache::InstanceCache::with_instance_dir(dir.path().to_path_buf());
        let err = policy_client(&server, 1000)
            .with_cache(cache.clone())
            .get_json::<serde_json::Value>("/api/sn_sc/servicecatalog/items", &[])
            .await
            .unwrap_err();
        assert_eq!(err.code().as_str(), "ACL_FORBIDDEN", "{err}");
        assert!(matches!(err, SncfrError::ApiFamilyUnauthorized { .. }));
        let rec = crate::capabilities::CapabilityRecord::load(&cache);
        let obs = &rec.observations[&crate::capabilities::Capability::CatalogApi];
        assert_eq!(obs.state, crate::capabilities::CapState::Unauthorized);
        assert_eq!(obs.source, crate::capabilities::CapSource::Probe);
    }

    #[tokio::test]
    async fn a_family_401_with_a_failing_probe_is_a_real_expiry() {
        // CT-23, CT-23c (NA-6): 401 probe, and a 200 HTML login page.
        for probe in [
            ResponseTemplate::new(401),
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>login</html>"),
        ] {
            let server = family_server(probe).await;
            let dir = tempfile::tempdir().expect("tempdir");
            let cache = crate::cache::InstanceCache::with_instance_dir(dir.path().to_path_buf());
            let err = policy_client(&server, 1000)
                .with_cache(cache.clone())
                .get_json::<serde_json::Value>("/api/sn_sc/servicecatalog/items", &[])
                .await
                .unwrap_err();
            assert_eq!(err.code().exit_code(), 3, "{err}");
            assert!(
                crate::capabilities::CapabilityRecord::load(&cache)
                    .observations
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn an_earlier_table_api_success_never_masks_a_later_expiry() {
        // CT-23b (NA-6): the probe is always fresh, never a remembered flag.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_user"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "result": [] })),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let client = policy_client(&server, 1000);
        let _: serde_json::Value = client
            .get_json("/api/now/table/sys_user", &[])
            .await
            .expect("t0 table call works");
        let err = client
            .get_json::<serde_json::Value>("/api/sn_sc/servicecatalog/items", &[])
            .await
            .unwrap_err();
        assert_eq!(err.code().exit_code(), 3);
    }
}
