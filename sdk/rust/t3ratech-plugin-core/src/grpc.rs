//! `GrpcHostClient` — the gRPC transport for [`crate::host::HostServices`].
//!
//! Talks to the core's `PluginDispatch` over the host stream the supervisor
//! inherited into this process ([`crate::supervised`]; there is no address to
//! dial) and implements the shared host-services seam over the real proto contract:
//! `http`, `storage` (namespaced KV), `memory`, `tools`-adjacent `routes`,
//! `schedule`, `events`, `approval`, `llm`, `sentinel`, `ui`, `agents`,
//! `notify`, `audit`, `auth` and `conversations`.
//!
//! Every request carries `x-plugin-id` metadata, for the plugin's own logs only:
//! the core ignores it, because the plugin's identity is the connection the
//! supervisor created for it, not anything the plugin says.
//!
//! Honest seams (return [`HostError::Refused`], never invented data):
//! - `conversations.send`/`stats` — the proto service exists but the core
//!   answers UNIMPLEMENTED until a conversation-service handle is injected.
//! - `memory_set` taint classes outside the proto `DataClass` enum are
//!   refused client-side before the wire.

use async_trait::async_trait;
use prost_types::Timestamp;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;
use tonic::Request;

use crate::host::{HostError, HostServices};
use crate::pb::v1 as pb;
use crate::wire::{HttpRequestSpec, HttpResponseSpec, ScheduledJob, TokenGrant};

const META_PLUGIN_ID: &str = "x-plugin-id";

/// gRPC [`HostServices`] client. Cheap to clone (shared channel + clients).
#[derive(Clone)]
pub struct GrpcHostClient {
    plugin_id: String,
    http: pb::http_client::HttpClient<Channel>,
    #[allow(dead_code)] // reserved: services beyond the shared trait
    storage: pb::storage_client::StorageClient<Channel>,
    memory: pb::memory_client::MemoryClient<Channel>,
    routes: pb::routes_client::RoutesClient<Channel>,
    schedule: pb::schedule_client::ScheduleClient<Channel>,
    #[allow(dead_code)] // reserved: services beyond the shared trait
    events: pb::events_client::EventsClient<Channel>,
    #[allow(dead_code)] // reserved: services beyond the shared trait
    approval: pb::approval_client::ApprovalClient<Channel>,
    #[allow(dead_code)] // reserved: services beyond the shared trait
    llm: pb::llm_client::LlmClient<Channel>,
    notify: pb::notify_client::NotifyClient<Channel>,
    audit: pb::audit_client::AuditClient<Channel>,
    auth: pb::auth_client::AuthClient<Channel>,
    conversations: pb::conversations_client::ConversationsClient<Channel>,
    social: pb::social_client::SocialClient<Channel>,
}

fn tonic_err(e: tonic::Status) -> HostError {
    HostError::Refused(format!("host rpc failed: {e}"))
}

fn meta<T>(mut req: Request<T>, plugin_id: &str) -> Request<T> {
    if let Ok(v) = MetadataValue::try_from(plugin_id) {
        req.metadata_mut().insert(META_PLUGIN_ID, v);
    }
    req
}

fn ident(plugin_id: &str) -> pb::PluginIdentity {
    pb::PluginIdentity {
        id: plugin_id.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        manifest_version: String::new(),
        manifest_sha512: String::new(),
    }
}

fn ts(t: chrono::DateTime<chrono::Utc>) -> Timestamp {
    Timestamp {
        seconds: t.timestamp(),
        nanos: t.timestamp_subsec_nanos() as i32,
    }
}

fn payload(data: &[u8], content_type: &str) -> pb::Payload {
    use sha2::{Digest, Sha512};
    pb::Payload {
        data: data.to_vec(),
        sha512: hex::encode(Sha512::digest(data)),
        content_type: content_type.to_string(),
        taint: None,
    }
}

/// Map a wire taint label ("public", "personal", ...) onto the proto enum.
fn data_class(name: &str) -> Option<i32> {
    use pb::DataClass as D;
    Some(match name {
        "public" => D::Public as i32,
        "plugin-private" => D::PluginPrivate as i32,
        "personal" => D::Personal as i32,
        "financial" => D::Financial as i32,
        "credential-adjacent" => D::CredentialAdjacent as i32,
        "unclassified" => D::Unclassified as i32,
        _ => return None,
    })
}

/// Host responses can carry full state blobs (the social-growth queue passed
/// tonic's 4 MiB default and every tick failed decoding it). Match the core's
/// plugin↔host limit so payloads up to 16 MiB round-trip.
const GRPC_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

impl GrpcHostClient {
    /// Build the client over an already-connected channel (the host stream).
    pub fn from_channel(channel: Channel, plugin_id: &str) -> Self {
        macro_rules! fixt {
            ($c:expr) => {
                $c.max_decoding_message_size(GRPC_MAX_MESSAGE_SIZE)
                    .max_encoding_message_size(GRPC_MAX_MESSAGE_SIZE)
            };
        }
        GrpcHostClient {
            plugin_id: plugin_id.to_string(),
            http: fixt!(pb::http_client::HttpClient::new(channel.clone())),
            storage: fixt!(pb::storage_client::StorageClient::new(channel.clone())),
            memory: fixt!(pb::memory_client::MemoryClient::new(channel.clone())),
            routes: fixt!(pb::routes_client::RoutesClient::new(channel.clone())),
            schedule: fixt!(pb::schedule_client::ScheduleClient::new(channel.clone())),
            events: fixt!(pb::events_client::EventsClient::new(channel.clone())),
            approval: fixt!(pb::approval_client::ApprovalClient::new(channel.clone())),
            llm: fixt!(pb::llm_client::LlmClient::new(channel.clone())),
            notify: fixt!(pb::notify_client::NotifyClient::new(channel.clone())),
            audit: fixt!(pb::audit_client::AuditClient::new(channel.clone())),
            auth: fixt!(pb::auth_client::AuthClient::new(channel.clone())),
            conversations: fixt!(pb::conversations_client::ConversationsClient::new(
                channel.clone()
            )),
            social: fixt!(pb::social_client::SocialClient::new(channel)),
        }
    }

    /// `social.publish` — publish content through the core transport fabric.
    /// Requires the `social` host service in the signed manifest; the core
    /// refuses otherwise. Returns the destination record summary.
    pub async fn social_publish(
        &mut self,
        account_id: &str,
        content_hash: &str,
        class: &str,
        content_json: &str,
        scheduled_for: &str,
    ) -> Result<pb::SocialPublishResponse, HostError> {
        self.social
            .publish(self.req(pb::SocialPublishRequest {
                plugin: Some(ident(&self.plugin_id)),
                account_id: account_id.to_string(),
                content_hash: content_hash.to_string(),
                class: class.to_string(),
                content_json: content_json.to_string(),
                scheduled_for: scheduled_for.to_string(),
            }))
            .await
            .map(|r| r.into_inner())
            .map_err(tonic_err)
    }

    /// `social.read` — account_status | post_status | queue_status.
    pub async fn social_read(
        &mut self,
        account_id: &str,
        kind: &str,
        query_json: &str,
    ) -> Result<String, HostError> {
        let r = self
            .social
            .read(self.req(pb::SocialReadRequest {
                plugin: Some(ident(&self.plugin_id)),
                account_id: account_id.to_string(),
                kind: kind.to_string(),
                query_json: query_json.to_string(),
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(r.result_json)
    }

    /// `social.act` — check_progress | finalize | reconcile.
    pub async fn social_act(
        &mut self,
        account_id: &str,
        kind: &str,
        payload_json: &str,
    ) -> Result<String, HostError> {
        let r = self
            .social
            .act(self.req(pb::SocialActRequest {
                plugin: Some(ident(&self.plugin_id)),
                account_id: account_id.to_string(),
                kind: kind.to_string(),
                payload_json: payload_json.to_string(),
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(r.result_json)
    }

    /// `social.budget` — remaining budget for an account + intended class.
    pub async fn social_budget(
        &mut self,
        account_id: &str,
        class: &str,
    ) -> Result<String, HostError> {
        let r = self
            .social
            .budget(self.req(pb::SocialBudgetRequest {
                plugin: Some(ident(&self.plugin_id)),
                account_id: account_id.to_string(),
                class: class.to_string(),
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(r.result_json)
    }

    fn req<T>(&self, inner: T) -> Request<T> {
        meta(Request::new(inner), &self.plugin_id)
    }

    /// `notify` — the wire `message_ref` is a JSON `wire::Notification`;
    /// fall back to title=channel/body=ref when it does not parse.
    async fn notify_inner(&mut self, channel: &str, message_ref: &str) -> Result<(), HostError> {
        #[derive(serde::Deserialize, Default)]
        struct N {
            #[serde(default)]
            level: String,
            #[serde(default)]
            title: String,
            #[serde(default)]
            body: String,
            #[serde(default)]
            link: Option<String>,
            #[serde(default)]
            kind: Option<String>,
            #[serde(default)]
            thread_key: Option<String>,
        }
        let n: N = serde_json::from_str(message_ref).unwrap_or_default();
        let level = if n.level.is_empty() {
            "info".to_string()
        } else {
            n.level
        };
        let (title, body) = if n.title.is_empty() && n.body.is_empty() {
            (channel.to_string(), message_ref.to_string())
        } else {
            (n.title, n.body)
        };
        self.notify
            .send(self.req(pb::NotifyRequest {
                plugin: Some(ident(&self.plugin_id)),
                level,
                title,
                body,
                link: n.link.unwrap_or_default(),
                kind: n.kind.unwrap_or_default(),
                thread_key: n.thread_key.unwrap_or_default(),
            }))
            .await
            .map_err(tonic_err)?;
        Ok(())
    }
}

#[async_trait]
impl HostServices for GrpcHostClient {
    async fn notify(&self, channel: &str, message_ref: &str) -> Result<(), HostError> {
        self.clone().notify_inner(channel, message_ref).await
    }

    async fn register_route(
        &self,
        method: &str,
        path: &str,
        _handler: &str,
    ) -> Result<(), HostError> {
        let mut c = self.clone();
        c.routes
            .mount(self.req(pb::MountRoutesRequest {
                plugin: Some(ident(&self.plugin_id)),
                routes: vec![pb::RouteDef {
                    path: path.to_string(),
                    methods: vec![method.to_string()],
                    max_request_bytes: 0,
                    max_response_bytes: 0,
                }],
            }))
            .await
            .map_err(tonic_err)?;
        Ok(())
    }

    async fn schedule_add(&self, job: &ScheduledJob) -> Result<(), HostError> {
        let spec = if job.interval_secs > 0 {
            pb::schedule_spec::Kind::IntervalSeconds(job.interval_secs as u32)
        } else {
            pb::schedule_spec::Kind::RunAt(ts(chrono::DateTime::from_timestamp(
                job.fire_at as i64,
                0,
            )
            .unwrap_or_else(chrono::Utc::now)))
        };
        let mut c = self.clone();
        c.schedule
            .add(self.req(pb::ScheduleAddRequest {
                plugin: Some(ident(&self.plugin_id)),
                jobs: vec![pb::ScheduleJob {
                    job_id: job.id.clone(),
                    spec: Some(pb::ScheduleSpec { kind: Some(spec) }),
                    description: job.callback.clone(),
                    missed_run_policy: String::new(),
                }],
            }))
            .await
            .map_err(tonic_err)?;
        Ok(())
    }

    async fn schedule_due(&self, _now_unix: u64) -> Result<Vec<ScheduledJob>, HostError> {
        // The host owns fire times; List returns specs. Interval jobs are
        // host-tick driven (fire_at = u64::MAX marks "not locally due");
        // one-shot RunAt jobs carry a real fire_at the caller can compare.
        let mut c = self.clone();
        let resp = c
            .schedule
            .list(self.req(pb::ScheduleListRequest {
                plugin: Some(ident(&self.plugin_id)),
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(resp
            .jobs
            .into_iter()
            .map(|j| {
                let (interval_secs, fire_at) = match j.spec.and_then(|s| s.kind) {
                    Some(pb::schedule_spec::Kind::IntervalSeconds(s)) => (s as u64, u64::MAX),
                    Some(pb::schedule_spec::Kind::RunAt(t)) => (0u64, t.seconds.max(0) as u64),
                    _ => (0u64, u64::MAX),
                };
                ScheduledJob {
                    id: j.job_id,
                    interval_secs,
                    fire_at,
                    callback: j.description,
                    enabled: true,
                }
            })
            .collect())
    }

    async fn memory_get(&self, key: &str) -> Result<Option<String>, HostError> {
        let mut c = self.clone();
        let resp = c
            .memory
            .read(self.req(pb::MemoryReadRequest {
                plugin: Some(ident(&self.plugin_id)),
                // The core allows exactly one memory namespace per plugin: its own id.
                namespace: self.plugin_id.clone(),
                key: key.to_string(),
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(resp.found.then(|| {
            resp.record
                .and_then(|r| r.content)
                .map(|p| String::from_utf8_lossy(&p.data).to_string())
                .unwrap_or_default()
        }))
    }

    async fn memory_set(&self, key: &str, value: &str, taint: &[&str]) -> Result<(), HostError> {
        let classes: Vec<i32> = taint.iter().filter_map(|t| data_class(t)).collect();
        if classes.len() != taint.len() {
            return Err(HostError::Refused(
                "taint class outside the proto DataClass set".into(),
            ));
        }
        let mut c = self.clone();
        c.memory
            .write(self.req(pb::MemoryWriteRequest {
                plugin: Some(ident(&self.plugin_id)),
                // The core allows exactly one memory namespace per plugin: its own id.
                namespace: self.plugin_id.clone(),
                key: key.to_string(),
                content: Some(payload(value.as_bytes(), "text/plain")),
                data_classes: classes,
            }))
            .await
            .map_err(tonic_err)?;
        Ok(())
    }

    async fn auth_token(
        &self,
        provider: &str,
        scopes: &[String],
        ttl_secs: Option<u64>,
    ) -> Result<TokenGrant, HostError> {
        let mut c = self.clone();
        let resp = c
            .auth
            .token(self.req(pb::AuthTokenRequest {
                plugin: Some(ident(&self.plugin_id)),
                provider: provider.to_string(),
                scopes: scopes.to_vec(),
                ttl_seconds: ttl_secs.unwrap_or(0) as u32,
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(TokenGrant {
            token_ref: resp.token_ref,
            expires_at: resp
                .expires_at
                .map(|t| {
                    chrono::DateTime::from_timestamp(t.seconds, t.nanos as u32)
                        .unwrap_or_else(chrono::Utc::now)
                })
                .unwrap_or_else(chrono::Utc::now),
            scopes: resp.granted_scopes,
            token_type: resp.token_type,
        })
    }

    async fn http_request(&self, req: &HttpRequestSpec) -> Result<HttpResponseSpec, HostError> {
        let mut c = self.clone();
        let resp = c
            .http
            .request(
                self.req(pb::HttpRequest {
                    plugin: Some(ident(&self.plugin_id)),
                    url: req.url.clone(),
                    method: req.method.clone(),
                    headers: req.headers.clone().into_iter().collect(),
                    body: req
                        .body
                        .as_ref()
                        .map(|b| payload(b, "application/octet-stream")),
                    timeout_ms: req.timeout_ms.unwrap_or(0),
                    return_body: true,
                }),
            )
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(HttpResponseSpec {
            status: resp.status as u16,
            headers: resp.headers.into_iter().collect(),
            body: resp.body.map(|p| p.data).unwrap_or_default(),
            blocked_redirects: resp.blocked_redirects,
        })
    }

    async fn audit(&self, action: &str, detail: &str) -> Result<(), HostError> {
        let mut c = self.clone();
        c.audit
            .append(self.req(pb::AuditAppendRequest {
                entry: Some(pb::AuditEntry {
                    plugin: Some(ident(&self.plugin_id)),
                    kind: action.to_string(),
                    subject: detail.chars().take(200).collect(),
                    outcome: "ok".to_string(),
                    payload_sha512: String::new(),
                    taint: None,
                    metadata_json: String::new(),
                }),
            }))
            .await
            .map_err(tonic_err)?;
        Ok(())
    }

    /// `comms.publish.post` step 1 — open the hash-bound approval ask.
    /// The returned id is single-use proof for `comms_publish_permit`.
    async fn comms_publish_request(
        &self,
        target: &str,
        body_sha256: &str,
        summary: &str,
    ) -> Result<String, HostError> {
        let mut c = self.clone();
        let resp = c
            .conversations
            .request_publish(self.req(pb::PublishRequestRequest {
                plugin: Some(ident(&self.plugin_id)),
                target: target.to_string(),
                body_sha256: body_sha256.to_lowercase(),
                summary: summary.to_string(),
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(resp.approval_id)
    }

    /// `comms.publish.post` step 2 — true only while the approval is
    /// approved, unexpired and bound to this exact body hash (§9).
    async fn comms_publish_permit(
        &self,
        approval_id: &str,
        body_sha256: &str,
    ) -> Result<bool, HostError> {
        let mut c = self.clone();
        let resp = c
            .conversations
            .publish_permit(self.req(pb::PublishPermitRequest {
                plugin: Some(ident(&self.plugin_id)),
                approval_id: approval_id.to_string(),
                body_sha256: body_sha256.to_lowercase(),
            }))
            .await
            .map_err(tonic_err)?
            .into_inner();
        Ok(resp.permitted)
    }
}

#[cfg(test)]
mod data_class_tests {
    use super::*;

    #[test]
    fn every_class_a_manifest_may_declare_maps_to_the_proto_and_others_do_not() {
        for name in [
            "public",
            "plugin-private",
            "personal",
            "financial",
            "credential-adjacent",
            "unclassified",
        ] {
            assert!(data_class(name).is_some(), "{name} must be accepted");
        }
        // Six distinct values: no two names collapse onto one class.
        let values: std::collections::BTreeSet<i32> = [
            "public",
            "plugin-private",
            "personal",
            "financial",
            "credential-adjacent",
            "unclassified",
        ]
        .iter()
        .filter_map(|n| data_class(n))
        .collect();
        assert_eq!(values.len(), 6);
        for name in ["", "secret", "Public", "operational"] {
            assert!(data_class(name).is_none(), "{name:?} must be refused");
        }
    }
}

#[cfg(test)]
mod publish_rpc_tests {
    use super::*;
    use std::sync::Mutex;
    use tonic::transport::Server;
    use tonic::{Request as TRequest, Response as TResponse};

    #[derive(Clone, Default)]
    struct MockConversations {
        publish: std::sync::Arc<Mutex<Option<pb::PublishRequestRequest>>>,
        permit: std::sync::Arc<Mutex<Option<pb::PublishPermitRequest>>>,
    }

    #[async_trait]
    impl pb::conversations_server::Conversations for MockConversations {
        async fn send(
            &self,
            _r: TRequest<pb::ConversationSendRequest>,
        ) -> Result<TResponse<pb::ConversationSendResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("send"))
        }

        async fn stats(
            &self,
            _r: TRequest<pb::ConversationStatsRequest>,
        ) -> Result<TResponse<pb::ConversationStatsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("stats"))
        }

        async fn request_publish(
            &self,
            r: TRequest<pb::PublishRequestRequest>,
        ) -> Result<TResponse<pb::PublishRequestResponse>, tonic::Status> {
            *self.publish.lock().unwrap() = Some(r.into_inner());
            Ok(TResponse::new(pb::PublishRequestResponse {
                approval_id: "P-42".to_string(),
            }))
        }

        async fn publish_permit(
            &self,
            r: TRequest<pb::PublishPermitRequest>,
        ) -> Result<TResponse<pb::PublishPermitResponse>, tonic::Status> {
            *self.permit.lock().unwrap() = Some(r.into_inner());
            Ok(TResponse::new(pb::PublishPermitResponse {
                permitted: true,
            }))
        }
    }

    /// `comms.publish.post` client wiring: request carries plugin identity,
    /// target, lowercased sha256 and summary; permit carries approval id and
    /// lowercased hash. Runs the real gRPC path over a loopback socket.
    #[tokio::test]
    async fn publish_request_and_permit_round_trip() {
        let mock = MockConversations::default();
        let publish_seen = mock.publish.clone();
        let permit_seen = mock.permit.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        tokio::spawn(async move {
            Server::builder()
                .add_service(pb::conversations_server::ConversationsServer::new(mock))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let channel = Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let host = GrpcHostClient::from_channel(channel, "org.t3rnel.test");

        // Uppercase hex must be normalised to lowercase on the wire — the
        // core binds the permit to the lowercased hash.
        let hash = "A".repeat(64);
        let approval = host
            .comms_publish_request("moltbook", &hash, "post: launch update")
            .await
            .unwrap();
        assert_eq!(approval, "P-42");

        let permitted = host.comms_publish_permit(&approval, &hash).await.unwrap();
        assert!(permitted);

        let req = publish_seen.lock().unwrap().take().unwrap();
        assert_eq!(req.plugin.unwrap().id, "org.t3rnel.test");
        assert_eq!(req.target, "moltbook");
        assert_eq!(req.body_sha256, "a".repeat(64));
        assert_eq!(req.summary, "post: launch update");

        let req = permit_seen.lock().unwrap().take().unwrap();
        assert_eq!(req.plugin.unwrap().id, "org.t3rnel.test");
        assert_eq!(req.approval_id, "P-42");
        assert_eq!(req.body_sha256, "a".repeat(64));
    }
}
