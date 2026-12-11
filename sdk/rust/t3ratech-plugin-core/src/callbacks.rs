//! `PluginCallbacks` for plugins that already serve their behaviour over HTTP.
//!
//! Every connector plugin has an axum router with the same small surface:
//! `/healthz`, `/plugin/briefing`, `/plugin/status`, `/plugin/tick`, and its own
//! `/plugin/...` routes. This adapter answers the core's gRPC callbacks by
//! sending the equivalent request **into that router in-process**
//! (`tower::ServiceExt::oneshot`), so a supervised plugin and a hand-started one
//! run exactly the same handlers and there is no second implementation to keep
//! in step.
//!
//! Nothing here opens a socket: requests arrive on the inherited callbacks
//! stream and go straight to the router.

use axum::body::Body;
use axum::http::{Method, Request};
use axum::Router;
use tower::ServiceExt;

use crate::host::HostError;
use crate::pb::v1 as pb;
use crate::wire::{BriefingReport, RiskClass, StatusLevel, StatusReport, Taint};

/// Largest request or response body passed through the adapter.
const MAX_BODY: usize = 4 * 1024 * 1024;

/// gRPC envelope limit on the callbacks stream — match the core's 16 MiB so a
/// large route body or status payload is not refused at the framing layer.
const GRPC_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

pub(crate) async fn serve_router(
    router: Router,
    plugin_id: String,
    stream: tokio::net::UnixStream,
) -> Result<(), HostError> {
    let (incoming, closed) = crate::supervised::single_connection(stream);
    tonic::transport::Server::builder()
        .add_service(
            pb::plugin_callbacks_server::PluginCallbacksServer::new(RouterCallbacks {
                router,
                plugin_id,
            })
            .max_decoding_message_size(GRPC_MAX_MESSAGE_SIZE)
            .max_encoding_message_size(GRPC_MAX_MESSAGE_SIZE),
        )
        .serve_with_incoming_shutdown(incoming, closed)
        .await
        .map_err(|e| HostError::Refused(format!("callbacks stream: {e}")))
}

#[derive(Clone)]
pub struct RouterCallbacks {
    router: Router,
    plugin_id: String,
}

struct Reply {
    status: u16,
    body: Vec<u8>,
}

impl RouterCallbacks {
    pub fn new(router: Router, plugin_id: impl Into<String>) -> Self {
        RouterCallbacks {
            router,
            plugin_id: plugin_id.into(),
        }
    }

    async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<Reply, tonic::Status> {
        if body.len() > MAX_BODY {
            return Err(tonic::Status::resource_exhausted("request body too large"));
        }
        let mut builder = Request::builder().method(method).uri(path_and_query);
        for (k, v) in headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let request = builder
            .body(Body::from(body))
            .map_err(|e| tonic::Status::invalid_argument(format!("bad request: {e}")))?;
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .map_err(|e| tonic::Status::internal(format!("router: {e}")))?;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), MAX_BODY)
            .await
            .map_err(|e| tonic::Status::resource_exhausted(format!("response body: {e}")))?;
        Ok(Reply {
            status,
            body: bytes.to_vec(),
        })
    }

    async fn get(&self, path_and_query: &str) -> Result<Reply, tonic::Status> {
        self.send(Method::GET, path_and_query, &[], Vec::new())
            .await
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

fn level(l: StatusLevel) -> i32 {
    (match l {
        StatusLevel::Ok => pb::StatusLevel::Ok,
        StatusLevel::Attention => pb::StatusLevel::Attention,
        StatusLevel::Critical => pb::StatusLevel::Critical,
        StatusLevel::Unreachable => pb::StatusLevel::Unreachable,
    }) as i32
}

fn risk(r: RiskClass) -> i32 {
    use pb::RiskClass as P;
    (match r {
        RiskClass::Read => P::Read,
        RiskClass::WriteReversible => P::WriteReversible,
        RiskClass::WriteIrreversible => P::WriteIrreversible,
        RiskClass::ExternalEffect => P::ExternalEffect,
        RiskClass::Financial => P::Financial,
        RiskClass::System => P::System,
    }) as i32
}

fn taint(t: &Taint) -> pb::Taint {
    use pb::DataClass as D;
    pb::Taint {
        source: t.source.clone(),
        untrusted: t.untrusted,
        data_classes: t
            .data_classes
            .iter()
            .filter_map(|c| {
                Some(match c.as_str() {
                    "public" => D::Public,
                    "plugin-private" => D::PluginPrivate,
                    "personal" => D::Personal,
                    "financial" => D::Financial,
                    "credential-adjacent" => D::CredentialAdjacent,
                    "unclassified" => D::Unclassified,
                    _ => return None,
                } as i32)
            })
            .collect(),
        derived_from: t.derived_from.clone(),
    }
}

fn identity(id: &str, version: &str) -> pb::PluginIdentity {
    pb::PluginIdentity {
        id: id.to_string(),
        version: version.to_string(),
        manifest_version: String::new(),
        manifest_sha512: String::new(),
    }
}

pub fn briefing_to_proto(r: &BriefingReport) -> pb::BriefingReport {
    pb::BriefingReport {
        plugin: Some(identity(&r.plugin.id, &r.plugin.version)),
        level: level(r.level),
        items: r
            .items
            .iter()
            .map(|i| pb::BriefingItem {
                id: i.id.clone(),
                text: i.text.clone(),
                taint: Some(taint(&i.taint)),
                tags: i.tags.clone(),
                template_id: i.template_id.clone().unwrap_or_default(),
                template_slots: i.template_slots.clone().into_iter().collect(),
            })
            .collect(),
        actions: r
            .actions
            .iter()
            .map(|a| pb::ActionRequest {
                id: a.id.clone(),
                label: a.label.clone(),
                detail: a.detail.clone(),
                risk_class: risk(a.risk_class),
                capability: a.capability.clone(),
                approval_binding_id: a.approval_binding_id.clone(),
            })
            .collect(),
        metrics: r.metrics.clone().into_iter().collect(),
        headline: r.headline.clone(),
    }
}

pub fn status_to_proto(r: &StatusReport) -> pb::StatusReport {
    pb::StatusReport {
        plugin: Some(identity(&r.plugin.id, &r.plugin.version)),
        level: level(r.level),
        headline: r.headline.clone(),
        metrics: r.metrics.clone().into_iter().collect(),
        detail: r.detail.clone(),
    }
}

/// Parse a report body. Every plugin route answers `{"ok": true, "report": {...}}`,
/// so the report is unwrapped from that envelope. The plugin's identity is the
/// supervisor's to state, not the body's, so a report without a `plugin` field
/// is accepted and given one.
fn parse_report<T: serde::de::DeserializeOwned>(
    body: &[u8],
    plugin_id: &str,
) -> Result<T, serde_json::Error> {
    let mut value: serde_json::Value = serde_json::from_slice(body)?;
    if let Some(inner) = value.get_mut("report").map(serde_json::Value::take) {
        value = inner;
    }
    if let Some(obj) = value.as_object_mut() {
        obj.entry("plugin")
            .or_insert_with(|| serde_json::json!({ "id": plugin_id, "version": "" }));
    }
    serde_json::from_value(value)
}

/// A route the plugin does not have is reported as unsupported, not as a failure.
#[allow(clippy::result_large_err)] // tonic's Status is the error type of every handler here
fn not_found_is_unimplemented(reply: &Reply, what: &str) -> Result<(), tonic::Status> {
    match reply.status {
        200..=299 => Ok(()),
        404 | 405 => Err(tonic::Status::unimplemented(format!(
            "this plugin has no {what}"
        ))),
        other => Err(tonic::Status::internal(format!(
            "{what} returned {other}: {}",
            String::from_utf8_lossy(&reply.body)
                .chars()
                .take(300)
                .collect::<String>()
        ))),
    }
}

#[tonic::async_trait]
impl pb::plugin_callbacks_server::PluginCallbacks for RouterCallbacks {
    async fn health(
        &self,
        _: tonic::Request<pb::HealthRequest>,
    ) -> Result<tonic::Response<pb::HealthResponse>, tonic::Status> {
        let reply = self.get("/healthz").await?;
        let ok = (200..300).contains(&reply.status);
        Ok(tonic::Response::new(pb::HealthResponse {
            status: if ok { "ok" } else { "unhealthy" }.into(),
            detail: if ok {
                String::new()
            } else {
                format!("/healthz returned {}", reply.status)
            },
            active_tools: vec![],
            active_routes: vec![],
        }))
    }

    async fn handle_route(
        &self,
        request: tonic::Request<pb::RouteRequest>,
    ) -> Result<tonic::Response<pb::RouteResponse>, tonic::Status> {
        let r = request.into_inner();
        let method = Method::from_bytes(r.method.to_ascii_uppercase().as_bytes())
            .map_err(|_| tonic::Status::invalid_argument("bad method"))?;
        if !r.path.starts_with('/') {
            return Err(tonic::Status::invalid_argument("path must start with /"));
        }
        // The core's authenticated principal travels as a header the plugin may use.
        let headers: Vec<(String, String)> = r
            .headers
            .into_iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length")
            })
            .chain(std::iter::once((
                "x-t3rnel-principal".to_string(),
                r.principal,
            )))
            .collect();
        let reply = self
            .send(
                method,
                &r.path,
                &headers,
                r.body.map(|b| b.data).unwrap_or_default(),
            )
            .await?;
        Ok(tonic::Response::new(pb::RouteResponse {
            status: reply.status as u32,
            headers: Default::default(),
            body: Some(payload(&reply.body, "application/json")),
        }))
    }

    async fn schedule_tick(
        &self,
        request: tonic::Request<pb::ScheduleTickRequest>,
    ) -> Result<tonic::Response<pb::ScheduleTickResponse>, tonic::Status> {
        let r = request.into_inner();
        let body = serde_json::json!({ "job_id": r.job_id })
            .to_string()
            .into_bytes();
        let reply = self
            .send(
                Method::POST,
                "/plugin/tick",
                &[("content-type".into(), "application/json".into())],
                body,
            )
            .await?;
        let ok = (200..300).contains(&reply.status);
        Ok(tonic::Response::new(pb::ScheduleTickResponse {
            status: if ok { "ok" } else { "error" }.into(),
            error: if ok {
                String::new()
            } else {
                String::from_utf8_lossy(&reply.body)
                    .chars()
                    .take(300)
                    .collect()
            },
        }))
    }

    async fn briefing_query(
        &self,
        request: tonic::Request<pb::BriefingQueryRequest>,
    ) -> Result<tonic::Response<pb::BriefingReport>, tonic::Status> {
        let date = request.into_inner().report_date;
        if !date.is_empty() && !date.chars().all(|c| c.is_ascii_digit() || c == '-') {
            return Err(tonic::Status::invalid_argument(
                "report_date must be YYYY-MM-DD",
            ));
        }
        // No date means "today": omit the parameter rather than send an empty one.
        let path = if date.is_empty() {
            "/plugin/briefing".to_string()
        } else {
            format!("/plugin/briefing?report_date={date}")
        };
        let reply = self.get(&path).await?;
        not_found_is_unimplemented(&reply, "briefing")?;
        let report: BriefingReport = parse_report(&reply.body, &self.plugin_id).map_err(|e| {
            tonic::Status::internal(format!("briefing is not a BriefingReport: {e}"))
        })?;
        // The plugin is who the supervisor says it is, whatever the body claims.
        let mut proto = briefing_to_proto(&report);
        proto.plugin = Some(identity(&self.plugin_id, &report.plugin.version));
        Ok(tonic::Response::new(proto))
    }

    async fn status_query(
        &self,
        _: tonic::Request<pb::StatusQueryRequest>,
    ) -> Result<tonic::Response<pb::StatusReport>, tonic::Status> {
        let reply = self.get("/plugin/status").await?;
        not_found_is_unimplemented(&reply, "status")?;
        let report: StatusReport = parse_report(&reply.body, &self.plugin_id)
            .map_err(|e| tonic::Status::internal(format!("status is not a StatusReport: {e}")))?;
        let mut proto = status_to_proto(&report);
        proto.plugin = Some(identity(&self.plugin_id, &report.plugin.version));
        Ok(tonic::Response::new(proto))
    }

    async fn on_event(
        &self,
        request: tonic::Request<pb::EventDelivery>,
    ) -> Result<tonic::Response<pb::EventAck>, tonic::Status> {
        let e = request.into_inner();
        let body = serde_json::json!({
            "event_id": e.event_id,
            "topic": e.topic,
            "source_plugin": e.source_plugin,
            "payload_json": e.payload.as_ref().map(|p| String::from_utf8_lossy(&p.data).to_string()).unwrap_or_default(),
            "emitted_at": e.emitted_at.map(|t| t.seconds).unwrap_or(0),
        })
        .to_string()
        .into_bytes();
        let reply = self
            .send(
                Method::POST,
                "/plugin/event",
                &[("content-type".into(), "application/json".into())],
                body,
            )
            .await?;
        not_found_is_unimplemented(&reply, "event handler")?;
        Ok(tonic::Response::new(pb::EventAck {
            event_id: e.event_id,
        }))
    }

    async fn call_tool(
        &self,
        _: tonic::Request<pb::ToolCallRequest>,
    ) -> Result<tonic::Response<pb::ToolCallResponse>, tonic::Status> {
        // Tools are reached as mounted routes (`handle_route`); this plugin registers none of its own.
        Err(tonic::Status::unimplemented(
            "this plugin exposes routes, not tools",
        ))
    }

    async fn render_view(
        &self,
        _: tonic::Request<pb::ViewRequest>,
    ) -> Result<tonic::Response<pb::ViewResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "this plugin declares no views",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::time::Duration;

    async fn client_over(
        stream: tokio::net::UnixStream,
    ) -> pb::plugin_callbacks_client::PluginCallbacksClient<tonic::transport::Channel> {
        pb::plugin_callbacks_client::PluginCallbacksClient::new(
            crate::supervised::channel_over(stream).await.unwrap(),
        )
    }

    fn router() -> Router {
        Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route(
                "/plugin/status",
                get(|| async { axum::http::StatusCode::NOT_FOUND }),
            )
    }

    #[tokio::test]
    async fn serves_until_the_core_closes_the_stream_and_then_returns() {
        let (core, plugin) = tokio::net::UnixStream::pair().unwrap();
        let server = tokio::spawn(serve_router(router(), "org.test.x".into(), plugin));
        let mut client = client_over(core).await;
        // Several calls, with a pause: it must not stop after the first.
        for _ in 0..3 {
            let h = client
                .health(pb::HealthRequest::default())
                .await
                .unwrap()
                .into_inner();
            assert_eq!(h.status, "ok");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            !server.is_finished(),
            "the server must keep serving while the core is connected"
        );
        drop(client);
        let ended = tokio::time::timeout(Duration::from_secs(5), server).await;
        assert!(
            ended.is_ok(),
            "the server must return once the core has closed the stream"
        );
    }

    #[tokio::test]
    async fn a_route_the_plugin_lacks_is_unimplemented_not_an_error() {
        let (core, plugin) = tokio::net::UnixStream::pair().unwrap();
        tokio::spawn(serve_router(router(), "org.test.x".into(), plugin));
        let mut client = client_over(core).await;
        let status = client
            .status_query(pb::StatusQueryRequest::default())
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unimplemented, "{status}");
    }

    #[tokio::test]
    async fn a_report_in_the_standard_envelope_without_a_plugin_field_is_accepted_and_named_by_the_core(
    ) {
        let router = Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route(
                "/plugin/status",
                get(|| async { axum::Json(serde_json::json!({"ok": true, "report": {"level": "OK", "headline": "fine", "metrics": {}, "detail": ""}})) }),
            );
        let (core, plugin) = tokio::net::UnixStream::pair().unwrap();
        tokio::spawn(serve_router(router, "org.test.named".into(), plugin));
        let mut client = client_over(core).await;
        let s = client
            .status_query(pb::StatusQueryRequest::default())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(s.plugin.unwrap().id, "org.test.named");
        assert_eq!(s.headline, "fine");
    }

    #[tokio::test]
    async fn a_briefing_without_a_date_sends_no_date_parameter() {
        let router = Router::new().route(
            "/plugin/briefing",
            get(|axum::extract::RawQuery(q): axum::extract::RawQuery| async move {
                axum::Json(serde_json::json!({"ok": true, "report": {
                    "level": "OK", "headline": format!("query={q:?}"), "items": [], "actions": [], "metrics": {}
                }}))
            }),
        );
        let (core, plugin) = tokio::net::UnixStream::pair().unwrap();
        tokio::spawn(serve_router(router, "org.test.q".into(), plugin));
        let mut client = client_over(core).await;
        let none = client
            .briefing_query(pb::BriefingQueryRequest::default())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(none.headline, "query=None");
        let dated = client
            .briefing_query(pb::BriefingQueryRequest {
                report_date: "2026-11-27".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(dated.headline, "query=Some(\"report_date=2026-11-27\")");
        let bad = client
            .briefing_query(pb::BriefingQueryRequest {
                report_date: "x&y=1".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(bad.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn a_request_the_router_cannot_handle_is_rejected() {
        let (core, plugin) = tokio::net::UnixStream::pair().unwrap();
        tokio::spawn(serve_router(router(), "org.test.x".into(), plugin));
        let mut client = client_over(core).await;
        let err = client
            .handle_route(pb::RouteRequest {
                method: "GET".into(),
                path: "no-leading-slash".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
    }
}
