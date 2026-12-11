//! t3ratech_plugin_core — shared library for the non-Google T3rnel connector plugins
//! (`social`, `job-hunter`, `bounty-hunter`; 18 §8).
//!
//! ## What is in this crate
//!
//! - [`wire`] — serde mirrors of `plugin.proto`'s
//!   `BriefingReport`/`StatusReport`/`HttpRequestSpec`/`TokenGrant`/….
//! - [`host`] — the [`host::HostServices`] trait seam plus
//!   [`host::InProcessHost`], the file-backed transport that mirrors the core
//!   proxy's egress allowlist, auth-header injection, redirect refusal and
//!   secret-echo hygiene. It doubles as the simulated host for plugin tests.
//! - [`client`] — [`client::ApiClient`], a provider-neutral HTTP client that
//!   only ever speaks through `HostServices::http_request`. Requests are
//!   unsigned; the host injects `Authorization: Bearer` per the plugin
//!   manifest's `permissions.auth` bindings (secret *names*, never values —
//!   the plugin never holds token material).
//! - [`bearer_policy`] and friends — build the [`host::EgressPolicy`] a
//!   manifest's `network.hosts` + `permissions.auth` describe, so the dev
//!   transport enforces exactly what the manifest declares.
//! - [`grpc`], [`callbacks`], [`supervised`], [`pb`] — the gRPC contract
//!   (`t3rnel.plugin.v1`) clients and server glue.
//!
//! `comms` predates this crate and keeps its own conversation-centric
//! transport; migrating it is tracked in `plugins/PARITY.md`.

pub mod callbacks;
pub mod client;
pub mod grpc;
pub mod host;
pub mod pb;
pub mod supervised;
pub mod wire;

use host::{AuthBinding, BindingScheme, EgressPolicy};

/// Build the egress + auth policy a connector manifest declares: every
/// request must target one of `hosts` (same syntax as
/// `permissions.network.hosts`), and the host injects
/// `Authorization: Bearer <secret>` for requests matching `methods` +
/// `paths` — the `bearer` scheme of `permissions.auth`. `secret` is a vault
/// *name* (e.g. `x-user-token` or `oauth-access:<provider>`), resolved
/// host-side; it is never a value.
///
/// `allow_private` mirrors the proxy's per-rule `allow_private` and exists
/// for loopback API stand-ins in dev/tests only.
pub fn bearer_policy(
    hosts: &[&str],
    secret: &str,
    methods: &[&str],
    paths: &[&str],
    allow_private: bool,
) -> EgressPolicy {
    EgressPolicy {
        hosts: hosts.iter().map(|s| s.to_string()).collect(),
        auth: vec![AuthBinding {
            secret: secret.to_string(),
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
            methods: methods.iter().map(|s| s.to_string()).collect(),
            paths: paths.iter().map(|s| s.to_string()).collect(),
            scheme: BindingScheme::Bearer,
        }],
        allow_private,
        allow_encoded_slash: false,
    }
}

/// Multi-binding variant of [`bearer_policy`] for plugins that speak to
/// several APIs each with its own credential (e.g. one token per social
/// platform). Each `(secret, hosts, methods, paths)` triple becomes one
/// auth binding evaluated in order — same first-match rule as the core
/// proxy. Egress `hosts` is the union of every binding's hosts plus any
/// explicitly listed unauthenticated hosts.
/// One bearer binding: secret name, hosts, methods, paths.
pub type BearerBinding<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str]);

pub fn bearer_policies(
    egress_hosts: &[&str],
    bindings: &[BearerBinding<'_>],
    allow_private: bool,
) -> EgressPolicy {
    let mut hosts: Vec<String> = egress_hosts.iter().map(|s| s.to_string()).collect();
    for (_, bh, _, _) in bindings {
        for h in *bh {
            if !hosts.iter().any(|x| x == h) {
                hosts.push((*h).to_string());
            }
        }
    }
    EgressPolicy {
        hosts,
        auth: bindings
            .iter()
            .map(|(secret, bh, bm, bp)| AuthBinding {
                secret: (*secret).to_string(),
                hosts: bh.iter().map(|s| s.to_string()).collect(),
                methods: bm.iter().map(|s| s.to_string()).collect(),
                paths: bp.iter().map(|s| s.to_string()).collect(),
                scheme: BindingScheme::Bearer,
            })
            .collect(),
        allow_private,
        allow_encoded_slash: false,
    }
}

/// One mixed-scheme auth binding for [`policies`]: `scheme` selects how the
/// resolved secret is injected (`bearer` → `Authorization: Bearer`,
/// `header` → the vault value is `"Name: value"` split once, matching the
/// core proxy's `Scheme::Header`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyScheme {
    Bearer,
    Header,
}

/// General form of [`bearer_policies`] for plugins whose manifest mixes
/// schemes — e.g. a `header` binding for an API-key header
/// (`X-API-KEY`) next to `bearer` bindings for token APIs. Each
/// `(scheme, secret, hosts, methods, paths)` tuple becomes one binding
/// evaluated in order; egress `hosts` is the union of every binding's
/// hosts plus any explicitly listed unauthenticated hosts.
/// One binding: scheme, secret name, hosts, methods, paths.
pub type PolicyBinding<'a> = (
    PolicyScheme,
    &'a str,
    &'a [&'a str],
    &'a [&'a str],
    &'a [&'a str],
);

pub fn policies(
    egress_hosts: &[&str],
    bindings: &[PolicyBinding<'_>],
    allow_private: bool,
) -> EgressPolicy {
    let mut hosts: Vec<String> = egress_hosts.iter().map(|s| s.to_string()).collect();
    for (_, _, bh, _, _) in bindings {
        for h in *bh {
            if !hosts.iter().any(|x| x == h) {
                hosts.push((*h).to_string());
            }
        }
    }
    EgressPolicy {
        hosts,
        auth: bindings
            .iter()
            .map(|(scheme, secret, bh, bm, bp)| AuthBinding {
                secret: (*secret).to_string(),
                hosts: bh.iter().map(|s| s.to_string()).collect(),
                methods: bm.iter().map(|s| s.to_string()).collect(),
                paths: bp.iter().map(|s| s.to_string()).collect(),
                scheme: match scheme {
                    PolicyScheme::Bearer => BindingScheme::Bearer,
                    PolicyScheme::Header => BindingScheme::Header,
                },
            })
            .collect(),
        allow_private,
        allow_encoded_slash: false,
    }
}
