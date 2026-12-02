// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Outbound request guard.
//!
//! Media paths and platform endpoints carry content the system did not author:
//! a post's media URL can arrive from an agent, an RSS feed, or an API response.
//! Fetching such a URL without checking where it points turns the publisher into
//! a proxy into the private network — cloud metadata services on
//! `169.254.169.254`, the daemon's own API on loopback, anything on the LAN.
//!
//! Ported from the parked t3rnel-social crate (private-extraction); the only
//! change is the error type. The guard resolves a URL to addresses and refuses
//! any that is not publicly routable.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use crate::error::{SocialError, SocialResult};
use url::Url;

/// Schemes permitted for outbound fetches.
const ALLOWED_SCHEMES: [&str; 2] = ["http", "https"];

/// Is this address one an outbound fetch must never reach?
pub fn is_blocked_address(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(addr: Ipv4Addr) -> bool {
    addr.is_loopback()
        || addr.is_private()
        || addr.is_link_local()
        || addr.is_broadcast()
        || addr.is_documentation()
        || addr.is_unspecified()
        || addr.octets()[0] == 0
        || (addr.octets()[0] == 100 && (addr.octets()[1] & 0xc0) == 64)
        || (addr.octets()[0] & 0xf0) == 240
        || addr.is_multicast()
}

fn is_blocked_v6(addr: Ipv6Addr) -> bool {
    if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
        return true;
    }
    let segments = addr.segments();
    if (segments[0] & 0xfe00) == 0xfc00 || (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if let Some(v4) = addr.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    false
}

/// Check a URL before fetching it. Returns the parsed URL so callers use
/// exactly what was validated.
pub fn guard_url(raw: &str) -> SocialResult<Url> {
    let url = Url::parse(raw)
        .map_err(|error| SocialError::InvalidConfig(format!("unusable URL {raw:?}: {error}")))?;

    if !ALLOWED_SCHEMES.contains(&url.scheme()) {
        return Err(SocialError::InvalidConfig(format!(
            "refusing scheme {:?}; only http and https may be fetched",
            url.scheme()
        )));
    }

    let host = url
        .host_str()
        .ok_or_else(|| SocialError::InvalidConfig(format!("URL {raw:?} has no host")))?;

    let port = url.port_or_known_default().unwrap_or(443);
    let resolved: Vec<IpAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|error| SocialError::InvalidConfig(format!("could not resolve {host:?}: {error}")))?
        .map(|socket| socket.ip())
        .collect();

    if resolved.is_empty() {
        return Err(SocialError::InvalidConfig(format!(
            "{host:?} resolved to no addresses"
        )));
    }

    // Every resolved address must be acceptable — a host answering with both a
    // public and a private address would otherwise pass on the public one and
    // be connected to on the private one.
    for addr in &resolved {
        if is_blocked_address(*addr) {
            return Err(SocialError::InvalidConfig(format!(
                "refusing to fetch {host:?}: resolves to non-public address {addr}"
            )));
        }
    }

    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_blocked() {
        assert!(is_blocked_address("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_address("::1".parse().unwrap()));
    }

    #[test]
    fn cloud_metadata_address_is_blocked() {
        assert!(is_blocked_address("169.254.169.254".parse().unwrap()));
    }

    #[test]
    fn private_ranges_are_blocked() {
        for addr in ["10.0.0.1", "172.16.5.4", "192.168.1.1"] {
            assert!(is_blocked_address(addr.parse().unwrap()), "{addr}");
        }
    }

    #[test]
    fn ipv4_mapped_loopback_is_blocked() {
        assert!(is_blocked_address("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn ipv6_unique_and_link_local_are_blocked() {
        assert!(is_blocked_address("fc00::1".parse().unwrap()));
        assert!(is_blocked_address("fe80::1".parse().unwrap()));
    }

    #[test]
    fn cgnat_range_is_blocked() {
        assert!(is_blocked_address("100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn public_addresses_are_allowed() {
        for addr in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(!is_blocked_address(addr.parse().unwrap()), "{addr}");
        }
    }

    #[test]
    fn non_web_schemes_are_refused() {
        assert!(guard_url("file:///etc/passwd").is_err());
        assert!(guard_url("ftp://example.com/x").is_err());
    }

    #[test]
    fn loopback_url_is_refused() {
        let error = guard_url("http://127.0.0.1:4200/api/agents").unwrap_err();
        assert!(error.to_string().contains("non-public"), "{error}");
    }

    #[test]
    fn metadata_url_is_refused() {
        assert!(guard_url("http://169.254.169.254/latest/meta-data/").is_err());
    }

    #[test]
    fn malformed_url_is_refused() {
        assert!(guard_url("not a url").is_err());
    }
}
