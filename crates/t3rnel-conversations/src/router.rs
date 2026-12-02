//! Route matching (§4.3): declarative `[[conversations.routes]]` evaluated
//! per destination. Default deny — an envelope with no matching route only
//! reaches the dashboard.

use crate::envelope::{DataClass, Envelope, Severity};
use regex_lite::Regex;
use t3rnel_types::config::{ConvoRoute, RouteMatch};

/// Compiled route table — built once per config load.
pub struct RouteTable {
    routes: Vec<CompiledRoute>,
}

struct CompiledRoute {
    route: ConvoRoute,
    kind_re: Option<Regex>,
    min_severity: Option<Severity>,
    data_class_max: Option<DataClass>,
}

/// Translate a glob (`*`, `?`) into an anchored regex.
fn glob_to_regex(glob: &str) -> Option<Regex> {
    if !glob.contains('*') && !glob.contains('?') {
        return None; // exact match handled separately
    }
    let mut pat = String::from("^");
    for c in glob.chars() {
        match c {
            '*' => pat.push_str(".*"),
            '?' => pat.push('.'),
            c if c.is_ascii_alphanumeric() || "._-/:".contains(c) => {
                pat.push_str(&regex_lite::escape(&c.to_string()))
            }
            c => {
                pat.push_str(&regex_lite::escape(&c.to_string()));
            }
        }
    }
    pat.push('$');
    Regex::new(&pat).ok()
}

fn severity_floor(s: Option<&str>) -> Option<Severity> {
    s.and_then(Severity::parse)
}

fn class_ceiling(s: Option<&str>) -> Option<DataClass> {
    s.and_then(DataClass::parse)
}

impl RouteTable {
    pub fn new(routes: &[ConvoRoute]) -> Self {
        let compiled = routes
            .iter()
            .map(|route| CompiledRoute {
                kind_re: route.match_.kind.as_deref().and_then(glob_to_regex),
                min_severity: severity_floor(route.match_.min_severity.as_deref()),
                data_class_max: class_ceiling(route.match_.data_class_max.as_deref()),
                route: route.clone(),
            })
            .collect();
        Self { routes: compiled }
    }

    /// All routes whose match dimensions accept this envelope.
    /// Returns references in config order (first match per destination wins
    /// downstream dedupe).
    pub fn matching<'a>(&'a self, env: &Envelope) -> Vec<&'a ConvoRoute> {
        self.routes
            .iter()
            .filter(|cr| cr.matches(env))
            .map(|cr| &cr.route)
            .collect()
    }

    /// Look up a compiled route by its stable name.
    pub fn by_name(&self, name: &str) -> Option<&ConvoRoute> {
        self.routes.iter().find(|cr| cr.route.name == name).map(|cr| &cr.route)
    }

    /// True when no route matches — caller should treat as dashboard-only.
    pub fn is_default_deny(&self, env: &Envelope) -> bool {
        self.matching(env).is_empty()
    }
}

impl CompiledRoute {
    fn matches(&self, env: &Envelope) -> bool {
        let m: &RouteMatch = &self.route.match_;
        if let Some(pid) = &m.source_plugin {
            match env.source.plugin_id() {
                Some(actual) if actual == pid => {}
                _ => return false,
            }
        }
        if let Some(role) = &m.source_agent_role {
            match env.source.agent_key() {
                Some(actual) if actual == role => {}
                _ => return false,
            }
        }
        if let Some(kind_pat) = &m.kind {
            let ok = if let Some(re) = &self.kind_re {
                re.is_match(&env.kind)
            } else {
                env.kind == *kind_pat
            };
            if !ok {
                return false;
            }
        }
        if let Some(min) = self.min_severity {
            if env.severity < min {
                return false;
            }
        }
        if let Some(max) = self.data_class_max {
            if env.data_class > max {
                return false;
            }
        }
        true
    }
}

/// Destination ceiling resolution (§4.4): explicit policy ceiling wins;
/// otherwise public → `public`, private → `personal`.
pub fn destination_ceiling(
    policy: Option<&t3rnel_types::config::DestinationPolicy>,
) -> DataClass {
    use t3rnel_types::config::ChannelVisibility;
    if let Some(p) = policy {
        if let Some(c) = &p.ceiling {
            if let Some(dc) = DataClass::parse(c) {
                return dc;
            }
        }
        return match p.visibility {
            ChannelVisibility::Public => DataClass::Public,
            ChannelVisibility::Private => DataClass::Personal,
        };
    }
    // Unknown destination: assume public — safest default.
    DataClass::Public
}

/// Parse a destination string "platform:target" → (platform, target).
/// "dashboard" is a special always-local destination.
pub fn parse_destination(dest: &str) -> (&str, &str) {
    match dest.split_once(':') {
        Some((p, t)) => (p, t),
        None => ("dashboard", dest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use t3rnel_types::config::{ConvoRoute, DestinationPolicy};

    fn route(name: &str, kind: Option<&str>, dest: &str) -> ConvoRoute {
        ConvoRoute {
            name: name.into(),
            match_: RouteMatch {
                kind: kind.map(|s| s.to_string()),
                ..Default::default()
            },
            dest: dest.into(),
            format: Default::default(),
            digest_window: None,
            rate_limit: None,
            fallback: vec![],
        }
    }

    fn env(kind: &str) -> Envelope {
        let mut e = Envelope::new(crate::envelope::Source::Core, kind);
        e.data_class = DataClass::Public;
        e.severity = Severity::Info;
        e
    }

    #[test]
    fn glob_kind_matches() {
        let table = RouteTable::new(&[route("jobs", Some("job.*"), "slack:#jobs")]);
        assert_eq!(table.matching(&env("job.found")).len(), 1);
        assert_eq!(table.matching(&env("alert")).len(), 0);
    }

    #[test]
    fn severity_floor_filters() {
        let mut r = route("alerts", Some("alert"), "slack:#alerts");
        r.match_.min_severity = Some("error".into());
        let table = RouteTable::new(&[r]);
        let mut e = env("alert");
        e.severity = Severity::Warn;
        assert!(table.matching(&e).is_empty());
        e.severity = Severity::Critical;
        assert_eq!(table.matching(&e).len(), 1);
    }

    #[test]
    fn plugin_source_match() {
        let mut r = route("social", Some("post"), "slack:#social");
        r.match_.source_plugin = Some("org.t3rnel.social".into());
        let table = RouteTable::new(&[r]);
        let mut e = env("post");
        e.source = crate::envelope::Source::Plugin("org.t3rnel.social".into());
        assert_eq!(table.matching(&e).len(), 1);
        e.source = crate::envelope::Source::Plugin("org.t3rnel.other".into());
        assert!(table.matching(&e).is_empty());
    }

    #[test]
    fn ceiling_defaults() {
        assert_eq!(destination_ceiling(None), DataClass::Public);
        let priv_policy = DestinationPolicy {
            visibility: t3rnel_types::config::ChannelVisibility::Private,
            ceiling: None,
        };
        assert_eq!(destination_ceiling(Some(&priv_policy)), DataClass::Personal);
        let fin = DestinationPolicy {
            visibility: t3rnel_types::config::ChannelVisibility::Private,
            ceiling: Some("financial".into()),
        };
        assert_eq!(destination_ceiling(Some(&fin)), DataClass::Financial);
    }

    #[test]
    fn parse_dest() {
        assert_eq!(parse_destination("slack:#jobs"), ("slack", "#jobs"));
        assert_eq!(parse_destination("dashboard"), ("dashboard", "dashboard"));
    }
}
