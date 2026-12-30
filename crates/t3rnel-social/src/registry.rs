// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Provider registry: id → provider, platform → ordered candidates.
//!
//! The fabric resolves `account → route → provider` here. Route order comes
//! from `SocialConfig.routes`; providers absent from a route fall back to
//! registration order filtered by platform support.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::error::{SocialError, SocialResult};
use crate::provider::SocialProvider;
use crate::types::{SocialAccount, SocialRoute};

#[derive(Default)]
pub struct Registry {
    providers: RwLock<HashMap<String, Arc<dyn SocialProvider>>>,
    /// platform → provider ids in default preference order.
    platform_defaults: RwLock<HashMap<String, Vec<String>>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a provider. A provider may serve several platforms; each
    /// gets a default route entry appended (explicit routes override).
    pub fn register(&self, provider: Arc<dyn SocialProvider>) {
        let id = provider.identifier().to_string();
        {
            let mut defaults = self.platform_defaults.write().unwrap();
            for platform in provider.platforms() {
                defaults
                    .entry((*platform).to_string())
                    .or_default()
                    .push(id.clone());
            }
        }
        self.providers.write().unwrap().insert(id, provider);
    }

    pub fn get(&self, id: &str) -> SocialResult<Arc<dyn SocialProvider>> {
        self.providers
            .read()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| SocialError::ProviderUnavailable(format!("no provider {id}")))
    }

    /// Ordered provider candidates for an account: account pin first,
    /// explicit route order next, platform defaults last. Providers that do
    /// not declare the account's platform are filtered out.
    pub fn candidates(
        &self,
        account: &SocialAccount,
        routes: &[SocialRoute],
    ) -> Vec<Arc<dyn SocialProvider>> {
        let providers = self.providers.read().unwrap();
        let defaults = self.platform_defaults.read().unwrap();
        let mut ordered_ids: Vec<String> = Vec::new();

        if let Some(pinned) = &account.provider {
            ordered_ids.push(pinned.clone());
        }

        if let Some(route) = routes.iter().find(|r| r.platform == account.platform) {
            for id in &route.providers {
                if !ordered_ids.contains(id) {
                    ordered_ids.push(id.clone());
                }
            }
        }

        // A pinned account is bound to its provider: its credential belongs to
        // that provider, so falling through to a platform default would send
        // the credential (a Zernio key) to another provider (Buffer) and fail
        // with a misleading 401. Other providers only if the operator lists
        // them in an explicit route and the account holds a key of its own for
        // them (`credential_refs`), so one provider's secret is never sent to
        // another. Unpinned accounts use the platform default.
        if account.provider.is_none() {
            if let Some(platform_defaults) = defaults.get(&account.platform) {
                for id in platform_defaults {
                    if !ordered_ids.contains(id) {
                        ordered_ids.push(id.clone());
                    }
                }
            }
        }

        ordered_ids
            .iter()
            .filter(|id| match &account.provider {
                Some(pinned) => *id == pinned || account.credential_refs.contains_key(*id),
                None => true,
            })
            .filter_map(|id| providers.get(id).cloned())
            .filter(|p| p.platforms().contains(&account.platform.as_str()))
            .collect()
    }

    /// All registered provider ids (diagnostics).
    pub fn ids(&self) -> Vec<String> {
        self.providers.read().unwrap().keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::*;

    struct FakeProvider(&'static str, &'static [&'static str]);

    #[async_trait::async_trait]
    impl SocialProvider for FakeProvider {
        fn identifier(&self) -> &'static str {
            self.0
        }
        fn platforms(&self) -> &'static [&'static str] {
            self.1
        }
        async fn publish(
            &self,
            _: &SocialAccount,
            _: &Credential,
            _: PostContent,
        ) -> SocialResult<PublishOutcome> {
            unreachable!()
        }
    }

    fn account(platform: &str) -> SocialAccount {
        SocialAccount {
            id: "a1".into(),
            platform: platform.into(),
            provider: None,
            label: None,
            credential_ref: "K".into(),
            credential_refs: std::collections::HashMap::new(),
            credential_fields: std::collections::HashMap::new(),
            policy: None,
            disabled: false,
        }
    }

    #[test]
    fn route_order_is_respected() {
        let reg = Registry::new();
        reg.register(Arc::new(FakeProvider("alpha", &["x"])));
        reg.register(Arc::new(FakeProvider("beta", &["x"])));

        let routes = vec![SocialRoute {
            platform: "x".into(),
            providers: vec!["beta".into(), "alpha".into()],
        }];
        let candidates = reg.candidates(&account("x"), &routes);
        let ids: Vec<_> = candidates.iter().map(|p| p.identifier()).collect();
        assert_eq!(ids, vec!["beta", "alpha"]);
    }

    #[test]
    fn providers_for_other_platforms_are_excluded() {
        let reg = Registry::new();
        reg.register(Arc::new(FakeProvider("zernio", &["x", "linkedin"])));
        reg.register(Arc::new(FakeProvider("moltbook", &["moltbook"])));

        let candidates = reg.candidates(&account("moltbook"), &[]);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].identifier(), "moltbook");
    }

    #[test]
    fn pinned_provider_tried_first() {
        let reg = Registry::new();
        reg.register(Arc::new(FakeProvider("alpha", &["x"])));
        reg.register(Arc::new(FakeProvider("beta", &["x"])));

        let mut a = account("x");
        a.provider = Some("beta".into());
        let candidates = reg.candidates(&a, &[]);
        assert_eq!(candidates[0].identifier(), "beta");
    }

    #[test]
    fn a_pinned_account_never_falls_through_to_a_platform_default() {
        // Real failure: a Zernio-credentialed Facebook account fell through to
        // Buffer, which was sent the Zernio key and answered 401.
        let reg = Registry::new();
        reg.register(Arc::new(FakeProvider("zernio", &["facebook"])));
        reg.register(Arc::new(FakeProvider("buffer", &["facebook"])));
        let mut a = account("facebook");
        a.provider = Some("zernio".into());
        let ids: Vec<_> = reg.candidates(&a, &[]).iter().map(|p| p.identifier()).collect();
        assert_eq!(ids, vec!["zernio"], "the whole list, not just its first element");
    }

    #[test]
    fn a_pinned_account_still_uses_providers_the_operator_routed_explicitly() {
        let reg = Registry::new();
        reg.register(Arc::new(FakeProvider("zernio", &["facebook"])));
        reg.register(Arc::new(FakeProvider("direct", &["facebook"])));
        reg.register(Arc::new(FakeProvider("buffer", &["facebook"])));
        let mut a = account("facebook");
        a.provider = Some("zernio".into());
        let routes = vec![SocialRoute { platform: "facebook".into(), providers: vec!["direct".into()] }];
        let ids: Vec<_> = reg.candidates(&a, &routes).iter().map(|p| p.identifier()).collect();
        assert_eq!(ids, vec!["zernio"], "no key for `direct`, so the Zernio key must not go to it");

        a.credential_refs.insert("direct".into(), "DIRECT_KEY".into());
        let ids: Vec<_> = reg.candidates(&a, &routes).iter().map(|p| p.identifier()).collect();
        assert_eq!(ids, vec!["zernio", "direct"]);
    }

    #[test]
    fn an_unpinned_account_still_gets_the_platform_default() {
        let reg = Registry::new();
        reg.register(Arc::new(FakeProvider("zernio", &["facebook"])));
        let ids: Vec<_> = reg.candidates(&account("facebook"), &[]).iter().map(|p| p.identifier()).collect();
        assert_eq!(ids, vec!["zernio"]);
    }
}
