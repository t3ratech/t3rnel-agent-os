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

        if let Some(platform_defaults) = defaults.get(&account.platform) {
            for id in platform_defaults {
                if !ordered_ids.contains(id) {
                    ordered_ids.push(id.clone());
                }
            }
        }

        ordered_ids
            .iter()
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
}
