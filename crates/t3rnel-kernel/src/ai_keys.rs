//! Which provider an AI key belongs to, and testing one key with a real call.

use crate::kernel::T3rnelKernel;
use std::collections::HashSet;
use t3rnel_memory::llm_calls::CallerKind;
use t3rnel_router::is_key_name;
use t3rnel_runtime::drivers::pooled;
use t3rnel_runtime::key_pool::PooledKey;
use t3rnel_runtime::llm_driver::{CompletionRequest, DriverConfig, LlmError};
use t3rnel_types::message::Message;

/// A provider whose keys are pooled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyProvider {
    pub id: String,
    /// Name of its first key. The others add `_2`, `_3` and so on.
    pub base: String,
    base_url: Option<String>,
    model: Option<String>,
}

impl T3rnelKernel {
    /// Every provider that takes keys: the ones in use first, then the rest of the catalogue. Providers
    /// that share a key name appear once.
    pub fn key_providers(&self) -> Vec<KeyProvider> {
        let default = self
            .default_model_override
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| self.config.default_model.clone());
        let fallbacks = &self.config.fallback_providers;
        let mut providers = vec![(
            default.provider,
            default.api_key_env,
            default.base_url,
            Some(default.model),
        )];
        providers.extend(fallbacks.iter().map(|fallback| {
            (
                fallback.provider.clone(),
                fallback.api_key_env.clone(),
                fallback.base_url.clone(),
                Some(fallback.model.clone()),
            )
        }));
        {
            let catalog = self.model_catalog.read().unwrap_or_else(|e| e.into_inner());
            providers.extend(catalog.list_providers().iter().map(|provider| {
                let model = catalog.default_model_for_provider(&provider.id);
                let id = provider.id.clone();
                (id, provider.api_key_env.clone(), None, model)
            }));
        }
        let mut seen = HashSet::new();
        providers
            .into_iter()
            .map(|(id, base, base_url, model)| KeyProvider {
                base_url: base_url.or_else(|| self.lookup_provider_url(&id)),
                base,
                model: model.filter(|model| !model.is_empty()),
                id,
            })
            .filter(|provider| !provider.base.is_empty() && seen.insert(provider.base.clone()))
            .collect()
    }

    /// The provider that a key name belongs to, whether or not the key is set.
    pub fn key_provider(&self, name: &str) -> Option<KeyProvider> {
        let mut providers = self.key_providers().into_iter();
        providers.find(|provider| is_key_name(&provider.base, name))
    }

    /// A key that is set, by its name.
    pub fn ai_key(&self, name: &str) -> Option<(KeyProvider, PooledKey)> {
        let provider = self.key_provider(name)?;
        let mut keys = self.key_pool.keys(&provider.id, &provider.base).into_iter();
        let key = keys.find(|key| key.found.name == name)?;
        Some((provider, key))
    }

    /// Ask the provider for a few words with this key. What it shows about the key is remembered.
    pub async fn test_ai_key(
        &self,
        provider: &KeyProvider,
        key: PooledKey,
    ) -> Result<(), LlmError> {
        let Some(model) = provider.model.clone() else {
            let message = format!("no model is known for '{}'", provider.id);
            return Err(LlmError::ModelNotFound(message));
        };
        let config = DriverConfig {
            provider: provider.id.clone(),
            api_key: None,
            key_name: None,
            base_url: provider.base_url.clone(),
            skip_permissions: true,
            subprocess_timeout_secs: None,
        };
        let request = CompletionRequest {
            call: self
                .call_scope(CallerKind::Service, "key-test")
                .request(&model),
            model,
            messages: vec![Message::user("Hi")],
            tools: vec![],
            max_tokens: 16,
            temperature: 0.0,
            system: None,
            thinking: None,
            reasoning_effort: None,
        };
        pooled::test_key(&config, key, &self.key_pool, request)
            .await
            .map(|_| ())
    }
}
