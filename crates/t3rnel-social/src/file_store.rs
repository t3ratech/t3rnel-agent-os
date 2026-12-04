// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! File-backed [`DestinationStore`]: one JSON document per record under a
//! directory, atomic writes via tmp+rename. Durable across restarts without
//! a database dependency; the kernel can swap in a SQL-backed store later
//! without callers changing.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::Mutex;

use crate::error::{SocialError, SocialResult};
use crate::queue::DestinationStore;
use crate::types::{DestinationRecord, DestinationState};

pub struct FileStore {
    dir: PathBuf,
    /// Serializes writes; records are small and publishes are rare.
    lock: Mutex<()>,
}

impl FileStore {
    pub fn new(dir: impl Into<PathBuf>) -> SocialResult<Arc<Self>> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)
            .map_err(|e| SocialError::Internal(format!("cannot create {}: {e}", dir.display())))?;
        Ok(Arc::new(Self {
            dir,
            lock: Mutex::new(()),
        }))
    }

    fn path(&self, id: &str) -> PathBuf {
        // ids are uuids today; sanitize anyway so a hostile id cannot escape.
        let safe: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.json"))
    }

    async fn write_atomic(&self, path: &Path, record: &DestinationRecord) -> SocialResult<()> {
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_vec_pretty(record)?;
        tokio::fs::write(&tmp, body).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }
}

#[async_trait]
impl DestinationStore for FileStore {
    async fn put(&self, record: &DestinationRecord) -> SocialResult<()> {
        let _guard = self.lock.lock().await;
        self.write_atomic(&self.path(&record.id), record).await
    }

    async fn get(&self, id: &str) -> SocialResult<Option<DestinationRecord>> {
        let path = self.path(id);
        match tokio::fs::read(&path).await {
            Ok(bytes) => {
                let record: DestinationRecord = serde_json::from_slice(&bytes)?;
                Ok(Some(record))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SocialError::Internal(format!("read {}: {e}", path.display()))),
        }
    }

    async fn list_by_state(&self, state: DestinationState) -> SocialResult<Vec<DestinationRecord>> {
        let mut out = Vec::new();
        let mut entries = tokio::fs::read_dir(&self.dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(bytes) = tokio::fs::read(&path).await {
                if let Ok(record) = serde_json::from_slice::<DestinationRecord>(&bytes) {
                    if record.state == state {
                        out.push(record);
                    }
                }
            }
        }
        Ok(out)
    }

    async fn list_due(&self, now: chrono::DateTime<Utc>) -> SocialResult<Vec<DestinationRecord>> {
        let mut out = Vec::new();
        let mut entries = tokio::fs::read_dir(&self.dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(bytes) = tokio::fs::read(&path).await {
                if let Ok(record) = serde_json::from_slice::<DestinationRecord>(&bytes) {
                    if matches!(
                        record.state,
                        DestinationState::Queued | DestinationState::Waiting
                    ) && record.scheduled_for.is_none_or(|t| t <= now)
                    {
                        out.push(record);
                    }
                }
            }
        }
        Ok(out)
    }

    async fn list_by_account(&self, account_id: &str) -> SocialResult<Vec<DestinationRecord>> {
        let mut out = Vec::new();
        let mut entries = tokio::fs::read_dir(&self.dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|e| SocialError::Internal(format!("read {}: {e}", path.display())))?;
            let record: DestinationRecord = serde_json::from_slice(&bytes)?;
            if record.account_id == account_id {
                out.push(record);
            }
        }
        Ok(out)
    }

    async fn delete(&self, id: &str) -> SocialResult<()> {
        let _guard = self.lock.lock().await;
        match tokio::fs::remove_file(self.path(id)).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SocialError::Internal(format!("delete destination: {e}"))),
        }
    }
}
