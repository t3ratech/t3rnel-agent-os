// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Platform transports. One file per provider; a new platform is a new file
//! plus one registry line — never an edit to an existing provider.

pub mod buffer;
pub mod meta;
pub mod moltbook;
mod moltbook_memory;
pub mod moltbook_solver;
pub mod reddit;
pub mod typefully;
pub mod upload_post;
pub mod zernio;
mod zernio_engage;

pub use buffer::BufferProvider;
pub use meta::MetaProvider;
pub use moltbook::MoltbookProvider;
pub use reddit::RedditProvider;
pub use typefully::TypefullyProvider;
pub use upload_post::UploadPostProvider;
pub use zernio::ZernioProvider;
