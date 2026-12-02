// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Platform transports. One file per provider; a new platform is a new file
//! plus one registry line — never an edit to an existing provider.

pub mod buffer;
pub mod zernio;

pub use buffer::BufferProvider;
pub use zernio::ZernioProvider;
