//! # Rust integration for Zeek
//!
//! This crate provides tools to integrate Rust code into Zeek as a plugin.
//!
//! ## Feature flags
#![doc = document_features::document_features!()]

#[cfg(feature = "macros")]
#[doc(inline)]
pub use zeek_macros::{bif, enum_, plugin, record};

#[doc(inline)]
pub use zeek_ffi as ffi;

#[doc(inline)]
pub use zeek_ffi::Val;
