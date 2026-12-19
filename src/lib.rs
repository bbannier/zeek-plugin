//! # Rust integration for Zeek
//!
//! This crate provides tools to integrate Rust code into Zeek as a plugin.
//!
//! ## Feature flags
#![doc = document_features::document_features!()]

#[cfg(feature = "macros")]
#[doc(inline)]
pub use zeek_macros::{bif, enum_, plugin, record};

#[cfg(feature = "macros")]
#[doc(hidden)]
pub mod macros {
    pub use zeek_ffi as ffi;
    pub use zeek_macros::{BifMeta, EnumMeta, FromBifArg, IntoBifResult, RecordMeta};
}

#[doc(inline)]
pub use zeek_ffi as ffi;

#[doc(inline)]
pub use zeek_ffi::Val;
