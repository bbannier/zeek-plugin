#![doc = include_str!("../README.md")]
//!
//! ## Feature flags
#![doc = document_features::document_features!()]

#[cfg(feature = "macros")]
#[doc(inline)]
pub use zeek_macros::{bif, enum_, plugin, record, record_view};

#[cfg(feature = "macros")]
#[doc(hidden)]
pub mod macros {
    pub use zeek_ffi as ffi;
    pub use zeek_macros::{BifMeta, EnumMeta, FromBifArg, IntoBifResult, RecordMeta};
}

#[doc(inline)]
pub use zeek_ffi as ffi;

#[doc(inline)]
pub use zeek_ffi::{Addr, Bytes, IntoOwned, Item, Opaque, Port, Set, Subnet, Table, Val, Vector};
