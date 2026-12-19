//! Procedural macros and runtime support for Zeek plugin authoring.

use std::borrow::Cow;

use zeek_ffi::{
    Addr, Bytes, Duration, OffsetDateTime, Opaque, Subnet, Val, ValInterface, ZeekType,
    cxx::UniquePtr, zeek,
};

#[doc(inline)]
pub use zeek_ffi as ffi;

#[doc(inline)]
pub use zeek_macros_impl::bif;
#[doc(inline)]
pub use zeek_macros_impl::enum_;
#[doc(inline)]
pub use zeek_macros_impl::plugin;
#[doc(inline)]
pub use zeek_macros_impl::record;

/// Extracts a typed value from an FFI argument.
pub trait FromBifArg<'a>: Sized {
    fn from_bif_arg(v: &'a zeek::Val) -> Option<Self>;
}

macro_rules! impl_from_bif_arg_via_val {
    ($($ty:ty),*) => {
        $(impl FromBifArg<'_> for $ty {
            fn from_bif_arg(v: &zeek::Val) -> Option<Self> {
                Val::try_from(v).ok()?.try_into().ok()
            }
        })*
    };
}

impl_from_bif_arg_via_val!(
    u8,
    u16,
    u32,
    u64,
    i8,
    i16,
    i32,
    i64,
    f64,
    bool,
    Addr,
    Subnet,
    Duration,
    OffsetDateTime
);

impl<'a> FromBifArg<'a> for Val<'a> {
    fn from_bif_arg(v: &'a zeek::Val) -> Option<Self> {
        Val::try_from(v).ok()
    }
}

impl<'a> FromBifArg<'a> for Cow<'a, [u8]> {
    fn from_bif_arg(v: &'a zeek::Val) -> Option<Self> {
        Val::try_from(v).ok()?.try_into().ok()
    }
}

impl<T: Send + Sync + 'static> FromBifArg<'_> for Opaque<T> {
    fn from_bif_arg(v: &zeek::Val) -> Option<Self> {
        v.try_into().ok()
    }
}

macro_rules! impl_vec_from_bif_arg {
    ($($ty:ty),*) => {
        $(impl FromBifArg<'_> for Vec<$ty> {
            fn from_bif_arg(v: &zeek::Val) -> Option<Self> {
                let vec = v.as_vector_val()?;
                vec.iter()
                    .map(|z| Val::try_from(&z).ok()?.try_into().ok())
                    .collect()
            }
        })*
    };
}

impl_vec_from_bif_arg!(
    bool,
    u8,
    u16,
    u32,
    u64,
    i8,
    i16,
    i32,
    i64,
    f64,
    zeek_ffi::Addr,
    zeek_ffi::Subnet,
    zeek_ffi::Duration,
    zeek_ffi::OffsetDateTime
);

impl FromBifArg<'_> for Vec<Val<'static>> {
    fn from_bif_arg(v: &zeek::Val) -> Option<Self> {
        use zeek_ffi::IntoOwned;
        let vec = v.as_vector_val()?;
        vec.iter()
            .map(|z| Some(Val::try_from(&z).ok()?.into_owned()))
            .collect()
    }
}

/// Converts a return value into a `ValPtr` for the FFI boundary.
pub trait IntoBifResult {
    fn into_bif_result(self) -> Option<UniquePtr<zeek::ValPtr>>;
}

macro_rules! impl_into_bif_result_via_val {
    ($($ty:ty),*) => {
        $(impl IntoBifResult for $ty {
            fn into_bif_result(self) -> Option<UniquePtr<zeek::ValPtr>> {
                Val::from(self).into_valptr().ok()
            }
        })*
    };
}

impl_into_bif_result_via_val!(
    bool,
    u8,
    u16,
    u32,
    u64,
    f64,
    i8,
    i16,
    i32,
    i64,
    Addr,
    Subnet,
    Duration,
    OffsetDateTime
);

impl IntoBifResult for Bytes<'_> {
    fn into_bif_result(self) -> Option<UniquePtr<zeek::ValPtr>> {
        Val::from(self.0).into_valptr().ok()
    }
}

impl<'a> FromBifArg<'a> for Bytes<'a> {
    fn from_bif_arg(v: &'a zeek::Val) -> Option<Self> {
        let cow: Cow<'a, [u8]> = Val::try_from(v).ok()?.try_into().ok()?;
        Some(Bytes(cow))
    }
}

impl<T: Into<Val<'static>> + ZeekType> IntoBifResult for Vec<T> {
    fn into_bif_result(self) -> Option<UniquePtr<zeek::ValPtr>> {
        Val::Vec(self.into_iter().map(Into::into).collect())
            .vec_into_valptr::<T>()
            .ok()
    }
}

impl<T: Send + Sync + 'static> IntoBifResult for Opaque<T> {
    fn into_bif_result(self) -> Option<UniquePtr<zeek::ValPtr>> {
        self.into_valptr()
    }
}

/// Metadata emitted by `#[bif("name")]` for build-time code generation.
pub struct BifMeta {
    pub zeek_name: &'static str,
}

/// Metadata emitted by `#[record("name")]` for build-time code generation.
pub struct RecordMeta {
    pub zeek_name: &'static str,
}

/// Metadata emitted by `#[enum("name")]` for build-time code generation.
pub struct EnumMeta {
    pub zeek_name: &'static str,
}
