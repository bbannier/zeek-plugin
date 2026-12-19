use std::{convert::Infallible, num::TryFromIntError, str::Utf8Error};

use ipnetwork::IpNetworkError;
use thiserror::Error;

use crate::ffi;

/// Possible errors.
#[derive(PartialEq, Error, Debug)]
pub enum Error {
    #[error("value tag and contents are inconsistent")]
    InconsistentTagValue,

    #[error("mismachting type tag: expected {expected:?}, got {actual:?}")]
    MismatchingType {
        expected: ffi::TypeTag,
        actual: ffi::TypeTag,
    },

    #[error("value should be set but is not")]
    ValueUnset,

    #[error("unsupported address size {0}")]
    UnsupportedAddrSize(u8),

    #[error("transport proto {0:?} is unknown")]
    UnknownTransportProto(ffi::TransportProto),

    #[error("type tag {0:?} is unknown")]
    UnknownTypeTag(ffi::TypeTag),

    #[error("type '{0}' is unknown")]
    UnknownType(String),

    #[error("type tag {0:?} is unsupported")]
    UnsupportedTypeTag(ffi::TypeTag),

    #[error("integer does not fit expected range: {0}")]
    IntegerConversion(#[from] TryFromIntError),

    #[error("invalid time value: {0}")]
    TimeConversion(#[from] time::error::ComponentRange),

    #[error("cannot represent second offset {0} as nanoseconds")]
    UnrepresentableTimeOffsetDouble(f64),

    #[error("cannot represent nanosecond offset {0} as seconds")]
    UnrepresentableTimeOffsetNanos(i128),

    #[error("inconsistent table index size: expected {expected}, got {actual}")]
    InconsistentTableIndex { expected: usize, actual: usize },

    #[error("found unexpected definition of type '{type_}: expected {expected:?}, got {actual:?}")]
    UnexpectedTypeDefinition {
        type_: String,
        expected: ffi::TypeTag,
        actual: ffi::TypeTag,
    },

    #[error("unexpected destination type '{actual:?}', expected '{expected:?}'")]
    UnexpectedDestType {
        expected: ffi::TypeTag,
        actual: ffi::TypeTag,
    },

    #[error("insufficient type information to compute target type")]
    InsufficientTypeInformation,

    #[error("utf8 error: {0}")]
    Utf8Error(#[from] Utf8Error),

    #[error("could not determine type of argument {0} in event {1}")]
    UnknownEventArgType(usize, String),

    #[error("metadata ID {0} is unknown")]
    UnknownMetadataId(u64),

    #[error("IP network error: {0}")]
    IpNetworkError(#[from] IpNetworkError),

    #[error("index {index} out of bounds for vector of length {len}")]
    IndexOutOfBounds { index: usize, len: usize },

    #[error("opaque storage unavailable")]
    OpaqueStoragePoisoned,

    #[error("should never happen")]
    Infallible(#[from] Infallible),

    #[error("{0}")]
    CxxException(CxxError),
}

#[derive(Debug)]
pub struct CxxError(cxx::Exception);

impl PartialEq for CxxError {
    fn eq(&self, other: &Self) -> bool {
        self.0.what() == other.0.what()
    }
}

impl std::fmt::Display for CxxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<cxx::Exception> for Error {
    fn from(e: cxx::Exception) -> Self {
        Self::CxxException(CxxError(e))
    }
}
