use crate::{IntoOwned, wrap_unsafe};
use core::slice;
use cxx::UniquePtr;
use ipnetwork::IpNetwork;
use num_traits::cast::FromPrimitive;
use ordered_float::OrderedFloat;

use std::{
    borrow::Cow,
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    pin::Pin,
};

use time::{Duration, OffsetDateTime};

use crate::{Error, Result, TransportProto, ffi, types::TypeId};

/// Maps a Rust type to its corresponding Zeek base type.
pub trait ZeekType {
    fn zeek_type() -> &'static ffi::TypePtr;
}

macro_rules! impl_zeek_type {
    ($($ty:ty => $tag:ident),* $(,)?) => {
        $(impl ZeekType for $ty {
            fn zeek_type() -> &'static ffi::TypePtr {
                thread_local! {
                    static CACHE: OnceCell<&'static ffi::TypePtr> = const { OnceCell::new() };
                }
                CACHE.with(|c| *c.get_or_init(|| ffi::base_type(ffi::TypeTag::$tag)))
            }
        })*
    };
}

impl_zeek_type!(
    bool => TYPE_BOOL,
    u8 => TYPE_COUNT,
    u16 => TYPE_COUNT,
    u32 => TYPE_COUNT,
    u64 => TYPE_COUNT,
    i8 => TYPE_INT,
    i16 => TYPE_INT,
    i32 => TYPE_INT,
    i64 => TYPE_INT,
    f64 => TYPE_DOUBLE,
    Addr => TYPE_ADDR,
    Subnet => TYPE_SUBNET,
    Duration => TYPE_INTERVAL,
    OffsetDateTime => TYPE_TIME,
    Port => TYPE_PORT,
);

/// Trait so we code can work with both `ffi::Val` and `ffi::ZVal`.
pub trait ValInterface {
    fn as_bool(&self) -> bool;
    fn as_int(&self) -> i64;
    fn as_count(&self) -> u64;
    fn as_double(&self) -> f64;
    fn as_interval(&self) -> f64;
    fn as_time(&self) -> f64;
    fn as_string_val(&self) -> Option<&ffi::StringVal>;
    fn as_port_val(&self) -> Option<&ffi::PortVal>;
    fn as_addr_val(&self) -> Option<&ffi::AddrVal>;
    fn as_subnet_val(&self) -> Option<&ffi::SubNetVal>;
    fn as_vector_val(&self) -> Option<&ffi::VectorVal>;
    #[allow(clippy::missing_errors_doc)]
    fn as_enum(&self) -> Result<u64>;
    fn as_pattern_val(&self) -> Option<&ffi::PatternVal>;
    fn as_table_val(&self) -> Option<&ffi::TableVal>;
    fn as_record_val(&self) -> Option<&ffi::RecordVal>;
    fn as_list_val(&self) -> Option<&ffi::ListVal>;
    fn as_any(&self) -> Option<&ffi::Val>;
}

/// Helper trait to convert a `Val` given some tag. We use this to
/// provide blanket impls for any type implementing `ValInterface`.
pub trait ValConvert<T>: Sized {
    type Error;
    fn convert(val: T, type_: &ffi::Type) -> Result<Self>;
}

impl<'a, T: ValInterface> ValConvert<&'a T> for Val<'a> {
    type Error = Error;

    #[allow(clippy::too_many_lines)]
    fn convert(val: &'a T, type_: &ffi::Type) -> Result<Self> {
        use ffi::TypeTag;

        let tag = type_.Tag();

        Ok(match tag {
        TypeTag::TYPE_VOID => Self::None,
        TypeTag::TYPE_BOOL => Self::Bool(val.as_bool()),
        TypeTag::TYPE_INT => Self::Int(val.as_int()),
        TypeTag::TYPE_COUNT => Self::Count(val.as_count()),
        TypeTag::TYPE_DOUBLE => Self::Double(val.as_double().into()),
        TypeTag::TYPE_STRING => {
            let s = val.as_string_val().ok_or(Error::ValueUnset)?;
            let len = usize::try_from(s.Len()).map_err(Error::IntegerConversion)?;
            let xs = match len {
                0 => &[],
                _ => unsafe { slice::from_raw_parts(s.Bytes(), len) },
            };

            Self::String(xs.into())
        }
        TypeTag::TYPE_PORT => {
            let p = val.as_port_val().ok_or(Error::ValueUnset)?;
            Self::Port(Port {
                num: p.Port(),
                proto: p.PortType().try_into()?,
            })
        }
        TypeTag::TYPE_ADDR => {
            let addr = val.as_addr_val().ok_or(Error::ValueUnset)?;
            Self::Addr(Addr::new(addr.try_into()?))
        }
        TypeTag::TYPE_SUBNET => {
            let sub = val.as_subnet_val().ok_or(Error::ValueUnset)?;
            let sub = ffi::Subnet::from(sub);
            let network = IpNetwork::new(sub.prefix.try_into()?, sub.width.try_into()?)?;
            Self::Subnet(Subnet::new(network))
        }
        TypeTag::TYPE_INTERVAL => {
            let secs = val.as_interval();
            Self::Interval(Duration::seconds_f64(secs))
        }
        TypeTag::TYPE_TIME => {
            let offset_secs = val.as_time();
            let offset_ns = i128::from_f64(offset_secs * 1e9).ok_or(Error::UnrepresentableTimeOffsetDouble(offset_secs))?;
            Self::Time(OffsetDateTime::from_unix_timestamp_nanos(offset_ns)?)
        }
        TypeTag::TYPE_VECTOR => {
            let xs = val.as_vector_val().ok_or(Error::ValueUnset)?;
            Self::Vec(Vector::borrowed(xs))
        }

        TypeTag::TYPE_ENUM => {
            let type_ = type_.as_enum_type().ok_or(Error::ValueUnset)?;
            Self::Enum(TypeId::new(type_.GetName().to_string()), val.as_enum()?)
        },

        TypeTag::TYPE_PATTERN => {
            let val = val.as_pattern_val().ok_or(Error::ValueUnset)?;
            let pat = val.as_pattern() .ok_or(Error::ValueUnset)?;

            let exact = pat.pattern_text()?.into();
            let anywhere = pat.anywhere_pattern_text()?.into();

            Self::Pattern{ exact, anywhere }
        }

        TypeTag::TYPE_TABLE => {
            let tv = val.as_table_val().ok_or(Error::ValueUnset)?;
            if type_.IsSet() {
                Val::Set(ValSet::borrowed(tv))
            } else {
                Val::Table(ValTable::borrowed(tv))
            }
        }

        TypeTag::TYPE_RECORD => {
            let val = val.as_record_val().ok_or(Error::ValueUnset)?;
            Self::Record(ValRecord::borrowed(val))
        }

        TypeTag::TYPE_LIST => {
            let val = val.as_list_val().ok_or(Error::ValueUnset)?;
            Self::List(val.try_into()?)
        }

        TypeTag::TYPE_ANY => {
            let val = val.as_any().ok_or(Error::ValueUnset)?;
            val.try_into()?
        }

        TypeTag::TYPE_OPAQUE
        // TODO(bbannier): These we should be able to support in principle.
        | TypeTag::TYPE_FUNC
        | TypeTag::TYPE_FILE
        | TypeTag::TYPE_TYPE
        | TypeTag::TYPE_ERROR => Err(Error::UnsupportedTypeTag(type_.Tag()))?,

        _ => Err(Error::UnknownTypeTag(type_.Tag()))?,
    })
    }
}

mod private {
    pub trait Sealed {}

    macro_rules! impl_sealed_tuple {
        ($(($($T:ident),+)),* $(,)?) => {
            $(impl<$($T: Sealed),+> Sealed for ($($T,)+) {})*
        };
    }

    impl_sealed_tuple!((A), (A, B), (A, B, C), (A, B, C, D),);
}

/// Trait for types that can appear as Zeek vector elements, table keys, or
/// table values. Table and set keys additionally require `Ord`.
pub trait Item: private::Sealed + Sized + Clone {
    /// # Safety
    /// The `VectorVal` pointer must be valid.
    #[doc(hidden)]
    unsafe fn from_vector_at(_v: *const ffi::VectorVal, _index: u32) -> Option<Self> {
        None
    }

    #[doc(hidden)]
    fn from_ffi_val(_val: &ffi::Val) -> Option<Self> {
        None
    }

    #[doc(hidden)]
    fn to_valptr(&self, yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>>;

    #[doc(hidden)]
    fn from_list_val_at(key: &ffi::ListVal, offset: usize) -> crate::Result<Self> {
        let valptr = key.Idx(offset);
        let val = valptr.val().ok_or(Error::ValueUnset)?;
        Self::from_ffi_val(val).ok_or(Error::ValueUnset)
    }

    #[doc(hidden)]
    fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>>;

    #[doc(hidden)]
    #[must_use]
    fn arity() -> usize {
        1
    }
}

macro_rules! impl_item {
    ($($ty:ty),*) => {
        $(
            impl private::Sealed for $ty {}
            impl Item for $ty {
                unsafe fn from_vector_at(v: *const ffi::VectorVal, index: u32) -> Option<Self> {
                    let z = unsafe { (*v).at(index) };
                    convert_typed_zval(&z).try_into().ok()
                }

                fn from_ffi_val(val: &ffi::Val) -> Option<Self> {
                    Val::try_from(val).ok()?.try_into().ok()
                }

                fn to_valptr(&self, yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
                    Val::from(self.clone()).into_valptr_typed(yield_type)
                }

                fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
                    Val::from(self.clone()).into_valptr()
                }
            }
        )*
    };
}

impl_item!(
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
    OrderedFloat<f64>
);
impl_item!(Addr, Subnet, Duration, OffsetDateTime);

impl private::Sealed for Val<'_> {}
impl Item for Val<'_> {
    unsafe fn from_vector_at(v: *const ffi::VectorVal, index: u32) -> Option<Self> {
        let z = unsafe { (*v).at(index) };
        Some(convert_typed_zval(&z))
    }

    fn from_ffi_val(val: &ffi::Val) -> Option<Self> {
        let v: Val<'_> = val.try_into().ok()?;
        Some(v.into_owned())
    }

    fn to_valptr(&self, yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        self.into_valptr_typed(yield_type)
    }

    fn from_list_val_at(key: &ffi::ListVal, offset: usize) -> crate::Result<Self> {
        let valptr = key.Idx(offset);
        let val: Val<'_> = valptr.val().ok_or(Error::ValueUnset)?.try_into()?;
        Ok(val.into_owned())
    }

    fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        self.into_valptr()
    }
}

impl private::Sealed for crate::Bytes<'_> {}
impl Item for crate::Bytes<'_> {
    unsafe fn from_vector_at(v: *const ffi::VectorVal, index: u32) -> Option<Self> {
        let z = unsafe { (*v).at(index) };
        let val = convert_typed_zval(&z);
        let Val::String(s) = val else { return None };
        Some(crate::Bytes(std::borrow::Cow::Owned(s.into_owned())))
    }

    fn from_ffi_val(val: &ffi::Val) -> Option<Self> {
        let v: Val<'_> = val.try_into().ok()?;
        let Val::String(s) = v else { return None };
        Some(crate::Bytes(std::borrow::Cow::Owned(s.into_owned())))
    }

    fn to_valptr(&self, yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        Val::String(self.0.clone()).into_valptr_typed(yield_type)
    }

    fn from_list_val_at(key: &ffi::ListVal, offset: usize) -> crate::Result<Self> {
        let valptr = key.Idx(offset);
        let val: Val<'_> = valptr.val().ok_or(Error::ValueUnset)?.try_into()?;
        let Val::String(s) = val else {
            return Err(Error::ValueUnset);
        };
        Ok(crate::Bytes(std::borrow::Cow::Owned(s.into_owned())))
    }

    fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        Val::String(self.0.clone()).into_valptr()
    }
}

impl private::Sealed for () {}
impl Item for () {
    unsafe fn from_vector_at(_v: *const ffi::VectorVal, _index: u32) -> Option<Self> {
        Some(())
    }

    fn from_ffi_val(_val: &ffi::Val) -> Option<Self> {
        Some(())
    }

    fn to_valptr(&self, _yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        Ok(UniquePtr::null())
    }

    fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        Ok(UniquePtr::null())
    }
}

/// A lazy or owned vector whose elements are converted on demand.
///
/// When constructed from FFI data, elements are converted on access rather than
/// eagerly. When constructed from Rust data, it wraps an owned `Vec<T>`.
pub struct Vector<T: Item>(VectorInner<T>);

enum VectorInner<T> {
    Owned(Vec<T>),
    // SAFETY: The raw pointer must remain valid for the lifetime of the
    // containing value (either `Val<'a>` or the `FromBifArg<'a>` scope).
    // Mutable so mutation methods (`set`, `push`) can modify the underlying
    // C++ `VectorVal` through Zeek's single-threaded API.
    Borrowed {
        ptr: *mut ffi::VectorVal,
        len: usize,
    },
}

impl<T: Item> Vector<T> {
    #[doc(hidden)]
    pub fn borrowed(v: &ffi::VectorVal) -> Self {
        Self(VectorInner::Borrowed {
            ptr: std::ptr::from_ref(v).cast_mut(),
            len: v.Size() as usize,
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            VectorInner::Owned(v) => v.len(),
            VectorInner::Borrowed { len, .. } => *len,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<T> {
        match &self.0 {
            VectorInner::Owned(v) => v.get(index).cloned(),
            VectorInner::Borrowed { ptr, len } => {
                let idx = u32::try_from(index).ok()?;
                if index >= *len {
                    return None;
                }
                // SAFETY: Borrowed pointer is valid (see VectorInner invariant).
                unsafe { T::from_vector_at(*ptr, idx) }
            }
        }
    }

    /// Replace the element at `index`.
    ///
    /// # Errors
    ///
    /// Returns an error if `index` is out of bounds or the value cannot be
    /// converted to a Zeek `ValPtr`.
    pub fn set(&mut self, index: usize, value: T) -> crate::Result<()> {
        match &mut self.0 {
            VectorInner::Owned(v) => {
                let len = v.len();
                let slot = v
                    .get_mut(index)
                    .ok_or(Error::IndexOutOfBounds { index, len })?;
                *slot = value;
                Ok(())
            }
            VectorInner::Borrowed { ptr, len } => {
                if index >= *len {
                    return Err(Error::IndexOutOfBounds { index, len: *len });
                }
                let yield_type = unsafe { ffi::vec_yield_type(&**ptr) };
                let valptr = value.to_valptr(yield_type)?;
                let idx = u32::try_from(index)?;
                let pinned = unsafe { Pin::new_unchecked(&mut **ptr) };
                unsafe { ffi::vec_val_assign(pinned, idx, valptr) };
                Ok(())
            }
        }
    }

    /// Append an element.
    ///
    /// # Errors
    ///
    /// Returns an error if the value cannot be converted to a Zeek `ValPtr`.
    pub fn push(&mut self, value: T) -> crate::Result<()> {
        match &mut self.0 {
            VectorInner::Owned(v) => {
                v.push(value);
                Ok(())
            }
            VectorInner::Borrowed { ptr, len } => {
                let yield_type = unsafe { ffi::vec_yield_type(&**ptr) };
                let valptr = value.to_valptr(yield_type)?;
                let idx = u32::try_from(*len)?;
                let pinned = unsafe { Pin::new_unchecked(&mut **ptr) };
                unsafe { ffi::vec_val_assign(pinned, idx, valptr) };
                *len += 1;
                Ok(())
            }
        }
    }

    #[must_use]
    pub fn values(&self) -> VectorIter<'_, T> {
        VectorIter(self, 0)
    }
}

fn convert_typed_zval<'a>(z: &crate::TypedZVal<'a>) -> Val<'a> {
    z.value()
        .map_or(Ok(Val::None), |v| {
            let ty = z.type_().ok_or(Error::ValueUnset)?;
            <Val<'a> as ValConvert<&ffi::ZVal>>::convert(v, ty)
        })
        .unwrap_or(Val::None)
}

pub struct VectorIter<'v, T: Item>(&'v Vector<T>, usize);

impl<T: Item> Iterator for VectorIter<'_, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        let val = self.0.get(self.1)?;
        self.1 += 1;
        Some(val)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.0.len().saturating_sub(self.1);
        (remaining, Some(remaining))
    }
}

impl<T: Item> ExactSizeIterator for VectorIter<'_, T> {}

pub enum VectorIntoIter<T: Item> {
    Owned(std::vec::IntoIter<T>),
    Borrowed {
        ptr: *const ffi::VectorVal,
        index: u32,
        len: u32,
    },
}

impl<T: Item> Iterator for VectorIntoIter<T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        match self {
            Self::Owned(it) => it.next(),
            Self::Borrowed { ptr, index, len } => {
                if *index >= *len {
                    return None;
                }
                // SAFETY: Borrowed pointer is valid (same invariant as VectorInner).
                let val = unsafe { T::from_vector_at(*ptr, *index) };
                *index += 1;
                val
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = match self {
            Self::Owned(it) => it.len(),
            Self::Borrowed { index, len, .. } => (*len - *index) as usize,
        };
        (remaining, Some(remaining))
    }
}

impl<T: Item> ExactSizeIterator for VectorIntoIter<T> {}

impl<T: Item> IntoIterator for Vector<T> {
    type Item = T;
    type IntoIter = VectorIntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        match self.0 {
            VectorInner::Owned(v) => VectorIntoIter::Owned(v.into_iter()),
            VectorInner::Borrowed { ptr, len } => VectorIntoIter::Borrowed {
                ptr,
                index: 0,
                len: u32::try_from(len).expect("vector length fits u32"),
            },
        }
    }
}

impl<T: Item> From<Vec<T>> for Vector<T> {
    fn from(v: Vec<T>) -> Self {
        Self(VectorInner::Owned(v))
    }
}

impl<T: Item> FromIterator<T> for Vector<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self(VectorInner::Owned(iter.into_iter().collect()))
    }
}

impl<'a> TryFrom<Vector<Val<'a>>> for Vec<Val<'a>> {
    type Error = Error;

    fn try_from(zv: Vector<Val<'a>>) -> Result<Self> {
        Ok(zv.into_iter().collect())
    }
}

impl<T: Item> Clone for Vector<T> {
    fn clone(&self) -> Self {
        match &self.0 {
            VectorInner::Owned(v) => Self(VectorInner::Owned(v.clone())),
            VectorInner::Borrowed { ptr, len } => Self(VectorInner::Borrowed {
                ptr: *ptr,
                len: *len,
            }),
        }
    }
}

impl<T: Item + std::fmt::Debug> std::fmt::Debug for Vector<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.values()).finish()
    }
}

impl<T: Item + PartialEq> PartialEq for Vector<T> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.values().eq(other.values())
    }
}

impl<T: Item + Eq> Eq for Vector<T> {}

impl<T: Item + PartialOrd> PartialOrd for Vector<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        self.values().partial_cmp(other.values())
    }
}

impl<T: Item + Ord> Ord for Vector<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.values().cmp(other.values())
    }
}

impl<T: Item + std::hash::Hash> std::hash::Hash for Vector<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.len().hash(state);
        for val in self.values() {
            val.hash(state);
        }
    }
}

#[cfg(feature = "serde")]
impl<T: Item + serde::Serialize> serde::Serialize for Vector<T> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for elem in self.values() {
            seq.serialize_element(&elem)?;
        }
        seq.end()
    }
}

#[cfg(feature = "serde")]
impl<'de, 'a> serde::Deserialize<'de> for Vector<Val<'a>>
where
    Vec<Val<'a>>: serde::Deserialize<'de>,
{
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Vec::<Val<'a>>::deserialize(deserializer).map(Self::from)
    }
}

impl IntoOwned for Vector<Val<'_>> {
    type Owned = Vector<Val<'static>>;

    fn into_owned(self) -> Vector<Val<'static>> {
        Vector(VectorInner::Owned(
            self.into_iter().map(Val::into_owned).collect(),
        ))
    }
}

macro_rules! impl_item_tuple {
    (($($T:ident),+), $arity:expr) => {
        impl<$($T: Item + Ord),+> Item for ($($T,)+) {
            fn to_valptr(&self, _yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
                self.to_index_valptr()
            }

            fn from_list_val_at(key: &ffi::ListVal, offset: usize) -> crate::Result<Self> {
                let mut _off = offset;
                Ok(($({
                    let v = $T::from_list_val_at(key, _off)?;
                    _off += $T::arity();
                    v
                },)+))
            }

            fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
                #[allow(non_snake_case)]
                let ($($T,)+) = self;
                let mut vals = ffi::ValPtrVector::make($arity);
                $(vals.pin_mut().push($T.to_index_valptr()?);)+
                Ok(ffi::make_list_index(vals))
            }

            fn arity() -> usize {
                0 $(+ $T::arity())+
            }
        }
    };
}

impl_item_tuple!((A), 1);
impl_item_tuple!((A, B), 2);
impl_item_tuple!((A, B, C), 3);
impl_item_tuple!((A, B, C, D), 4);

impl<T: Item> private::Sealed for Vector<T> {}
impl<T: Item + ZeekType> Item for Vector<T>
where
    Val<'static>: From<T>,
{
    fn to_valptr(&self, _yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        self.to_index_valptr()
    }

    fn from_list_val_at(key: &ffi::ListVal, offset: usize) -> crate::Result<Self> {
        let valptr = key.Idx(offset);
        let val = valptr.val().ok_or(Error::ValueUnset)?;
        let vv = val.as_vector_val().ok_or(Error::ValueUnset)?;
        let elems: Vec<T> = (0..vv.Size())
            .filter_map(|i| unsafe { T::from_vector_at(vv, i) })
            .collect();
        Ok(Vector::from(elems))
    }

    fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        let vec_type = ffi::make_vector_type(T::zeek_type());
        let mut builder = ffi::ValBuilder::make(&vec_type);
        builder.pin_mut().begin_vector();
        for elem in self.values() {
            Val::from(elem).build(builder.pin_mut())?;
        }
        builder.pin_mut().end_vector();
        Ok(builder.pin_mut().finish())
    }
}

impl<K: Item + Ord, V: Item> private::Sealed for Table<K, V> {}
impl<K: Item + Ord + ZeekType, V: Item + ZeekType + Ord> Item for Table<K, V>
where
    Val<'static>: From<K> + From<V>,
{
    fn to_valptr(&self, _yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        self.to_index_valptr()
    }

    fn from_list_val_at(key: &ffi::ListVal, offset: usize) -> crate::Result<Self> {
        let valptr = key.Idx(offset);
        let val = valptr.val().ok_or(Error::ValueUnset)?;
        let tv = val.as_table_val().ok_or(Error::ValueUnset)?;
        let it = ffi::table_iter(tv);
        let mut map = BTreeMap::new();
        loop {
            let entry = it.next();
            let Some(entry) = entry.as_ref() else { break };
            let k = K::from_list_val_at(entry.key(), 0)?;
            let v = entry
                .value_ref()
                .and_then(V::from_ffi_val)
                .ok_or(Error::ValueUnset)?;
            map.insert(k, v);
        }
        Ok(Table::from(map))
    }

    fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        let mut key_types = ffi::TypePtrVector::make(1);
        key_types.pin_mut().push(ffi::to_owned_type(K::zeek_type()));
        let val_type = ffi::to_owned_type(V::zeek_type());
        let table_type = ffi::make_table_type(key_types, val_type);
        let mut builder = ffi::ValBuilder::make(&table_type);
        builder.pin_mut().begin_table();
        for (k, v) in self {
            builder.pin_mut().begin_key();
            Val::from(k).build(builder.pin_mut())?;
            builder.pin_mut().end_key();
            Val::from(v).build(builder.pin_mut())?;
        }
        builder.pin_mut().end_table();
        Ok(builder.pin_mut().finish())
    }
}

impl<K: Item + Ord> private::Sealed for Set<K> {}
impl<K: Item + Ord + ZeekType> Item for Set<K>
where
    Val<'static>: From<K>,
{
    fn to_valptr(&self, _yield_type: &ffi::TypePtr) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        self.to_index_valptr()
    }

    fn from_list_val_at(key: &ffi::ListVal, offset: usize) -> crate::Result<Self> {
        let valptr = key.Idx(offset);
        let val = valptr.val().ok_or(Error::ValueUnset)?;
        let tv = val.as_table_val().ok_or(Error::ValueUnset)?;
        let it = ffi::table_iter(tv);
        let mut set = BTreeSet::new();
        loop {
            let entry = it.next();
            let Some(entry) = entry.as_ref() else { break };
            set.insert(K::from_list_val_at(entry.key(), 0)?);
        }
        Ok(Set::from(set))
    }

    fn to_index_valptr(&self) -> crate::Result<UniquePtr<ffi::ValPtr>> {
        let mut key_types = ffi::TypePtrVector::make(1);
        key_types.pin_mut().push(ffi::to_owned_type(K::zeek_type()));
        let table_type = ffi::make_table_type(key_types, UniquePtr::null());
        let mut builder = ffi::ValBuilder::make(&table_type);
        builder.pin_mut().begin_set();
        for k in self {
            builder.pin_mut().begin_key();
            Val::from(k).build(builder.pin_mut())?;
            builder.pin_mut().end_key();
        }
        builder.pin_mut().end_set();
        Ok(builder.pin_mut().finish())
    }
}

/// A lazy or owned table mapping keys to values.
pub struct Table<K: Item + Ord, V: Item>(TableInner<K, V>);

enum TableInner<K: Item + Ord, V: Item> {
    Owned(BTreeMap<K, V>),
    Borrowed { ptr: *mut ffi::TableVal },
}

impl<K: Item + Ord, V: Item> Table<K, V> {
    #[doc(hidden)]
    pub fn borrowed(v: &ffi::TableVal) -> Self {
        Self(TableInner::Borrowed {
            ptr: std::ptr::from_ref(v).cast_mut(),
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            TableInner::Owned(m) => m.len(),
            TableInner::Borrowed { ptr } => usize::try_from(ffi::table_val_size(unsafe { &**ptr }))
                .expect("table size should be non-negative"),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn get(&self, key: &K) -> Option<V> {
        match &self.0 {
            TableInner::Owned(m) => m.get(key).cloned(),
            TableInner::Borrowed { ptr } => {
                let index = key.to_index_valptr().ok()?;
                let pinned = unsafe { Pin::new_unchecked(&mut **ptr) };
                let val_ptr = unsafe { ffi::table_val_find(pinned, &index) };
                let val = unsafe { val_ptr.as_ref()? };
                V::from_ffi_val(val)
            }
        }
    }

    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        match &self.0 {
            TableInner::Owned(m) => m.contains_key(key),
            TableInner::Borrowed { ptr } => {
                let Some(index) = key.to_index_valptr().ok() else {
                    return false;
                };
                let pinned = unsafe { Pin::new_unchecked(&mut **ptr) };
                let val_ptr = unsafe { ffi::table_val_find(pinned, &index) };
                !val_ptr.is_null()
            }
        }
    }

    /// # Errors
    ///
    /// Returns an error if key or value conversion fails.
    pub fn insert(&mut self, key: K, value: V) -> crate::Result<()> {
        match &mut self.0 {
            TableInner::Owned(m) => {
                m.insert(key, value);
                Ok(())
            }
            TableInner::Borrowed { ptr } => {
                let index = key.to_index_valptr()?;
                let yield_type = unsafe { ffi::table_yield_type(&**ptr) };
                let val = value.to_valptr(yield_type)?;
                let pinned = unsafe { Pin::new_unchecked(&mut **ptr) };
                unsafe { ffi::table_val_assign(pinned, index, val) };
                Ok(())
            }
        }
    }

    /// # Errors
    ///
    /// Returns an error if key conversion fails.
    pub fn remove(&mut self, key: &K) -> crate::Result<Option<V>> {
        match &mut self.0 {
            TableInner::Owned(m) => Ok(m.remove(key)),
            TableInner::Borrowed { ptr } => {
                let index = key.to_index_valptr()?;
                let pinned = unsafe { Pin::new_unchecked(&mut **ptr) };
                let removed = unsafe { ffi::table_val_remove(pinned, &index) };
                match removed.val() {
                    Some(val) => Ok(V::from_ffi_val(val)),
                    None => Ok(None),
                }
            }
        }
    }

    #[must_use]
    pub fn iter(&self) -> TableIter<'_, K, V> {
        TableIter(match &self.0 {
            TableInner::Owned(m) => TableIterInner::Owned(m.iter()),
            TableInner::Borrowed { ptr } => {
                let it = ffi::table_iter(unsafe { &**ptr });
                TableIterInner::Borrowed(it)
            }
        })
    }
}

pub struct TableIter<'t, K: Item + Ord, V: Item>(TableIterInner<'t, K, V>);

enum TableIterInner<'t, K: Item + Ord, V: Item> {
    Owned(std::collections::btree_map::Iter<'t, K, V>),
    Borrowed(UniquePtr<ffi::TableIterator<'t>>),
}

impl<K: Item + Ord, V: Item> Iterator for TableIter<'_, K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<(K, V)> {
        match &mut self.0 {
            TableIterInner::Owned(it) => {
                let (k, v) = it.next()?;
                Some((k.clone(), v.clone()))
            }
            TableIterInner::Borrowed(it) => {
                let entry = it.next();
                let entry = entry.as_ref()?;
                let key = K::from_list_val_at(entry.key(), 0).ok()?;
                let val = entry.value_ref().and_then(V::from_ffi_val)?;
                Some((key, val))
            }
        }
    }
}

impl<K: Item + Ord, V: Item> From<BTreeMap<K, V>> for Table<K, V> {
    fn from(m: BTreeMap<K, V>) -> Self {
        Self(TableInner::Owned(m))
    }
}

impl<K: Item + Ord, V: Item> FromIterator<(K, V)> for Table<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self(TableInner::Owned(iter.into_iter().collect()))
    }
}

impl<'a, K: Item + Ord, V: Item> IntoIterator for &'a Table<K, V> {
    type Item = (K, V);
    type IntoIter = TableIter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K: Item + Ord, V: Item> Clone for Table<K, V> {
    fn clone(&self) -> Self {
        match &self.0 {
            TableInner::Owned(m) => Self(TableInner::Owned(m.clone())),
            TableInner::Borrowed { ptr } => Self(TableInner::Borrowed { ptr: *ptr }),
        }
    }
}

impl<K: Item + Ord + std::fmt::Debug, V: Item + std::fmt::Debug> std::fmt::Debug for Table<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: Item + Ord + PartialEq, V: Item + PartialEq> PartialEq for Table<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl<K: Item + Ord + Eq, V: Item + Eq> Eq for Table<K, V> {}

impl<K: Item + Ord + PartialOrd, V: Item + PartialOrd> PartialOrd for Table<K, V> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        self.iter().partial_cmp(other.iter())
    }
}

impl<K: Item + Ord + Ord, V: Item + Ord> Ord for Table<K, V> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.iter().cmp(other.iter())
    }
}

impl<K: Item + Ord + std::hash::Hash, V: Item + std::hash::Hash> std::hash::Hash for Table<K, V> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.len().hash(state);
        for (k, v) in self {
            k.hash(state);
            v.hash(state);
        }
    }
}

#[cfg(feature = "serde")]
impl<K: Item + Ord + serde::Serialize, V: Item + serde::Serialize> serde::Serialize
    for Table<K, V>
{
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for entry in self {
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }
}

/// A lazy or owned set of keys.
pub struct Set<K: Item + Ord>(Table<K, ()>);

impl<K: Item + Ord> Set<K> {
    #[doc(hidden)]
    pub fn borrowed(v: &ffi::TableVal) -> Self {
        Self(Table::borrowed(v))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn contains(&self, key: &K) -> bool {
        self.0.contains_key(key)
    }

    /// # Errors
    ///
    /// Returns an error if key conversion fails.
    pub fn insert(&mut self, key: K) -> crate::Result<()> {
        self.0.insert(key, ())
    }

    /// # Errors
    ///
    /// Returns an error if key conversion fails.
    pub fn remove(&mut self, key: &K) -> crate::Result<bool> {
        Ok(self.0.remove(key)?.is_some())
    }

    #[must_use]
    pub fn iter(&self) -> SetIter<'_, K> {
        SetIter(match &self.0.0 {
            TableInner::Owned(m) => SetIterInner::Owned(m.iter()),
            TableInner::Borrowed { ptr } => {
                SetIterInner::Borrowed(ffi::table_iter(unsafe { &**ptr }))
            }
        })
    }
}

pub struct SetIter<'s, K: Item + Ord>(SetIterInner<'s, K>);

enum SetIterInner<'s, K: Item + Ord> {
    Owned(std::collections::btree_map::Iter<'s, K, ()>),
    Borrowed(UniquePtr<ffi::TableIterator<'s>>),
}

impl<K: Item + Ord> Iterator for SetIter<'_, K> {
    type Item = K;

    fn next(&mut self) -> Option<K> {
        match &mut self.0 {
            SetIterInner::Owned(it) => it.next().map(|(k, ())| k.clone()),
            SetIterInner::Borrowed(it) => {
                let entry = it.next();
                let entry = entry.as_ref()?;
                K::from_list_val_at(entry.key(), 0).ok()
            }
        }
    }
}

impl<K: Item + Ord> From<BTreeSet<K>> for Set<K> {
    fn from(s: BTreeSet<K>) -> Self {
        Self(s.into_iter().map(|k| (k, ())).collect())
    }
}

impl<K: Item + Ord> FromIterator<K> for Set<K> {
    fn from_iter<I: IntoIterator<Item = K>>(iter: I) -> Self {
        Self(iter.into_iter().map(|k| (k, ())).collect())
    }
}

impl<'a, K: Item + Ord> IntoIterator for &'a Set<K> {
    type Item = K;
    type IntoIter = SetIter<'a, K>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K: Item + Ord> Clone for Set<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<K: Item + Ord + std::fmt::Debug> std::fmt::Debug for Set<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<K: Item + Ord + PartialEq> PartialEq for Set<K> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<K: Item + Ord + Eq> Eq for Set<K> {}

impl<K: Item + Ord + PartialOrd> PartialOrd for Set<K> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: Item + Ord + Ord> Ord for Set<K> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.iter().cmp(other.iter())
    }
}

impl<K: Item + Ord + std::hash::Hash> std::hash::Hash for Set<K> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

#[cfg(feature = "serde")]
impl<K: Item + Ord + serde::Serialize> serde::Serialize for Set<K> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for key in self {
            seq.serialize_element(&key)?;
        }
        seq.end()
    }
}

/// A lazy or owned table of `Val` entries with composite keys.
///
/// When constructed from an FFI value the underlying C++ `TableVal` is
/// borrowed and entries are only materialized on iteration, making
/// construction O(1).
pub struct ValTable<'a>(ValTableInner<'a>);

enum ValTableInner<'a> {
    #[allow(clippy::mutable_key_type)]
    Owned(BTreeMap<Box<[Val<'a>]>, Val<'a>>),
    Borrowed {
        ptr: *mut ffi::TableVal,
    },
}

impl<'a> ValTable<'a> {
    #[doc(hidden)]
    pub fn borrowed(v: &ffi::TableVal) -> Self {
        Self(ValTableInner::Borrowed {
            ptr: std::ptr::from_ref(v).cast_mut(),
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            ValTableInner::Owned(m) => m.len(),
            ValTableInner::Borrowed { ptr } => {
                usize::try_from(ffi::table_val_size(unsafe { &**ptr }))
                    .expect("table size should be non-negative")
            }
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn iter(&self) -> ValTableIter<'_, 'a> {
        match &self.0 {
            ValTableInner::Owned(m) => ValTableIter(ValTableIterInner::Owned(m.iter())),
            ValTableInner::Borrowed { ptr } => {
                let it = ffi::table_iter(unsafe { &**ptr });
                ValTableIter(ValTableIterInner::Borrowed(it))
            }
        }
    }
}

impl<'t, 'a> IntoIterator for &'t ValTable<'a> {
    type Item = (Box<[Val<'a>]>, Val<'a>);
    type IntoIter = ValTableIter<'t, 'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub struct ValTableIter<'t, 'a>(ValTableIterInner<'t, 'a>);

enum ValTableIterInner<'t, 'a> {
    #[allow(clippy::mutable_key_type)]
    Owned(std::collections::btree_map::Iter<'t, Box<[Val<'a>]>, Val<'a>>),
    Borrowed(UniquePtr<ffi::TableIterator<'t>>),
}

impl<'a> Iterator for ValTableIter<'_, 'a> {
    type Item = (Box<[Val<'a>]>, Val<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            ValTableIterInner::Owned(it) => {
                let (k, v) = it.next()?;
                Some((k.clone(), v.clone()))
            }
            ValTableIterInner::Borrowed(it) => {
                let entry = it.next();
                let entry = entry.as_ref()?;
                let key: Box<[Val<'_>]> = entry.key().try_into().ok()?;
                let key = key.into_iter().map(Val::into_owned).collect();
                let val: Val<'_> = entry
                    .value_ref()
                    .map_or(Ok(Val::None), TryInto::try_into)
                    .ok()?;
                Some((key, val.into_owned()))
            }
        }
    }
}

impl<'a> From<BTreeMap<Box<[Val<'a>]>, Val<'a>>> for ValTable<'a> {
    fn from(m: BTreeMap<Box<[Val<'a>]>, Val<'a>>) -> Self {
        Self(ValTableInner::Owned(m))
    }
}

impl<'a> FromIterator<(Box<[Val<'a>]>, Val<'a>)> for ValTable<'a> {
    fn from_iter<I: IntoIterator<Item = (Box<[Val<'a>]>, Val<'a>)>>(iter: I) -> Self {
        Self(ValTableInner::Owned(iter.into_iter().collect()))
    }
}

impl Clone for ValTable<'_> {
    fn clone(&self) -> Self {
        match &self.0 {
            ValTableInner::Owned(m) => Self(ValTableInner::Owned(m.clone())),
            ValTableInner::Borrowed { ptr } => Self(ValTableInner::Borrowed { ptr: *ptr }),
        }
    }
}

impl std::fmt::Debug for ValTable<'_> {
    #[allow(clippy::mutable_key_type)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let m: BTreeMap<_, _> = self.iter().collect();
        f.debug_map().entries(m.iter()).finish()
    }
}

impl PartialEq for ValTable<'_> {
    #[allow(clippy::mutable_key_type)]
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        let a: BTreeMap<_, _> = self.iter().collect();
        let b: BTreeMap<_, _> = other.iter().collect();
        a == b
    }
}

impl Eq for ValTable<'_> {}

impl PartialOrd for ValTable<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ValTable<'_> {
    #[allow(clippy::mutable_key_type)]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let a: BTreeMap<_, _> = self.iter().collect();
        let b: BTreeMap<_, _> = other.iter().collect();
        a.cmp(&b)
    }
}

impl std::hash::Hash for ValTable<'_> {
    #[allow(clippy::mutable_key_type)]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let m: BTreeMap<_, _> = self.iter().collect();
        m.len().hash(state);
        for (k, v) in &m {
            k.hash(state);
            v.hash(state);
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ValTable<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for entry in self {
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }
}

#[cfg(feature = "serde")]
impl<'de, 'a> serde::Deserialize<'de> for ValTable<'a>
where
    Vec<(Box<[Val<'a>]>, Val<'a>)>: serde::Deserialize<'de>,
{
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Vec::<(Box<[Val<'a>]>, Val<'a>)>::deserialize(deserializer)
            .map(|v| Self(ValTableInner::Owned(v.into_iter().collect())))
    }
}

impl IntoOwned for ValTable<'_> {
    type Owned = ValTable<'static>;

    fn into_owned(self) -> Self::Owned {
        ValTable(ValTableInner::Owned(
            self.iter()
                .map(|(k, v)| {
                    let k = k.into_iter().map(Val::into_owned).collect();
                    (k, v.into_owned())
                })
                .collect(),
        ))
    }
}

/// A lazy or owned set of `Val` entries with composite keys.
///
/// Like [`ValTable`], construction from an FFI value borrows the
/// underlying C++ `TableVal` and defers materialization.
pub struct ValSet<'a>(ValSetInner<'a>);

enum ValSetInner<'a> {
    #[allow(clippy::mutable_key_type)]
    Owned(BTreeSet<Box<[Val<'a>]>>),
    Borrowed {
        ptr: *mut ffi::TableVal,
    },
}

impl<'a> ValSet<'a> {
    #[doc(hidden)]
    pub fn borrowed(v: &ffi::TableVal) -> Self {
        Self(ValSetInner::Borrowed {
            ptr: std::ptr::from_ref(v).cast_mut(),
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            ValSetInner::Owned(s) => s.len(),
            ValSetInner::Borrowed { ptr } => {
                usize::try_from(ffi::table_val_size(unsafe { &**ptr }))
                    .expect("table size should be non-negative")
            }
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn iter(&self) -> ValSetIter<'_, 'a> {
        match &self.0 {
            ValSetInner::Owned(s) => ValSetIter(ValSetIterInner::Owned(s.iter())),
            ValSetInner::Borrowed { ptr } => {
                let it = ffi::table_iter(unsafe { &**ptr });
                ValSetIter(ValSetIterInner::Borrowed(it))
            }
        }
    }
}

impl<'s, 'a> IntoIterator for &'s ValSet<'a> {
    type Item = Box<[Val<'a>]>;
    type IntoIter = ValSetIter<'s, 'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub struct ValSetIter<'s, 'a>(ValSetIterInner<'s, 'a>);

enum ValSetIterInner<'s, 'a> {
    #[allow(clippy::mutable_key_type)]
    Owned(std::collections::btree_set::Iter<'s, Box<[Val<'a>]>>),
    Borrowed(UniquePtr<ffi::TableIterator<'s>>),
}

impl<'a> Iterator for ValSetIter<'_, 'a> {
    type Item = Box<[Val<'a>]>;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            ValSetIterInner::Owned(it) => it.next().cloned(),
            ValSetIterInner::Borrowed(it) => {
                let entry = it.next();
                let entry = entry.as_ref()?;
                let key: Box<[Val<'_>]> = entry.key().try_into().ok()?;
                Some(key.into_iter().map(Val::into_owned).collect())
            }
        }
    }
}

impl<'a> From<BTreeSet<Box<[Val<'a>]>>> for ValSet<'a> {
    fn from(s: BTreeSet<Box<[Val<'a>]>>) -> Self {
        Self(ValSetInner::Owned(s))
    }
}

impl<'a> FromIterator<Box<[Val<'a>]>> for ValSet<'a> {
    fn from_iter<I: IntoIterator<Item = Box<[Val<'a>]>>>(iter: I) -> Self {
        Self(ValSetInner::Owned(iter.into_iter().collect()))
    }
}

impl Clone for ValSet<'_> {
    fn clone(&self) -> Self {
        match &self.0 {
            ValSetInner::Owned(s) => Self(ValSetInner::Owned(s.clone())),
            ValSetInner::Borrowed { ptr } => Self(ValSetInner::Borrowed { ptr: *ptr }),
        }
    }
}

impl std::fmt::Debug for ValSet<'_> {
    #[allow(clippy::mutable_key_type)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s: BTreeSet<_> = self.iter().collect();
        f.debug_set().entries(s.iter()).finish()
    }
}

impl PartialEq for ValSet<'_> {
    #[allow(clippy::mutable_key_type)]
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        let a: BTreeSet<_> = self.iter().collect();
        let b: BTreeSet<_> = other.iter().collect();
        a == b
    }
}

impl Eq for ValSet<'_> {}

impl PartialOrd for ValSet<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ValSet<'_> {
    #[allow(clippy::mutable_key_type)]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let a: BTreeSet<_> = self.iter().collect();
        let b: BTreeSet<_> = other.iter().collect();
        a.cmp(&b)
    }
}

impl std::hash::Hash for ValSet<'_> {
    #[allow(clippy::mutable_key_type)]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let s: BTreeSet<_> = self.iter().collect();
        s.len().hash(state);
        for k in &s {
            k.hash(state);
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ValSet<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for key in self {
            seq.serialize_element(&key)?;
        }
        seq.end()
    }
}

#[cfg(feature = "serde")]
impl<'de, 'a> serde::Deserialize<'de> for ValSet<'a>
where
    Vec<Box<[Val<'a>]>>: serde::Deserialize<'de>,
{
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Vec::<Box<[Val<'a>]>>::deserialize(deserializer)
            .map(|v| Self(ValSetInner::Owned(v.into_iter().collect())))
    }
}

impl IntoOwned for ValSet<'_> {
    type Owned = ValSet<'static>;

    fn into_owned(self) -> Self::Owned {
        ValSet(ValSetInner::Owned(
            self.iter()
                .map(|k| k.into_iter().map(Val::into_owned).collect())
                .collect(),
        ))
    }
}

/// A lazy or owned record of named `Val` fields.
///
/// When constructed from an FFI value the underlying C++ `RecordVal` is
/// borrowed and fields are only materialized on iteration, making
/// construction O(1).
pub struct ValRecord<'a>(ValRecordInner<'a>);

enum ValRecordInner<'a> {
    Owned(TypeId<'a>, Vec<(Cow<'a, str>, Val<'a>)>),
    Borrowed { ptr: *mut ffi::RecordVal },
}

impl<'a> ValRecord<'a> {
    #[doc(hidden)]
    pub fn borrowed(v: &ffi::RecordVal) -> Self {
        Self(ValRecordInner::Borrowed {
            ptr: std::ptr::from_ref(v).cast_mut(),
        })
    }

    #[must_use]
    pub fn new(id: TypeId<'a>, fields: Vec<(Cow<'a, str>, Val<'a>)>) -> Self {
        Self(ValRecordInner::Owned(id, fields))
    }

    #[must_use]
    pub fn name(&self) -> &str {
        match &self.0 {
            ValRecordInner::Owned(id, _) => id.name(),
            ValRecordInner::Borrowed { ptr } => unsafe { &**ptr }
                .record_type()
                .map_or("", |rt| rt.GetName().to_str().unwrap_or("")),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            ValRecordInner::Owned(_, fields) => fields.len(),
            ValRecordInner::Borrowed { ptr } => unsafe { &**ptr }
                .record_type()
                .map_or(0, |rt| usize::try_from(rt.NumFields()).unwrap_or(0)),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn iter(&self) -> ValRecordIter<'_, 'a> {
        self.fields()
    }

    #[must_use]
    pub fn fields(&self) -> ValRecordIter<'_, 'a> {
        match &self.0 {
            ValRecordInner::Owned(_, fields) => {
                ValRecordIter(ValRecordIterInner::Owned(fields.iter()))
            }
            ValRecordInner::Borrowed { ptr } => {
                let num_fields = unsafe { &**ptr }
                    .record_type()
                    .map_or(0, super::ffi::RecordType::NumFields);
                ValRecordIter(ValRecordIterInner::Borrowed {
                    ptr: *ptr,
                    index: 0,
                    num_fields,
                })
            }
        }
    }
}

impl<'r, 'a> IntoIterator for &'r ValRecord<'a> {
    type Item = (Cow<'a, str>, Val<'a>);
    type IntoIter = ValRecordIter<'r, 'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.fields()
    }
}

pub struct ValRecordIter<'r, 'a>(ValRecordIterInner<'r, 'a>);

enum ValRecordIterInner<'r, 'a> {
    Owned(std::slice::Iter<'r, (Cow<'a, str>, Val<'a>)>),
    Borrowed {
        ptr: *mut ffi::RecordVal,
        index: i32,
        num_fields: i32,
    },
}

impl<'a> Iterator for ValRecordIter<'_, 'a> {
    type Item = (Cow<'a, str>, Val<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            ValRecordIterInner::Owned(it) => {
                let (k, v) = it.next()?;
                Some((k.clone(), v.clone()))
            }
            ValRecordIterInner::Borrowed {
                ptr,
                index,
                num_fields,
            } => {
                if *index < *num_fields {
                    let i = *index;
                    *index += 1;
                    let rec = unsafe { &**ptr };
                    let rt = rec.record_type()?;
                    let name = rt.field_name(i)?.ok()?;
                    let zval = rec.get_field(i);
                    let val = convert_typed_zval(&zval);
                    Some((Cow::Owned(name.to_string()), val))
                } else {
                    None
                }
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = match &self.0 {
            ValRecordIterInner::Owned(it) => it.len(),
            ValRecordIterInner::Borrowed {
                index, num_fields, ..
            } => usize::try_from((*num_fields - *index).max(0)).unwrap_or(0),
        };
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for ValRecordIter<'_, '_> {}

impl Clone for ValRecord<'_> {
    fn clone(&self) -> Self {
        match &self.0 {
            ValRecordInner::Owned(id, fields) => {
                Self(ValRecordInner::Owned(id.clone(), fields.clone()))
            }
            ValRecordInner::Borrowed { ptr } => Self(ValRecordInner::Borrowed { ptr: *ptr }),
        }
    }
}

impl std::fmt::Debug for ValRecord<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut m = f.debug_struct(self.name());
        for (k, v) in self {
            m.field(std::str::from_utf8(k.as_bytes()).unwrap_or("?"), &v);
        }
        m.finish()
    }
}

impl PartialEq for ValRecord<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name() && self.len() == other.len() && self.fields().eq(other.fields())
    }
}

impl Eq for ValRecord<'_> {}

impl PartialOrd for ValRecord<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ValRecord<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name()
            .cmp(other.name())
            .then_with(|| self.fields().cmp(other.fields()))
    }
}

impl std::hash::Hash for ValRecord<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name().hash(state);
        self.len().hash(state);
        for (k, v) in self {
            k.hash(state);
            v.hash(state);
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ValRecord<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tup = serializer.serialize_tuple(2)?;
        tup.serialize_element(&TypeId::new(self.name()))?;
        let fields: Vec<_> = self.fields().collect();
        tup.serialize_element(&fields)?;
        tup.end()
    }
}

#[cfg(feature = "serde")]
impl<'de, 'a> serde::Deserialize<'de> for ValRecord<'a>
where
    TypeId<'a>: serde::Deserialize<'de>,
    Vec<(Cow<'a, str>, Val<'a>)>: serde::Deserialize<'de>,
{
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let (id, fields) = <(TypeId<'a>, Vec<(Cow<'a, str>, Val<'a>)>)>::deserialize(deserializer)?;
        Ok(ValRecord(ValRecordInner::Owned(id, fields)))
    }
}

impl IntoOwned for ValRecord<'_> {
    type Owned = ValRecord<'static>;

    fn into_owned(self) -> Self::Owned {
        ValRecord(ValRecordInner::Owned(
            TypeId::new(self.name().to_string()),
            self.fields()
                .map(|(k, v)| (Cow::from(k.into_owned()), v.into_owned()))
                .collect(),
        ))
    }
}

/// Rust type modelling `zeek::Val`.
#[allow(clippy::unsafe_derive_deserialize)] // unsafe is in TryFrom (FFI), unreachable from Deserialize
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialOrd, Ord, PartialEq, Eq, Hash)]
pub enum Val<'a> {
    None,
    Bool(bool),
    Count(u64),
    Int(i64),
    Double(OrderedFloat<f64>),
    Enum(TypeId<'a>, u64),
    String(Cow<'a, [u8]>),
    Port(Port),
    // Use custom type for special handling of mapped IPv6 addresses.
    Addr(Addr),
    // Use custom type since `IpNetwork` by default compares for bit equality, but
    // we want equivalence.
    Subnet(Subnet),
    Interval(Duration),
    Time(OffsetDateTime),
    Vec(Vector<Val<'a>>),
    List(Box<[Val<'a>]>),
    Set(ValSet<'a>),
    Table(ValTable<'a>),
    Pattern {
        exact: Cow<'a, str>,
        anywhere: Cow<'a, str>,
    },
    Record(ValRecord<'a>),
}

impl Val<'_> {
    /// # Errors
    ///
    /// Returns an error if populating the builder fails.
    pub fn into_valptr_typed(&self, type_: &ffi::TypePtr) -> Result<UniquePtr<ffi::ValPtr>> {
        let mut builder = ffi::ValBuilder::make(type_);
        self.build(builder.pin_mut())?;
        Ok(builder.pin_mut().finish())
    }

    /// Convert a scalar `Val` into a `ValPtr`.
    ///
    /// Only works for variants whose Zeek type can be inferred (scalars).
    /// For compound types, use [`ValBuilder`](ffi::ValBuilder) directly.
    ///
    /// # Errors
    ///
    /// Returns an error if the variant has no corresponding base type or if
    /// populating the builder fails.
    pub fn into_valptr(&self) -> Result<UniquePtr<ffi::ValPtr>> {
        let type_ = self.base_type().ok_or(Error::ValueUnset)?;
        self.into_valptr_typed(type_)
    }

    /// Convert a `Val::Vec` into a `ValPtr` using element type `T`.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is not a `Vec` or building fails.
    pub fn vec_into_valptr<T: ZeekType>(&self) -> Result<UniquePtr<ffi::ValPtr>> {
        let vec_type = ffi::make_vector_type(T::zeek_type());
        self.into_valptr_typed(&vec_type)
    }

    fn base_type(&self) -> Option<&'static ffi::TypePtr> {
        macro_rules! cached {
            ($tag:ident) => {{
                thread_local! {
                    static CACHE: OnceCell<&'static ffi::TypePtr> = const { OnceCell::new() };
                }
                CACHE.with(|c| *c.get_or_init(|| ffi::base_type(ffi::TypeTag::$tag)))
            }};
        }

        Some(match self {
            Val::Bool(_) => bool::zeek_type(),
            Val::Count(_) => u64::zeek_type(),
            Val::Int(_) => i64::zeek_type(),
            Val::Double(_) => f64::zeek_type(),
            Val::String(_) => cached!(TYPE_STRING),
            Val::Addr(_) => Addr::zeek_type(),
            Val::Subnet(_) => Subnet::zeek_type(),
            Val::Interval(_) => Duration::zeek_type(),
            Val::Time(_) => OffsetDateTime::zeek_type(),
            Val::Port(_) => cached!(TYPE_PORT),
            Val::Pattern { .. } => cached!(TYPE_PATTERN),
            Val::None
            | Val::Enum(..)
            | Val::Record(..)
            | Val::Vec(_)
            | Val::List(_)
            | Val::Set(_)
            | Val::Table(_) => return None,
        })
    }

    /// Populate a [`ValBuilder`](ffi::ValBuilder) with this value.
    ///
    /// # Errors
    ///
    /// Returns an error if the conversion of the value or any of its parts fail.
    pub fn build(&self, mut b: Pin<&mut ffi::ValBuilder>) -> Result<()> {
        match self {
            Val::None => b.push_null(),
            Val::Bool(x) => b.push_bool(*x),
            Val::Count(x) => b.push_count(*x),
            Val::Int(x) => b.push_int(*x),
            Val::Double(x) => b.push_double(**x),
            Val::String(x) => b.push_string(x),
            Val::Pattern { exact, anywhere } => b.push_pattern(exact, anywhere),
            Val::Interval(x) => b.push_interval(x.as_seconds_f64()),
            Val::Time(x) => {
                let offset_ns = x.unix_timestamp_nanos();
                let offset_ns = f64::from_i128(offset_ns)
                    .ok_or(Error::UnrepresentableTimeOffsetNanos(offset_ns))?;
                b.push_time(offset_ns / 1e9);
            }
            Val::Addr(x) => b.push_addr(&x.to_string()),
            Val::Subnet(x) => b.push_subnet(&x.network().to_string(), x.prefix()),
            Val::Port(p) => b.push_port(p.num, p.proto.into()),
            Val::Enum(id, x) => b.push_enum(id.name(), *x),
            Val::Record(rec) => {
                let entries: Vec<_> = rec.fields().collect();
                let names: Vec<&str> = entries.iter().map(|(k, _)| k.as_ref()).collect();
                b.as_mut().begin_record(rec.name(), &names);
                for (i, (_, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        b.as_mut().next_field();
                    }
                    v.build(b.as_mut())?;
                }
                b.end_record();
            }
            Val::Vec(xs) => {
                b.as_mut().begin_vector();
                for x in xs.values() {
                    x.build(b.as_mut())?;
                }
                b.end_vector();
            }
            Val::List(xs) => {
                if xs.iter().any(|x| matches!(x, Val::None)) {
                    return Err(Error::ValueUnset);
                }
                b.as_mut().begin_list();
                for x in xs {
                    x.build(b.as_mut())?;
                }
                b.end_list();
            }
            Val::Set(xs) => {
                b.as_mut().begin_set();
                for ks in xs {
                    b.as_mut().begin_key();
                    for (i, k) in ks.iter().enumerate() {
                        if i > 0 {
                            b.as_mut().next_in_key();
                        }
                        k.build(b.as_mut())?;
                    }
                    b.as_mut().end_key();
                }
                b.end_set();
            }
            Val::Table(xs) => {
                b.as_mut().begin_table();
                for (ks, v) in xs {
                    b.as_mut().begin_key();
                    for (i, k) in ks.iter().enumerate() {
                        if i > 0 {
                            b.as_mut().next_in_key();
                        }
                        k.build(b.as_mut())?;
                    }
                    b.as_mut().end_key();
                    v.build(b.as_mut())?;
                }
                b.end_table();
            }
        }
        Ok(())
    }
}

impl IntoOwned for Val<'_> {
    type Owned = Val<'static>;

    fn into_owned(self) -> Self::Owned {
        match self {
            Val::String(x) => Val::String(Cow::from(x.into_owned())),
            Val::Vec(x) => Val::Vec(x.into_owned()),
            Val::List(x) => Val::List(x.into_iter().map(Val::into_owned).collect()),
            Val::Set(x) => Val::Set(x.into_owned()),
            Val::Table(x) => Val::Table(x.into_owned()),
            Val::Pattern { exact, anywhere } => {
                let exact = Cow::from(exact.into_owned());
                let anywhere = Cow::from(anywhere.into_owned());

                Val::Pattern { exact, anywhere }
            }
            Val::Record(rec) => Val::Record(rec.into_owned()),
            Val::Enum(id, x) => Val::Enum(id.into_owned(), x),

            // For the remaining variants we can simply pass the data through.
            Val::None => Val::None,
            Val::Bool(x) => Val::Bool(x),
            Val::Count(x) => Val::Count(x),
            Val::Int(x) => Val::Int(x),
            Val::Double(x) => Val::Double(x),
            Val::Port(p) => Val::Port(p),
            Val::Addr(x) => Val::Addr(x),
            Val::Subnet(x) => Val::Subnet(x),
            Val::Interval(x) => Val::Interval(x),
            Val::Time(x) => Val::Time(x),
        }
    }
}

impl<'a> TryFrom<&'a ffi::Val> for Val<'a> {
    type Error = Error;

    fn try_from(val: &'a ffi::Val) -> Result<Self> {
        let type_ = val.GetType().val().ok_or(Error::ValueUnset)?;
        <Val<'a> as ValConvert<&ffi::Val>>::convert(val, type_)
    }
}

impl<'a> TryFrom<&'a ffi::ListVal> for Box<[Val<'a>]> {
    type Error = Error;

    fn try_from(value: &'a ffi::ListVal) -> Result<Self> {
        let len = usize::try_from(value.Length())?;
        (0..len)
            .map(|i| value.Idx(i).val().map_or(Ok(Val::None), TryInto::try_into))
            .collect()
    }
}

impl ValInterface for ffi::Val {
    wrap_unsafe!(as_string_val, AsStringVal, ffi::StringVal);
    wrap_unsafe!(as_port_val, AsPortVal, ffi::PortVal);
    wrap_unsafe!(as_addr_val, AsAddrVal, ffi::AddrVal);
    wrap_unsafe!(as_subnet_val, AsSubNetVal, ffi::SubNetVal);
    wrap_unsafe!(as_vector_val, AsVectorVal, ffi::VectorVal);
    wrap_unsafe!(as_table_val, AsTableVal, ffi::TableVal);
    wrap_unsafe!(as_pattern_val, AsPatternVal, ffi::PatternVal);
    wrap_unsafe!(as_record_val, AsRecordVal, ffi::RecordVal);
    wrap_unsafe!(as_list_val, AsListVal, ffi::ListVal);

    fn as_any(&self) -> Option<&ffi::Val> {
        Some(self)
    }

    fn as_enum(&self) -> Result<u64> {
        let val = unsafe { self.AsEnumVal().as_ref() }.ok_or(Error::ValueUnset)?;
        let val = ffi::enum_size_val(val);

        let val = val.val().ok_or(Error::ValueUnset)?;
        let type_ = val.GetType().val().ok_or(Error::ValueUnset)?;

        let expected = ffi::TypeTag::TYPE_COUNT;
        let actual = type_.Tag();
        if expected != actual {
            return Err(Error::MismatchingType { expected, actual });
        }

        Ok(val.AsCount())
    }

    fn as_bool(&self) -> bool {
        self.AsBool()
    }

    fn as_int(&self) -> i64 {
        self.AsInt()
    }

    fn as_count(&self) -> u64 {
        self.AsCount()
    }

    fn as_double(&self) -> f64 {
        self.AsDouble()
    }

    fn as_interval(&self) -> f64 {
        self.AsInterval()
    }

    fn as_time(&self) -> f64 {
        self.AsTime()
    }
}

/// A Zeek port: transport protocol plus port number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Port {
    pub num: u32,
    pub proto: TransportProto,
}

/// An [`IpAddr`] with Zeek semantics.
///
/// Zeek implicitly converts IPv6-mapped IPv4 addresses to IPv4. This type does this automatically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Addr(IpAddr);

impl Addr {
    #[must_use]
    pub fn new(addr: IpAddr) -> Self {
        let addr = match addr {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 @ IpAddr::V4(..) => v4,
        };

        Self(addr)
    }

    #[must_use]
    pub fn addr(&self) -> IpAddr {
        self.0
    }
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An `IpNetwork` with Zeek semantics.
///
/// In contrast to `IpNetwork` Zeek's subnet implicitly truncates to the network part of the
/// address. Zeek also converts IPv6-mapped IPv4 addresses in the network part to IPv4. This type
/// does this automatically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Subnet(IpNetwork);

impl Subnet {
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn new(network: IpNetwork) -> Self {
        let addr = Addr::new(network.network());
        Self(IpNetwork::new(addr.addr(), network.prefix()).expect("network should be valid"))
    }

    #[must_use]
    pub fn network(&self) -> IpAddr {
        self.0.network()
    }

    #[must_use]
    pub fn prefix(&self) -> u8 {
        self.0.prefix()
    }
}

#[cfg(feature = "proptest")]
mod proptest_tools {
    use crate::types::{SetType, TableType};
    use crate::val::{Addr, Port, Subnet, ValSet, ValTable};
    use crate::{IntoOwned, TransportProto, Val, types::Type};
    use ipnetwork::IpNetwork;
    use ipnetwork::{Ipv4Network, Ipv6Network};
    use proptest::prelude::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use time::{Duration, OffsetDateTime};

    /// Adaptor to generate arbitrary [`Val`]s of a given [`Type`].
    #[allow(clippy::too_many_lines)]
    pub fn arbitrary_val(ty: crate::types::Type<'static>) -> BoxedStrategy<Val<'static>> {
        match ty {
            Type::Bool => any::<bool>().prop_map(Val::Bool).boxed(),
            Type::Count => any::<u64>().prop_map(Val::Count).boxed(),
            Type::Int => any::<i64>().prop_map(Val::Int).boxed(),
            Type::Double => {
                // Only generate powers of 2 so we have a higher change of values roundtripping.
                (-1022..=1023i32)
                    .prop_map(|exp| Val::Double(2.0_f64.powi(exp).into()))
                    .boxed()
            }
            Type::String => prop::collection::vec(any::<u8>(), 0..16)
                .prop_map(|x| Val::String(x.into()))
                .boxed(),
            Type::Port => (any::<u16>(), any::<TransportProto>())
                .prop_map(|(num, proto)| {
                    Val::Port(Port {
                        num: num.into(),
                        proto,
                    })
                })
                .boxed(),
            Type::Addr => any::<IpAddr>()
                .prop_map(|x| Val::Addr(Addr::new(x)))
                .boxed(),
            Type::Subnet => prop_oneof![
                (any::<Ipv4Addr>(), 0..=32u8)
                    .prop_filter_map("invalid ipv4 address", |(addr, prefix)| Some(Val::Subnet(
                        Subnet::new(IpNetwork::V4(Ipv4Network::new(addr, prefix).ok()?))
                    )))
                    .boxed(),
                (any::<Ipv6Addr>(), 0..=32u8).prop_filter_map(
                    "invalid ipv6 address",
                    |(addr, prefix)| Some(Val::Subnet(Subnet::new(IpNetwork::V6(
                        Ipv6Network::new(addr, prefix).ok()?
                    ))))
                )
            ]
            .boxed(),

            Type::Interval => (-1_000_000..=1_000_000i64, any::<i32>())
                .prop_map(|(s, ns)| {
                    // Limit seconds range since Zeek interval loose precision near the edges of range.
                    Val::Interval(Duration::new(s, ns))
                })
                .boxed(),
            Type::Time => {
                (-1_000..1_000_000_000i64)
                    .prop_filter_map("invalid timestamp", |x| {
                        // Limit time range since Zeek time looses precision near edges of range.
                        Some(Val::Time(OffsetDateTime::from_unix_timestamp(x).ok()?))
                    })
                    .boxed()
            }
            // TODO(bbannier): Enforce non-zero size on type system.
            Type::Pattern => prop::collection::vec("[a-zA-Z]", 1..32)
                .prop_map(|v| v.into_iter().collect::<String>())
                .prop_map(|pat| Val::Pattern {
                    // We use the same pattern here to keep things consistent.
                    // TODO(bbannier): Constrain this on the API level.
                    exact: pat.clone().into(),
                    anywhere: pat.into(),
                })
                .boxed(),
            Type::Vec(xs) => {
                let num_elements = 0..10;
                prop::collection::vec(
                    prop_oneof![
                        arbitrary_val(*xs),
                        Just(Val::None), // Holes.
                    ],
                    num_elements,
                )
                .prop_map(|v| Val::Vec(v.into()))
                .boxed()
            }
            Type::List(xs) => {
                let num_elements = 0..10;
                match xs {
                    // list of any.
                    None => {
                        let any_val = any::<Type>()
                            .prop_flat_map(arbitrary_val)
                            .prop_filter("lists have no holes", |x| !matches!(x, Val::None));
                        prop::collection::vec(any_val, num_elements)
                            .prop_map(Vec::into_boxed_slice)
                            .prop_map(Val::List)
                            .boxed()
                    }
                    Some(ty) => prop::collection::vec(arbitrary_val(*ty), num_elements)
                        .prop_map(Vec::into_boxed_slice)
                        .prop_map(Val::List)
                        .boxed(),
                }
            }
            Type::Set(SetType(tys)) => {
                let elems = tys
                    .into_iter()
                    .map(arbitrary_val)
                    .collect::<Vec<_>>()
                    .prop_map(Vec::into_boxed_slice);
                prop::collection::btree_set(elems, 1..4)
                    .prop_map(|s| Val::Set(ValSet::from(s)))
                    .boxed()
            }
            Type::Table(TableType(key, value)) => {
                let key = key
                    .into_iter()
                    .map(arbitrary_val)
                    .collect::<Vec<_>>()
                    .prop_map(Vec::into_boxed_slice);

                let value = value.map_or(Just(Val::None).boxed(), |v| arbitrary_val(*v));

                prop::collection::btree_map(key, value, 1..4)
                    .prop_map(|m| Val::Table(ValTable::from(m)))
                    .boxed()
            }
            Type::Enum(id) => {
                let id = id.into_owned();
                (0..4u64)
                    .prop_map(move |n| Val::Enum(id.clone(), n))
                    .boxed()
            }
            Type::Record(..) => {
                // Generating records from the type requires looking up field
                // definitions which is very expensive. Skip them here.
                todo!()
            }
        }
        .boxed()
    }

    impl Arbitrary for TransportProto {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            use proptest::prelude::*;

            prop_oneof![
                Just(TransportProto::Unknown),
                Just(TransportProto::Tcp),
                Just(TransportProto::Udp),
                Just(TransportProto::Icmp),
            ]
            .boxed()
        }
    }
}

#[cfg(feature = "proptest")]
pub use proptest_tools::arbitrary_val;

macro_rules! impl_val_from {
    ($variant:path, $ty:ty, $a:lifetime) => {
        impl<$a> From<$ty> for Val<$a> {
            fn from(value: $ty) -> Self {
                $variant(value.into())
            }
        }
    };
}

macro_rules! impl_val_try_into {
    ($variant:path, $ty:ty, $a:lifetime) => {
        impl<$a> TryInto<$ty> for Val<$a> {
            type Error = Error;

            #[allow(clippy::mutable_key_type)]
            fn try_into(self) -> std::result::Result<$ty, Self::Error> {
                let $variant(x) = self else {
                    Err(Error::ValueUnset)?
                };
                let x = x.try_into()?;
                Ok(x)
            }
        }
    };
}

macro_rules! impl_val_conversions {
    ($variant:path, $ty:ty, $a:lifetime) => {
        impl_val_from!($variant, $ty, $a);
        impl_val_try_into!($variant, $ty, $a);
    };
}

impl From<()> for Val<'_> {
    fn from((): ()) -> Self {
        Val::None
    }
}

impl TryInto<()> for Val<'_> {
    type Error = Error;

    fn try_into(self) -> std::result::Result<(), Self::Error> {
        if matches!(self, Val::None) {
            Ok(())
        } else {
            Err(Error::ValueUnset)
        }
    }
}

impl_val_conversions!(Val::Bool, bool, 'a);

impl_val_conversions!(Val::Count, u8, 'a);
impl_val_conversions!(Val::Count, u16, 'a);
impl_val_conversions!(Val::Count, u32, 'a);
impl_val_conversions!(Val::Count, u64, 'a);

impl_val_conversions!(Val::Int, i8,'a);
impl_val_conversions!(Val::Int, i16,'a);
impl_val_conversions!(Val::Int, i32,'a);
impl_val_conversions!(Val::Int, i64,'a);

impl_val_conversions!(Val::Double, f64,'a);
impl_val_conversions!(Val::Double, OrderedFloat<f64>, 'a);

impl_val_conversions!(Val::String, Cow<'a, [u8]>, 'a);

impl_val_conversions!(Val::Port, Port, 'a);
impl_val_conversions!(Val::Addr, Addr, 'a);
impl_val_conversions!(Val::Subnet, Subnet, 'a);
impl_val_conversions!(Val::Interval, Duration, 'a);
impl_val_conversions!(Val::Time, OffsetDateTime,'a);
impl_val_conversions!(Val::Vec, Vec<Val<'a>>, 'a);
impl_val_conversions!(Val::Set, ValSet<'a>, 'a);
impl_val_conversions!(Val::Table, ValTable<'a>, 'a);

impl<'a> From<BTreeSet<Box<[Val<'a>]>>> for Val<'a> {
    fn from(value: BTreeSet<Box<[Val<'a>]>>) -> Self {
        Val::Set(ValSet::from(value))
    }
}

impl<'a> TryInto<BTreeSet<Box<[Val<'a>]>>> for Val<'a> {
    type Error = Error;

    #[allow(clippy::mutable_key_type)]
    fn try_into(self) -> std::result::Result<BTreeSet<Box<[Val<'a>]>>, Self::Error> {
        let Val::Set(x) = self else {
            Err(Error::ValueUnset)?
        };
        Ok(x.iter().collect())
    }
}

impl<'a> From<BTreeMap<Box<[Val<'a>]>, Val<'a>>> for Val<'a> {
    fn from(value: BTreeMap<Box<[Val<'a>]>, Val<'a>>) -> Self {
        Val::Table(ValTable::from(value))
    }
}

impl<'a> TryInto<BTreeMap<Box<[Val<'a>]>, Val<'a>>> for Val<'a> {
    type Error = Error;

    #[allow(clippy::mutable_key_type)]
    fn try_into(self) -> std::result::Result<BTreeMap<Box<[Val<'a>]>, Val<'a>>, Self::Error> {
        let Val::Table(x) = self else {
            Err(Error::ValueUnset)?
        };
        Ok(x.iter().collect())
    }
}
