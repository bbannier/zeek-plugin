#![allow(clippy::unwrap_used)]

use std::{pin::Pin, str::FromStr, sync::LazyLock};

use ctor::ctor;
use cxx::UniquePtr;
use proptest::{
    prelude::*,
    test_runner::{Config, TestRunner},
};
use zeek_ffi::{
    Bytes, Error, IntoOwned, IpNetwork, Set, Subnet, Table, Val, ValInterface, ValSet, ValTable,
    arbitrary_val,
    support::PluginWrapper,
    types::{SetType, TableType, Type},
    zeek,
    zeek::TypeTag,
};

// Zeek expects plugins to be constructed on library load time. This function accomplishes that.
#[ctor(unsafe)]
fn init() {
    static PLUGIN: LazyLock<TestPlugin> = LazyLock::new(TestPlugin::new);
    let _ = &*PLUGIN;
}

struct TestPlugin(#[allow(unused)] UniquePtr<PluginWrapper>);

impl TestPlugin {
    fn run_tests() {
        vector();
        vector_of_any();
        subnet();
        table_owned();
        table_borrowed();
        table_composite_key();
        table_bytes_key();
        set_owned();
        set_borrowed();
        check_round_trip();
    }

    fn new() -> Self {
        let mut plugin = PluginWrapper::new(env!("CARGO_PKG_NAME"), "plugin for testing");
        plugin.pin_mut().with_init_pre_execution(Self::run_tests);
        plugin.pin_mut().add_bif_item_function("::sum", sum_bif);

        Self(plugin)
    }
}

fn sum(a: u64, b: u64) -> u64 {
    a + b
}

// FIXME(bbannier): Ideally this would be generated from a macro.
fn sum_bif(_frame: Pin<&mut zeek::detail::Frame>, args: &zeek::Args) -> UniquePtr<zeek::ValPtr> {
    assert_eq!(args.size(), 2, "unexpected number of arguments");

    let Some(a) = args.at(0).val().and_then(|x| Val::try_from(x).ok()) else {
        return UniquePtr::null();
    };
    let Ok(a) = a.try_into() else {
        return UniquePtr::null();
    };

    let Some(b) = args.at(1).val().and_then(|x| Val::try_from(x).ok()) else {
        return UniquePtr::null();
    };
    let Ok(b) = b.try_into() else {
        return UniquePtr::null();
    };

    let ty = zeek::base_type(zeek::TypeTag::TYPE_COUNT);
    let mut builder = zeek_ffi::support::ValBuilder::make(ty);
    if Val::from(sum(a, b)).build(builder.pin_mut()).is_err() {
        return UniquePtr::null();
    }
    builder.pin_mut().finish()
}

fn build_table_val(keys: &[u64], values: &[u64]) -> UniquePtr<zeek_ffi::zeek::ValPtr> {
    let ty: UniquePtr<_> = TableType(vec![Type::Count], Some(Box::new(Type::Count)))
        .try_into()
        .unwrap();
    let entries = keys
        .iter()
        .zip(values)
        .map(|(k, v)| (Box::new([Val::Count(*k)]) as Box<[Val<'_>]>, Val::Count(*v)));
    let val = Val::Table(ValTable::from_iter(entries));
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    builder.pin_mut().finish()
}

fn build_set_val(keys: &[u64]) -> UniquePtr<zeek_ffi::zeek::ValPtr> {
    let ty: UniquePtr<_> = SetType(vec![Type::Count]).try_into().unwrap();
    let entries = keys
        .iter()
        .map(|k| Box::new([Val::Count(*k)]) as Box<[Val<'_>]>);
    let val = Val::Set(ValSet::from_iter(entries));
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    builder.pin_mut().finish()
}

fn table_owned() {
    let mut t: Table<u64, u64> = [(1, 10), (2, 20), (3, 30)].into_iter().collect();
    assert_eq!(t.len(), 3);
    assert!(!t.is_empty());
    assert_eq!(t.get(&1), Some(10));
    assert_eq!(t.get(&99), None);
    assert!(t.contains_key(&2));
    assert!(!t.contains_key(&99));

    t.insert(4, 40).unwrap();
    assert_eq!(t.get(&4), Some(40));
    assert_eq!(t.len(), 4);

    t.insert(1, 100).unwrap();
    assert_eq!(t.get(&1), Some(100));
    assert_eq!(t.len(), 4);

    let removed = t.remove(&2).unwrap();
    assert_eq!(removed, Some(20));
    assert!(!t.contains_key(&2));
    assert_eq!(t.len(), 3);

    let removed = t.remove(&99).unwrap();
    assert_eq!(removed, None);

    let items: Vec<_> = t.iter().collect();
    assert_eq!(items.len(), 3);

    let t2 = t.clone();
    assert_eq!(t, t2);
}

fn table_borrowed() {
    let valptr = build_table_val(&[1, 2, 3], &[10, 20, 30]);
    let val = valptr.val().unwrap();
    let tv = val.as_table_val().unwrap();
    let mut t: Table<u64, u64> = Table::borrowed(tv);

    assert_eq!(t.len(), 3);
    assert_eq!(t.get(&1), Some(10));
    assert_eq!(t.get(&99), None);
    assert!(t.contains_key(&2));
    assert!(!t.contains_key(&99));

    t.insert(4, 40).unwrap();
    assert_eq!(t.get(&4), Some(40));
    assert_eq!(t.len(), 4);

    let removed = t.remove(&2).unwrap();
    assert_eq!(removed, Some(20));
    assert_eq!(t.len(), 3);

    let items: Vec<_> = t.iter().collect();
    assert_eq!(items.len(), 3);
}

fn table_composite_key() {
    let mut t: Table<(u64, u64), u64> = Table::from(std::collections::BTreeMap::new());
    t.insert((1, 2), 12).unwrap();
    t.insert((3, 4), 34).unwrap();
    assert_eq!(t.get(&(1, 2)), Some(12));
    assert_eq!(t.get(&(3, 4)), Some(34));
    assert_eq!(t.get(&(1, 3)), None);
    assert!(t.contains_key(&(1, 2)));
    assert_eq!(t.len(), 2);
}

fn table_bytes_key() {
    let mut t: Table<Bytes<'static>, u64> = Table::from(std::collections::BTreeMap::new());
    t.insert(Bytes(std::borrow::Cow::Owned(b"hello".to_vec())), 1)
        .unwrap();
    t.insert(Bytes(std::borrow::Cow::Owned(b"world".to_vec())), 2)
        .unwrap();
    assert_eq!(t.get(&Bytes(std::borrow::Cow::Borrowed(b"hello"))), Some(1));
    assert_eq!(t.get(&Bytes(std::borrow::Cow::Borrowed(b"nope"))), None);
    assert_eq!(t.len(), 2);
}

fn set_owned() {
    let mut s: Set<u64> = [1, 2, 3].into_iter().collect();
    assert_eq!(s.len(), 3);
    assert!(!s.is_empty());
    assert!(s.contains(&2));
    assert!(!s.contains(&99));

    s.insert(4).unwrap();
    assert!(s.contains(&4));
    assert_eq!(s.len(), 4);

    s.insert(2).unwrap();
    assert_eq!(s.len(), 4);

    let removed = s.remove(&3).unwrap();
    assert!(removed);
    assert!(!s.contains(&3));
    assert_eq!(s.len(), 3);

    let removed = s.remove(&99).unwrap();
    assert!(!removed);

    let items: Vec<_> = s.iter().collect();
    assert_eq!(items.len(), 3);

    let s2 = s.clone();
    assert_eq!(s, s2);
}

fn set_borrowed() {
    let valptr = build_set_val(&[1, 2, 3]);
    let val = valptr.val().unwrap();
    let tv = val.as_table_val().unwrap();
    let mut s: Set<u64> = Set::borrowed(tv);

    assert_eq!(s.len(), 3);
    assert!(s.contains(&1));
    assert!(!s.contains(&99));

    s.insert(4).unwrap();
    assert!(s.contains(&4));
    assert_eq!(s.len(), 4);

    let removed = s.remove(&2).unwrap();
    assert!(removed);
    assert_eq!(s.len(), 3);

    let items: Vec<_> = s.iter().collect();
    assert_eq!(items.len(), 3);
}

fn check_round_trip() {
    let mut runner = TestRunner::new(Config {
        test_name: Some("check_round_trip"),
        source_file: Some(std::file!()),
        ..Config::default()
    });

    let strategy = any::<Type>()
        .prop_flat_map(|ty| arbitrary_val(ty.clone()).prop_map(move |val| (ty.clone(), val)));

    runner
        .run(&strategy, |(ty, x0)| {
            {
                // Check type roundtrip. We ignore list types since Zeek has no list type.
                if !matches!(ty, Type::List(..)) {
                    let x: cxx::UniquePtr<_> = ty.clone().try_into()?;
                    let x1 = x.val().ok_or(Error::ValueUnset)?;
                    let x1: Type = x1.try_into()?;

                    assert_eq!(ty, x1);
                }

                // Check `Type::into_owned`.
                assert_eq!(ty.clone().into_owned(), ty);
            }

            let ty: cxx::UniquePtr<_> = ty
                .clone()
                .try_into()
                .expect("type should be compatible with Zeek");

            // We cannot create Zeek values from naked `None` values.
            assert!(!matches!(&x0, Val::None));

            {
                // Check value roundtrip.
                let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
                x0.build(builder.pin_mut())?;
                let x = builder.pin_mut().finish();
                let x = x.val().ok_or(Error::ValueUnset)?;
                let x1: Val = x.try_into()?;

                assert_eq!(x0, x1);
            }
            Ok(())
        })
        .expect("failed to run tests");

    println!("{runner}");
}

fn vector() {
    let ty: cxx::UniquePtr<_> = Type::Vec(Box::new(Type::Count)).try_into().unwrap();
    assert_eq!(ty.val().unwrap().Tag(), TypeTag::TYPE_VECTOR);

    let val = Val::Vec(vec![Val::Count(42)].into());
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    let x0 = builder.pin_mut().finish();
    let x0 = x0.val().unwrap();
    let x1 = x0.try_into().unwrap();
    assert_eq!(val, x1);
}

fn vector_of_any() {
    let any_ty = zeek::base_type(TypeTag::TYPE_ANY);
    let ty = zeek::make_vector_type(any_ty);

    let val = Val::Vec(vec![Val::Count(42), Val::Count(99)].into());
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    let x0 = builder.pin_mut().finish();
    let x0 = x0.val().unwrap();
    let x1: Val = x0.try_into().unwrap();
    assert_eq!(val, x1);
}

fn subnet() {
    let ty: cxx::UniquePtr<_> = Type::Set(SetType(vec![Type::Subnet])).try_into().unwrap();

    let i = vec![Val::Subnet(Subnet::new(
        IpNetwork::from_str("::/1").unwrap(),
    ))]
    .into_boxed_slice();

    let val = Val::Set(ValSet::from_iter([i]));
    let mut builder = zeek_ffi::support::ValBuilder::make(&ty);
    val.build(builder.pin_mut()).unwrap();
    let x0 = builder.pin_mut().finish();
    let x1: Val = x0.val().unwrap().try_into().unwrap();
    assert_eq!(val, x1);
}
