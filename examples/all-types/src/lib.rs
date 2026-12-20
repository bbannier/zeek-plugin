use std::collections::{BTreeMap, BTreeSet};

use zeek_plugin::{
    Bytes, Opaque, Val,
    ffi::{Duration, OffsetDateTime},
};

zeek_plugin::plugin!(
    // none.
    bool_to_string,
    count_to_string,
    int_to_string,
    double_to_string,
    enum_to_string,
    enum_to_string_,
    string_to_string,
    port_to_string,
    addr_to_string,
    subnet_to_string,
    interval_to_string,
    time_to_string,
    vec_to_string,
    // list.
    set_to_string,
    table_to_string,
    pat_to_string,
    record_to_string,
    opaque_to_string,
    make_opaque,
    make_record,
);

#[zeek_plugin::bif("all_types::bool_to_string")]
fn bool_to_string(x: bool) -> Bytes<'static> {
    display(x)
}

#[zeek_plugin::bif("all_types::count_to_string")]
fn count_to_string(x: u64) -> Bytes<'static> {
    display(x)
}

#[zeek_plugin::bif("all_types::int_to_string")]
fn int_to_string(x: i64) -> Bytes<'static> {
    display(x)
}

#[zeek_plugin::bif("all_types::double_to_string")]
fn double_to_string(x: f64) -> Bytes<'static> {
    display(x)
}

#[derive(Debug)]
#[zeek_plugin::enum_("all_types::Enum")]
enum Enum {
    A,
    B,
}

#[zeek_plugin::bif("all_types::enum_to_string")]
fn enum_to_string(x: Enum) -> Bytes<'static> {
    display(format!("{x:?}"))
}

#[zeek_plugin::bif("all_types::enum_to_string_")]
fn enum_to_string_(x: Val) -> Bytes {
    // TODO(bbannier): Support passing script-side enums in bifs, currently
    // they are passed as count losing all type information.
    let Val::Count(id) = x else {
        panic!("expected enum")
    };
    display(id)
}

#[zeek_plugin::bif("all_types::string_to_string")]
fn string_to_string(x: Bytes) -> Bytes {
    x
}

#[zeek_plugin::bif("all_types::port_to_string")]
fn port_to_string(x: Val) -> Bytes {
    // TODO(bbannier): Support passing ports in bifs.
    let Val::Port { num, proto } = x else {
        panic!("expected port")
    };
    display(format!("{num}/{proto:?}"))
}

#[zeek_plugin::bif("all_types::addr_to_string")]
fn addr_to_string(x: &zeek_plugin::Addr) -> Bytes<'_> {
    display(x)
}

#[zeek_plugin::bif("all_types::subnet_to_string")]
fn subnet_to_string(x: &zeek_plugin::Subnet) -> Bytes<'_> {
    display(format!("{}/{}", x.network(), x.prefix()))
}

#[zeek_plugin::bif("all_types::interval_to_string")]
fn interval_to_string(x: &Duration) -> Bytes<'_> {
    display(x)
}

#[zeek_plugin::bif("all_types::time_to_string")]
fn time_to_string(x: &OffsetDateTime) -> Bytes<'static> {
    display(x)
}

#[zeek_plugin::bif("all_types::vec_to_string")]
fn vec_to_string(x: &[u64]) -> Bytes<'static> {
    display(format!("{x:?}"))
}

#[zeek_plugin::bif("all_types::set_to_string")]
fn set_to_string(x: Val) -> Bytes<'static> {
    // TODO(bbannier): Support passing sets in bifs.
    let Val::Set(x) = x else {
        panic!("expected set")
    };
    let x: BTreeSet<_> = x
        .into_iter()
        .map(|x| {
            assert_eq!(x.len(), 1, "expected exactly one element");
            let Val::Count(x) = &x[0] else {
                panic!("expected count")
            };
            *x
        })
        .collect();

    display(format!("{x:?}"))
}

#[zeek_plugin::bif("all_types::table_to_string")]
fn table_to_string(x: Val) -> Bytes<'static> {
    // TODO(bbannier): Support passing tables in bifs.
    let Val::Table(x) = x else {
        panic!("expected set")
    };
    let x: BTreeMap<_, _> = x
        .into_iter()
        .map(|(k, v)| {
            assert_eq!(k.len(), 1, "expected exactly one element");
            let Val::Count(k) = &k[0] else {
                panic!("expected count key")
            };
            let Val::Count(v) = v else {
                panic!("expected count value")
            };
            (*k, v)
        })
        .collect();

    display(format!("{x:?}"))
}

#[zeek_plugin::bif("all_types::pat_to_string")]
fn pat_to_string(x: Val) -> Bytes<'static> {
    // TODO(bbannier): Support passing patterns in bifs.
    let Val::Pattern { exact, .. } = x else {
        panic!("expected pattern")
    };
    display(exact)
}

#[zeek_plugin::bif("all_types::record_to_string")]
fn record_to_string(x: Val) -> Bytes<'static> {
    // TODO(bbannier): Support passing records in bifs.
    let Val::Record(type_id, fields) = x else {
        panic!("expected record")
    };
    let fields = fields
        .into_iter()
        .map(|(name, val)| format!("{name}: {val:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    display(format!("{}{{{fields}}}", type_id.name()))
}

#[zeek_plugin::bif("all_types::opaque_to_string")]
fn opaque_to_string(x: &Opaque<u64>) -> Bytes<'static> {
    let x: &u64 = x;
    display(x)
}

#[zeek_plugin::bif("all_types::make_opaque")]
fn make_opaque(x: u64) -> Opaque<u64> {
    Opaque::new(x).expect("could not create opaque")
}

#[derive(Default)]
#[zeek_plugin::record("all_types::Record")]
struct Record {
    x: u64,
    y: Option<u64>,
}

#[zeek_plugin::bif("all_types::make_record")]
fn make_record(x: u64) -> Record {
    Record {
        x,
        ..Record::default()
    }
}

fn display(x: impl std::fmt::Display) -> Bytes<'static> {
    format!("{x}").as_bytes().to_vec().into()
}
