use zeek_plugin::{
    Bytes, Opaque, Port, Set, Table, Val,
    ffi::{Addr, Duration, OffsetDateTime},
};

zeek_plugin::plugin!(
    bifs = [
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
        composite_table_to_string,
        pat_to_string,
        record_to_string,
        opaque_to_string,
        make_opaque,
        make_record,
        record_x,
        conn_id_orig,
    ]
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
fn port_to_string(x: Port) -> Bytes<'static> {
    display(format!("{}/{:?}", x.num, x.proto))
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
fn vec_to_string(x: &zeek_plugin::Vector<u64>) -> Bytes<'static> {
    let x: Vec<_> = x.values().collect();
    display(format!("{x:?}"))
}

#[zeek_plugin::bif("all_types::set_to_string")]
fn set_to_string(x: &Set<u64>) -> Bytes<'static> {
    let x: Vec<_> = x.iter().collect();
    display(format!("{x:?}"))
}

#[zeek_plugin::bif("all_types::table_to_string")]
fn table_to_string(x: &Table<u64, u64>) -> Bytes<'static> {
    let x: Vec<_> = x.iter().collect();
    display(format!("{x:?}"))
}

#[zeek_plugin::bif("all_types::composite_table_to_string")]
fn composite_table_to_string(x: &Table<(u64, u64), u64>) -> Bytes<'static> {
    let x: Vec<_> = x.iter().collect();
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
fn record_to_string(x: Record) -> Bytes<'static> {
    let y = x.y.map_or("unset".to_string(), |v| v.to_string());
    display(format!("Record{{x: {}, y: {y}}}", x.x))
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

#[zeek_plugin::record_view("all_types::Record")]
struct RecordView {
    x: u64,
    y: Option<u64>,
}

#[zeek_plugin::bif("all_types::record_x")]
fn record_x(x: RecordView) -> u64 {
    x.y.unwrap_or(x.x)
}

#[zeek_plugin::record_view("conn_id")]
struct ConnIdView {
    orig_h: Addr,
}

#[zeek_plugin::bif("all_types::conn_id_orig")]
fn conn_id_orig(x: ConnIdView) -> Bytes<'static> {
    display(x.orig_h)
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
