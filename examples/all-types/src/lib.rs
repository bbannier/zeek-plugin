use zeek_plugin::{
    Bytes,
    ffi::{Duration, OffsetDateTime},
};

zeek_plugin::plugin!(
    // none.
    bool_to_string,
    count_to_string,
    int_to_string,
    double_to_string,
    // enum.
    string_to_string,
    // port.
    addr_to_string,
    subnet_to_string,
    interval_to_string,
    time_to_string,
    vec_to_string,
    // list.
    // set.
    // table.
    // pattern.
    // record.
    // opaque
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

#[zeek_plugin::bif("all_types::string_to_string")]
fn string_to_string(x: Bytes) -> Bytes {
    x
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

fn display(x: impl std::fmt::Display) -> Bytes<'static> {
    format!("{x}").as_bytes().to_vec().into()
}
