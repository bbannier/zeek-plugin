use zeek_plugin::Bytes;

zeek_plugin::plugin!(addr_to_string, network_to_string);

#[zeek_plugin::bif("all_types::addr_to_string")]
fn addr_to_string(address: &zeek_plugin::ffi::Addr) -> Bytes<'_> {
    format!("{address}").as_bytes().to_vec().into()
}

#[zeek_plugin::bif("all_types::network_to_string")]
fn network_to_string(network: &zeek_plugin::ffi::IpNetwork) -> Bytes<'_> {
    format!("{network}").as_bytes().to_vec().into()
}
