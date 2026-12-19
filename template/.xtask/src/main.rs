fn main() {
    zeek_xtask::dist(None, std::path::Path::new("dist"), false).expect("dist failed");
}
