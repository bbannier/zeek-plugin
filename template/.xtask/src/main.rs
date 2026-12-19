fn main() {
    zeek_dist::dist(None, std::path::Path::new("dist"), false).expect("dist failed");
}
