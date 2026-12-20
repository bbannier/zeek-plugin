fn main() {
    zeek_dist::dist(None, std::path::Path::new("dist"), true).expect("dist failed");
}
