use zeek_macros_impl::bif;

#[bif]
pub fn bad((a, b): (u64, u64)) -> bool {
    a == b
}

fn main() {}
