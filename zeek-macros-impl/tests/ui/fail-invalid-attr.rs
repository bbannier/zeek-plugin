use zeek_macros_impl::bif;

#[bif(123)]
pub fn bad() -> bool {
    true
}

fn main() {}
