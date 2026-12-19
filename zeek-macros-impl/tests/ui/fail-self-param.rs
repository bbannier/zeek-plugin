use zeek_macros_impl::bif;

struct S;

impl S {
    #[bif]
    pub fn bad(&self) -> bool {
        true
    }
}

fn main() {}
