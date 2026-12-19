use zeek_macros::bif;

struct NotClone;

#[bif]
pub fn bad(_x: &mut zeek_ffi::Opaque<NotClone>) -> bool {
    true
}

fn main() {}
