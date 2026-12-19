zeek_plugin::plugin!(bifs = [sum]);

/// Add two `count` values according to the given `OverflowPolicy`.
#[zeek_plugin::bif("{{ zeek_module_name }}::sum")]
fn sum(a: u64, b: u64, policy: OverflowPolicy) -> MaybeCount {
    let value = match policy {
        OverflowPolicy::Check => a.checked_add(b),
        OverflowPolicy::Saturate => Some(a.saturating_add(b)),
        OverflowPolicy::Wrap => Some(a.wrapping_add(b)),
    };
    MaybeCount { value }
}

/// Policy for handling overflows.
#[zeek_plugin::enum_("{{ zeek_module_name }}::OverflowPolicy")]
enum OverflowPolicy {
    /// Reject overflows.
    Check,
    /// Perform saturating add.
    Saturate,
    /// Perform wrapping add.
    Wrap,
}

/// Wrapper for a `count &optional`.
#[zeek_plugin::record("{{ zeek_module_name }}::MaybeCount")]
struct MaybeCount {
    /// The value.
    value: Option<u64>,
}
