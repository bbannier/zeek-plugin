zeek::plugin!(sum);

/// Add two `count` values according to the given `OverflowPolicy`.
#[zeek::bif("{{ zeek_module_name }}::sum")]
pub fn sum(a: u64, b: u64, policy: OverflowPolicy) -> MaybeCount {
    let value = match policy {
        OverflowPolicy::Check => a.checked_add(b),
        OverflowPolicy::Saturate => Some(a.saturating_add(b)),
        OverflowPolicy::Wrap => Some(a.wrapping_add(b)),
    };
    MaybeCount { value }
}

/// Policy for handling overflows.
#[zeek::enum_("{{ zeek_module_name }}::OverflowPolicy")]
pub enum OverflowPolicy {
    /// Reject overflows.
    Check,
    /// Perform saturating add.
    Saturate,
    /// Perform wrapping add.
    Wrap,
}

/// Wrapper for a `count &optional`.
#[zeek::record("{{ zeek_module_name }}::MaybeDouble")]
pub struct MaybeCount {
    /// The value.
    value: Option<u64>,
}
