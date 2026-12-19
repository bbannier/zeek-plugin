zeek_macros::plugin!(bifs::sum);

mod bifs {
    /// Add two `count` values according to the given `OverflowPolicy`.
    #[zeek_macros::bif("myplugin::sum")]
    pub fn sum(a: u64, b: u64, policy: OverflowPolicy) -> MaybeCount {
        let value = match policy {
            OverflowPolicy::Check => a.checked_add(b),
            OverflowPolicy::Saturate => Some(a.saturating_add(b)),
            OverflowPolicy::Wrap => Some(a.wrapping_add(b)),
        };
        MaybeCount { value }
    }

    /// Policy for handling overflows.
    #[zeek_macros::enum_("myplugin::OverflowPolicy")]
    pub enum OverflowPolicy {
        /// Reject overflows.
        Check,
        /// Perform saturating add.
        Saturate,
        /// Perform wrapping add.
        Wrap,
    }

    /// Wrapper for a `count &optional`.
    #[zeek_macros::record("myplugin::MaybeDouble")]
    pub struct MaybeCount {
        /// The value.
        value: Option<u64>,
    }
}
