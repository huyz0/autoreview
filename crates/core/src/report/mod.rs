pub mod coverage;
pub mod dedupe;
pub mod fingerprint;

pub use coverage::{group_coverage_by_file, is_advisory_coverage};
pub use dedupe::*;
pub use fingerprint::*;
