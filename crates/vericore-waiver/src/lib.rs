//! Object-anchored external waiver management, promotion, and stale-waiver auditing.

#![forbid(unsafe_code)]

pub mod engine;
pub mod glob;
pub mod model;

pub use engine::{
    EvaluatedFinding, WaiverAuditReport, WaiverUsage, apply_waivers, apply_waivers_owned,
    waiver_matches_finding,
};
pub use glob::{matches_hier_glob, matches_simple_glob};
pub use model::{WAIVER_SCHEMA_VERSION, WaiverEntry, WaiverError, WaiverFile};
