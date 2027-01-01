//! Web application inspection (feature F-DAST).
//!
//! Two stages:
//!   1. **Passive** (`fingerprint` + `correlate` + `fetch`): fetch the target,
//!      detect its tech stack, analyze headers/cookies, and correlate detected
//!      service versions against the CVE database. No attack traffic — safe
//!      against any reachable host.
//!   2. **Active** (`probes`): benign, non-destructive DAST markers, sent ONLY
//!      when the target asset is authorized (`assets.is_authorized = true`) and
//!      the scan's probe policy enables them. Enforced in the scanner binary
//!      before any probe is dispatched.
//!
//! The DB reads/writes live in the scanner binary (runtime `sqlx::query`, per
//! the `SQLX_OFFLINE=true` rule); this module holds network I/O and pure logic.

pub mod capitalize;
pub mod correlate;
pub mod crawl;
pub mod fetch;
pub mod fingerprint;
pub mod probes;

pub use correlate::{CveRow, VersionCveFinding};
pub use fingerprint::{Fingerprint, Technology};
