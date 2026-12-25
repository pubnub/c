//! Shared process support used by repository-owned checks.
pub use harness_adapters::apple::sdk_root as macos_sdk_root;
pub use harness_core::process::{expand, owner_context, run, CANCELLED};
