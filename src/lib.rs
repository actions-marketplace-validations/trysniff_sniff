//! # Sniff (`sniff-cli`)
//!
//! Whole-repo structural slop and drift analyzer for TypeScript/JavaScript, Python, and Rust.
//!
//! **This crate is distributed primarily as the `sniff` CLI binary.** Its internal library modules
//! are exposed for integration testing and are not a stable public Rust API.
//!
//! ## Installation
//!
//! ```console
//! cargo install sniff-cli --locked
//! ```
//!
//! ## Quick Usage
//!
//! ```console
//! sniff --offline --check slop                    # $0 local deterministic scan
//! sniff --since HEAD~15 --check slop              # Report only new or grown slop since a rev
//! sniff --check slop --budget-usd 0.10            # Online scan (default: DeepSeek deepseek-flash)
//! sniff doctor                                    # Validate config, discovery, and provider setup
//! ```

#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod config_loader;
pub(crate) mod engine;
pub(crate) mod env_value;
