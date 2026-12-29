// Integration tests for the vulnerability scanner
#![allow(clippy::module_inception)]
#[cfg(feature = "python")]
mod inline_suppressions;
mod integration_tests;
