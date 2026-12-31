//! `sys_resolver` — dynamic FHS-path resolution logic for ZainiumOS.

// Every preload hook mirrors a libc function and is `unsafe` for that function's
// own reasons; a per-hook `# Safety` note would only restate the C manual.
#![allow(clippy::missing_safety_doc)]
// The exec and open hooks nest `if`/`if let` guards; they read clearer nested
// than folded into let-chains.
#![allow(clippy::collapsible_if)]

pub mod audit;
pub mod ffi;
pub mod nss;
#[cfg(feature = "preload")]
pub mod preload;
pub mod remap;
pub mod setuid;
#[cfg(test)]
mod test_fixture;
pub mod toolchain;
