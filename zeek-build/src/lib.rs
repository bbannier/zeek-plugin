//! Build support for compiling a Rust crate as a Zeek plugin.
//!
//! This is intended to be used from Cargo build scripts to configure linker
//! flags and generate Zeek script declarations for the plugin.
//!
//! # Setup
//!
//! Zeek plugin crates need to be `dylib` lib crates, i.e., in `Cargo.toml`:
//!
//! ```toml
//! [lib]
//! crate-type = ["dylib"]
//! test = false
//! doctest = false
//! ```
//!
//! Since Zeek plugins are always underlinked neither tests nor doctests are supported.
//!
//! Add this crate as a build dependency and call [`build`] from `build.rs`:
//!
//! ```no_run
//! fn main() {
//!     zeek_build::build().expect("failed to set up Zeek plugin build");
//! }
//! ```

use std::path::PathBuf;

use anyhow::{Result, anyhow};
use cargo_emit::rustc_link_arg;
use cargo_metadata::MetadataCommand;

pub mod gen_load;

fn default_plugin() -> Result<String> {
    let metadata = MetadataCommand::new().no_deps().exec()?;
    let dylibs: Vec<_> = metadata
        .workspace_packages()
        .into_iter()
        .filter(|p| {
            p.targets
                .iter()
                .any(|t| t.crate_types.contains(&cargo_metadata::CrateType::DyLib))
        })
        .collect();
    match dylibs.as_slice() {
        [] => Err(anyhow!("no dylib crate found in the workspace")),
        [p] => Ok(p.name.to_string()),
        _ => Err(anyhow!(
            "multiple dylib crates in workspace, specify one explicitly"
        )),
    }
}

/// Returns the path where `gen_load` writes `__load__.zeek`.
///
/// # Errors
///
/// Returns an error if cargo metadata cannot be read.
pub fn load_script_path() -> Result<PathBuf> {
    let metadata = MetadataCommand::new().no_deps().exec()?;
    Ok(metadata.target_directory.join("zeek/__load__.zeek").into())
}

/// Set up building of this crate as a Zeek plugin.
///
/// # Errors
///
/// Returns an error if the workspace does not contain exactly one `dylib` crate.
pub fn build() -> Result<()> {
    link();

    let out = load_script_path()?;
    gen_load::gen_load(&out)?;

    Ok(())
}

/// Configure linker flags for dynamic symbol resolution at plugin load time.
pub fn link() {
    let target = std::env::var("CARGO_CFG_TARGET_OS").expect("no target OS selected");
    match target.as_str() {
        "macos" => {
            rustc_link_arg!("-Wl,-undefined,dynamic_lookup");
        }
        "linux" => {
            rustc_link_arg!("-Wl,--allow-shlib-undefined");
        }
        _ => panic!("unsupported target OS {target}"),
    }
}
