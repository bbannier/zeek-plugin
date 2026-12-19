use std::{
    collections::BTreeSet,
    fs::{self, read_to_string},
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow};
use cargo_metadata::{MetadataCommand, camino::Utf8PathBuf};
use cargo_toml::Manifest;
use serde::Deserialize;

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

fn script_dir(dist: &Path) -> PathBuf {
    dist.join("lib/bif")
}

/// Returns the default dist output directory derived from cargo metadata.
///
/// # Errors
///
/// Returns an error if cargo metadata cannot be read.
pub fn dist_dir() -> Result<PathBuf> {
    let metadata = MetadataCommand::new().no_deps().exec()?;
    Ok(metadata.target_directory.join("zeek/dist").into())
}

/// Build and package a crate as a loadable Zeek plugin.
///
/// # Errors
///
/// Returns an error if the build fails or the output directory cannot be created.
pub fn dist(package: Option<&str>, dist: &Path, debug: bool) -> Result<()> {
    let package = package.map_or_else(default_plugin, |p| Ok(p.to_owned()))?;
    let mut args = vec!["build", "--package", &package];
    if !debug {
        args.push("--release");
    }
    std::process::Command::new("cargo").args(&args).status()?;

    let cargo_meta = MetadataCommand::new().no_deps().exec()?;
    let profile = if debug { "debug" } else { "release" };
    let name = package.replace('-', "_");
    let dylib_name = if cfg!(target_os = "macos") {
        format!("lib{name}.dylib")
    } else {
        format!("lib{name}.so")
    };
    let dylib = cargo_meta.target_directory.join(profile).join(&dylib_name);

    let _ = fs::remove_dir_all(dist);
    fs::create_dir_all(dist)?;

    // Write the marker file.
    fs::write(dist.join("__zeek_plugin__"), format!("{package}\n"))?;

    // Put a link to the library in the expected spot with expected name.
    let lib_dir = dist.join("lib");
    fs::create_dir(&lib_dir)?;
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    let arch = if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        std::env::consts::ARCH
    };
    let new_name = lib_dir.join(format!("lib{name}.{os}-{arch}.so"));

    fs::copy(dylib, &new_name)?;

    let load_path = script_dir(dist).join("__load__.zeek");

    let mut combined = String::new();
    if let Some((manifest_path, zeek_plugin)) = metadata(&package)
        && let Some(scripts) = zeek_plugin.scripts
    {
        for f in scripts {
            combined.push_str(&read_to_string(manifest_path.join(f))?);
            combined.push('\n');
        }
    }
    // If a `target/zeek/__load__.zeek` exists also include it in the generated script.
    let load_zeek = cargo_meta.target_directory.join("zeek/__load__.zeek");
    combined.push_str(&fs::read_to_string(load_zeek.as_std_path()).unwrap_or_default());

    if !combined.is_empty() {
        if let Some(parent) = load_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&load_path, combined)?;
    }

    Ok(())
}

#[derive(Debug, Deserialize)]
struct Metadata {
    zeek_plugin: Option<ZeekPlugin>,
}

#[derive(Debug, Deserialize)]
struct ZeekPlugin {
    scripts: Option<BTreeSet<String>>,
}

fn metadata(package: &str) -> Option<(Utf8PathBuf, ZeekPlugin)> {
    let metadata = MetadataCommand::new().no_deps().exec().ok()?;
    let package = metadata
        .workspace_packages()
        .into_iter()
        .find(|p| p.name == package)
        .ok_or_else(|| anyhow!("unknown package"))
        .ok()?;

    let manifest = Manifest::<Metadata>::from_path_with_metadata(&package.manifest_path).ok()?;

    Some((
        package.manifest_path.parent()?.to_path_buf(),
        manifest.package?.metadata?.zeek_plugin?,
    ))
}
