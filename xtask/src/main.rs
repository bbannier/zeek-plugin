use std::{path::PathBuf, process::Command};

use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
struct Args {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    TestExamples,
}

fn main() -> Result<()> {
    let args = Args::parse();

    match args.command {
        Cmd::TestExamples => {
            let examples_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .ok_or_else(|| anyhow!("could not get examples dir"))?
                .to_owned()
                .join("examples");

            for d in std::fs::read_dir(examples_dir)? {
                let d = d?;
                Command::new("cargo")
                    .arg("t")
                    .current_dir(d.path())
                    .status()?
                    .success()
                    .ok_or_else(|| {
                        anyhow!("failed to run example test for {}", d.path().display())
                    })?;
            }
        }
    }

    Ok(())
}
