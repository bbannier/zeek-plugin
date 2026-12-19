use std::{path::PathBuf, process::Command};

#[test]
fn btest() {
    assert!(
        Command::new("cargo")
            .arg("xtask")
            .status()
            .unwrap()
            .success()
    );

    let testing_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testing");

    assert!(
        Command::new("btest")
            .arg("-d")
            .arg("-j")
            .arg(testing_dir.display().to_string())
            .status()
            .unwrap()
            .success()
    );
}
