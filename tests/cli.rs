//! Runs the binary itself, up to the point where it would initialize EAL.

use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    process::{Command, id},
};

#[test]
fn a_missing_config_file_whose_path_is_not_utf8_is_reported_as_an_error() {
    let mut name = format!("pktflow-test-{}-no-such-", id()).into_bytes();
    name.extend_from_slice(b"\xff.toml");
    let path = std::env::temp_dir().join(OsStr::from_bytes(&name));

    for mode in [None, Some("daemon")] {
        let output = Command::new(env!("CARGO_BIN_EXE_pktflow"))
            .args(mode)
            .arg(&path)
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{mode:?}: {stderr}");
        // The byte is shown as it was given, not replaced.
        assert!(
            stderr.contains(&format!("failed to read config file {path:?}")),
            "{mode:?}: {stderr}"
        );
    }
}
