//! `testing/common/vmtest.sh` lets one VM test run at a time use a data
//! directory. Needs no VM: every launcher sources that file first.

use std::path::Path;
use std::process::{Command, Output};

/// Run `script` in bash with `dir` as the data directory; `$CONF` is the file
/// under test.
fn bash(dir: &Path, script: &str) -> Output {
    Command::new("bash")
        .args(["-euc", script])
        .env(
            "CONF",
            concat!(env!("CARGO_MANIFEST_DIR"), "/testing/common/vmtest.sh"),
        )
        .env("VMTEST_DATA_DIR", dir)
        .env_remove("VMTEST_LOCKED")
        .output()
        .expect("run bash")
}

#[test]
fn one_run_at_a_time_in_a_data_dir() {
    let tmp = tempfile::tempdir().unwrap();

    // `env -u`: a run of its own, not a child of the first one. `|| exit`: or
    // bash replaces itself with the last command, and the first run is gone.
    let out = bash(
        tmp.path(),
        r#". "$CONF"; env -u VMTEST_LOCKED bash -c '. "$CONF"' || exit $?"#,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains(tmp.path().to_str().unwrap()), "{err}");

    // The lock went with its holder. A child of the run that sources the file
    // again, as runner.sh does, is not refused, nor is a run elsewhere.
    let out = bash(
        tmp.path(),
        r#". "$CONF"; bash -c '. "$CONF"'
           VMTEST_DATA_DIR="$VMTEST_DATA_DIR/other" bash -c '. "$CONF"'"#,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
}

/// A server on the host (`IOTGT_TARGET=host`) and its watcher take a moment to
/// end after `target_stop`; the next run must not wait for them.
#[test]
fn a_stopped_server_does_not_hold_the_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let out = bash(
        tmp.path(),
        r#". "$CONF"; . "$(dirname "$CONF")/target.sh"
           cd "$VMTEST_DATA_DIR"
           printf '#!/bin/bash\ntrap "" TERM\necho listening\nsleep 2\n' >server
           chmod +x server
           TARGET_BIN=./server TARGET_PORT=0 TARGET_SOCK=sock TARGET_LOG=log
           TARGET_PID_FILE=pid TARGET_MARKERS=.
           target_up; target_stop
           exec 7>&-
           env -u VMTEST_LOCKED bash -c '. "$CONF"' || exit $?"#,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
}

/// A build may leave a process running, such as the server of a compiler
/// cache; it must not keep the lock. So each cargo command of the scripts on
/// the host closes the descriptor.
#[test]
fn a_build_does_not_hold_the_lock() {
    let testing = Path::new(env!("CARGO_MANIFEST_DIR")).join("testing");
    let mut commands = 0;
    for dir in [testing.clone(), testing.join("common")] {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "sh") {
                continue;
            }
            for line in std::fs::read_to_string(&path).unwrap().lines() {
                if line.trim_start().starts_with("cargo ") || line.contains("$(cargo ") {
                    commands += 1;
                    assert!(line.contains(" 7>&-"), "{}: {line}", path.display());
                }
            }
        }
    }
    assert!(commands > 0);
}
