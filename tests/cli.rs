//! Command-line validation of the single `iotgt-nvme` binary.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iotgt-nvme"))
        .args(args)
        .output()
        .expect("run iotgt-nvme")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn tcp_only_flags_are_rejected_with_rdma() {
    for flag in ["--send-zc", "--no-hdgst", "--no-ddgst"] {
        let out = run(&["--transport", "rdma", flag]);
        assert!(!out.status.success());
        assert!(stderr(&out).contains(flag), "{flag}: {}", stderr(&out));
    }
    for option in ["--recv-buf-mb", "--icreq-timeout-secs"] {
        let out = run(&["--transport", "rdma", option, "4"]);
        assert!(!out.status.success());
        assert!(stderr(&out).contains(option), "{}", stderr(&out));
    }
}

#[test]
fn help_lists_transport() {
    let out = run(&["--help"]);
    assert!(stdout(&out).contains("--transport"));
}

/// `--tls-keyring` names the keyring TLS ports read their PSKs from;
/// `.nvme` is the default, the keyring nvme-cli inserts into.
#[test]
fn help_lists_tls_keyring_with_its_default() {
    let out = run(&["--help"]);
    let help = stdout(&out);
    let line = help
        .lines()
        .position(|l| l.contains("--tls-keyring <NAME>"))
        .unwrap_or_else(|| panic!("no --tls-keyring in: {help}"));
    let text: String = help.lines().skip(line).take(6).collect();
    assert!(text.contains("[default: .nvme]"), "{text}");
}

/// TLS is NVMe/TCP only, so the keyring option is refused with RDMA,
/// like the other TCP-only flags.
#[test]
fn tls_keyring_is_rejected_with_rdma() {
    let out = run(&["--transport", "rdma", "--tls-keyring", "mykeys"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("--tls-keyring applies only to --transport tcp"),
        "{err}"
    );
}

/// The option takes a name and parses: what fails here is the missing
/// control socket, not the command line.
#[test]
fn tls_keyring_takes_a_name() {
    let sock = "/nonexistent/iotgt-nvme-cli-test.sock";
    let out = run(&["--tls-keyring", "mykeys", "stat", "--socket", sock]);
    let err = stderr(&out);
    assert!(!out.status.success());
    assert!(!err.contains("unexpected argument"), "{err}");
    assert!(!err.contains("Usage:"), "{err}");
}

/// Zero would refuse every host that has to wait.
#[test]
fn timeouts_must_not_be_zero() {
    for option in ["--icreq-timeout-secs", "--connect-timeout-secs"] {
        let out = run(&[option, "0"]);
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(err.contains("invalid value '0'"), "{err}");
        assert!(err.contains(option), "{err}");
    }
}

#[cfg(not(feature = "rdma"))]
#[test]
fn rdma_without_feature_is_a_clear_error() {
    let out = run(&["--transport", "rdma"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("built without the `rdma` feature"));
}

/// A client subcommand needs only a socket path: server-only flag
/// validation must not reject it, whatever transport or flags are named.
#[test]
fn client_subcommands_skip_server_flag_validation() {
    let sock = "/nonexistent/iotgt-nvme-cli-test.sock";
    let out = run(&["--transport", "rdma", "--send-zc", "stat", "--socket", sock]);
    let err = stderr(&out);
    assert!(!out.status.success());
    assert!(!err.contains("built without"), "{err}");
    assert!(!err.contains("applies only to"), "{err}");
}
