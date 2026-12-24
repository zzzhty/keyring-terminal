use std::process::{Command, Stdio};

fn invoke(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_unlock"))
        .args(args)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
        .stdin(Stdio::null())
        .output()
        .expect("unlock should start")
}

#[test]
fn help_is_successful_without_a_terminal_or_session_bus() {
    for flag in ["-h", "--help"] {
        let output = invoke(&[flag]);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("unlock"));
        assert!(help.contains("-h, --help"));
        assert!(help.contains("GNOME login"));
        assert!(help.contains("--status"));
        assert!(help.contains("--lock"));
    }
}

#[test]
fn unsupported_arguments_fail_before_connecting() {
    for args in [&["--invalid"][..], &["--help", "extra"][..]] {
        let output = invoke(args);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("unlock --help")
        );
    }
}

#[test]
fn status_and_lock_fail_without_a_session_bus() {
    for flag in ["--status", "--lock"] {
        let output = invoke(&[flag]);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains("D-Bus"));
    }
}
