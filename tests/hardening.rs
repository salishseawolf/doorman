//! Runs the real binary to check the process hardening applied in `main`.

use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn serve_disables_core_dumps() {
    let dir = std::env::temp_dir().join(format!("doorman-hardening-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("doorman.toml");
    std::fs::write(&config, "listen = \"127.0.0.1:0\"\n").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_doorman"))
        .args(["serve", "--config"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();

    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    let fields: Vec<&str> = core.split_whitespace().collect();
    assert_eq!(&fields[4..6], ["0", "0"], "{core}");
}
