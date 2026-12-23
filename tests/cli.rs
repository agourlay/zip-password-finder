//! Runs the real binary: exit codes, stdout/stderr split and interruption.
use std::process::{Command, Output};

const ZIPCRYPTO: &str = "test-files/abc.zipcrypto.zip";

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zip-password-finder"));
    command.args(["-w", "2"]).args(args);
    command
}

fn run(args: &[&str]) -> Output {
    command(args).output().unwrap()
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

#[test]
fn found_password_exits_with_0() {
    let output = run(&[ZIPCRYPTO, "-m", "?l?l?l"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), "Password found: abc\n");
    // status lines are not lost when stderr is not a terminal
    assert!(stderr(&output).contains("Archive encrypted with ZipCrypto"));
}

#[test]
fn password_not_found_exits_with_1() {
    let output = run(&[ZIPCRYPTO, "-m", "?d?d"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "Password not found\n");
}

#[test]
fn quiet_prints_only_the_password() {
    // the encrypted file is not the first one: no message about selecting it
    let output = run(&["test-files/multi-file-with-dir.zip", "-q", "-m", "?l?l"]);
    assert_eq!(stdout(&output), "ab\n");
    assert_eq!(stderr(&output), "");
}

#[test]
fn json_reports_the_result() {
    let output = run(&[ZIPCRYPTO, "--json", "-q", "-m", "ab?l"]);
    assert!(stdout(&output).starts_with("{\"found\":true,\"password\":\"abc\","));
    assert_eq!(stderr(&output), "");
}

#[test]
fn failures_exit_with_2() {
    for args in [
        ["nope.zip", "-q"].as_slice(),
        &[ZIPCRYPTO, "-c", ""],
        &["test-files/abc.unsupported-method.zip", "-m", "abc"],
        &["test-files/abc.empty-zipcrypto.zip", "-m", "?d?d?d"],
        &["test-files/3.test.txt.7z", "--file-number", "0"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stdout(&output), "", "{args:?}");
        assert!(stderr(&output).starts_with("error: "), "{args:?}");
    }
}

#[test]
fn dictionary_repeating_the_password_terminates() {
    let path = std::env::temp_dir().join(format!("zpf-repeated-{}.txt", std::process::id()));
    std::fs::write(&path, "abc\n".repeat(100)).unwrap();
    let output = run(&[ZIPCRYPTO, "-q", "-p", path.to_str().unwrap()]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(stdout(&output), "abc\n");
}

#[cfg(unix)]
#[test]
fn ctrl_c_reports_where_to_resume() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;

    let mut child = command(&["test-files/abc.aes256.zip", "-m", "?d?d?d?d?d?d?d?d?d"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut status = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("Starting") {
        line.clear();
        assert_ne!(status.read_line(&mut line).unwrap(), 0, "exited early");
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let kill = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status();
    assert!(kill.unwrap().success());

    let mut rest = String::new();
    status.read_to_string(&mut rest).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(130));
    assert_eq!(stdout(&output), "");
    assert!(rest.contains("Last password processed: 0000"), "{rest}");
}
