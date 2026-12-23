use crate::search::Outcome;
use std::io::{self, IsTerminal, StdoutLock, Write};
use std::path::Path;
use std::time::Duration;

/// How the result is written to stdout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Human,
    /// Just the bare password, or nothing
    Quiet,
    Json,
}

/// Exit codes follow the grep convention, so that scripts can branch on the
/// outcome without parsing output.
pub const EXIT_ERROR: i32 = 2;
/// 128 + SIGINT, like a shell reports for an interrupted command.
pub const EXIT_INTERRUPTED: i32 = 130;

pub const fn exit_code(outcome: &Outcome) -> i32 {
    match outcome {
        Outcome::Found(_) => 0,
        Outcome::Exhausted => 1,
        Outcome::Interrupted { .. } => EXIT_INTERRUPTED,
    }
}

/// Where the result goes.
pub trait ResultWriter: Write {
    fn is_terminal(&self) -> bool;
}

impl ResultWriter for StdoutLock<'_> {
    fn is_terminal(&self) -> bool {
        IsTerminal::is_terminal(self)
    }
}

/// Write the result to `out` (stdout) and what accompanies it to `status` (stderr).
pub fn write_outcome(
    out: &mut impl ResultWriter,
    status: &mut impl Write,
    mode: OutputMode,
    outcome: &Outcome,
    file: &Path,
    elapsed: Duration,
) -> io::Result<()> {
    match mode {
        OutputMode::Json => writeln!(out, "{}", json(outcome, file, elapsed)),
        OutputMode::Quiet => {
            if let Outcome::Found(password) = outcome {
                if out.is_terminal() {
                    // Raw bytes are of no use there, and Windows refuses them.
                    writeln!(out, "{}", display_password(password))?;
                } else {
                    // the exact bytes, whatever their encoding
                    out.write_all(password)?;
                    writeln!(out)?;
                }
            }
            Ok(())
        }
        OutputMode::Human => {
            writeln!(status, "Time elapsed: {}", format_elapsed(elapsed))?;
            match outcome {
                Outcome::Found(password) => {
                    writeln!(out, "Password found: {}", display_password(password))
                }
                Outcome::Exhausted => writeln!(out, "Password not found"),
                Outcome::Interrupted { last_tested } => {
                    writeln!(status, "Search interrupted before the end")?;
                    match last_tested {
                        Some(password) => writeln!(
                            status,
                            "Last password processed: {}",
                            display_password(password)
                        ),
                        None => Ok(()),
                    }
                }
            }
        }
    }
}

fn display_password(password: &[u8]) -> String {
    match std::str::from_utf8(password) {
        Ok(password) => password.to_string(),
        Err(_) => format!(
            "{} (not UTF-8, bytes in hex: {})",
            String::from_utf8_lossy(password),
            hex(password)
        ),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn format_elapsed(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    let (hours, minutes, seconds) = (secs / 3600, secs / 60 % 60, secs % 60);
    match (hours, minutes) {
        (0, 0) => format!("{seconds}s {}ms", elapsed.subsec_millis()),
        (0, _) => format!("{minutes}m {seconds}s"),
        _ => format!("{hours}h {minutes}m {seconds}s"),
    }
}

fn json(outcome: &Outcome, file: &Path, elapsed: Duration) -> String {
    let (found, password) = match outcome {
        Outcome::Found(password) => (true, Some(password)),
        Outcome::Exhausted | Outcome::Interrupted { .. } => (false, None),
    };
    let mut fields = vec![format!("\"found\":{found}")];
    fields.extend(json_password_fields("password", password));
    fields.push(format!("\"file\":{}", json_string(&file.to_string_lossy())));
    fields.push(format!("\"elapsed_ms\":{}", elapsed.as_millis()));
    if let Outcome::Interrupted { last_tested } = outcome {
        fields.push("\"interrupted\":true".to_string());
        fields.extend(json_password_fields("last_tested", last_tested.as_ref()));
    }
    format!("{{{}}}", fields.join(","))
}

/// JSON strings cannot carry arbitrary bytes: add a `<name>_hex` field when
/// `password` is not valid UTF-8.
fn json_password_fields(name: &str, password: Option<&Vec<u8>>) -> Vec<String> {
    let Some(password) = password else {
        return vec![format!("\"{name}\":null")];
    };
    let text = String::from_utf8_lossy(password);
    let mut fields = vec![format!("\"{name}\":{}", json_string(&text))];
    if std::str::from_utf8(password).is_err() {
        fields.push(format!("\"{name}_hex\":\"{}\"", hex(password)));
    }
    fields
}

/// Minimal JSON string encoding, avoiding a dependency.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ResultWriter for Vec<u8> {
        fn is_terminal(&self) -> bool {
            false
        }
    }

    fn render(mode: OutputMode, outcome: &Outcome) -> (Vec<u8>, String) {
        let (mut out, mut status) = (Vec::new(), Vec::new());
        let elapsed = Duration::from_millis(1234);
        let file = Path::new("a.zip");
        write_outcome(&mut out, &mut status, mode, outcome, file, elapsed).unwrap();
        (out, String::from_utf8(status).unwrap())
    }

    fn found(password: &[u8]) -> Outcome {
        Outcome::Found(password.to_vec())
    }

    fn interrupted() -> Outcome {
        Outcome::Interrupted {
            last_tested: Some(b"abc".to_vec()),
        }
    }

    #[test]
    fn human_output() {
        let (out, status) = render(OutputMode::Human, &found(b"abc"));
        assert_eq!(out, b"Password found: abc\n");
        assert_eq!(status, "Time elapsed: 1s 234ms\n");
        let (out, _) = render(OutputMode::Human, &Outcome::Exhausted);
        assert_eq!(out, b"Password not found\n");
        let (out, status) = render(OutputMode::Human, &interrupted());
        assert!(out.is_empty());
        assert!(status.contains("Last password processed: abc"));
    }

    #[test]
    fn quiet_output_keeps_the_exact_bytes() {
        assert_eq!(render(OutputMode::Quiet, &found(b"p\xe9")).0, b"p\xe9\n");
        for outcome in [Outcome::Exhausted, interrupted()] {
            assert_eq!(
                render(OutputMode::Quiet, &outcome),
                (Vec::new(), String::new())
            );
        }
    }

    #[test]
    fn json_output() {
        let json =
            |outcome: &Outcome| String::from_utf8(render(OutputMode::Json, outcome).0).unwrap();
        assert_eq!(
            json(&found(b"a\"b")),
            "{\"found\":true,\"password\":\"a\\\"b\",\"file\":\"a.zip\",\"elapsed_ms\":1234}\n"
        );
        assert_eq!(
            json(&Outcome::Exhausted),
            "{\"found\":false,\"password\":null,\"file\":\"a.zip\",\"elapsed_ms\":1234}\n"
        );
        assert!(json(&found(b"p\xe9")).contains("\"password_hex\":\"70e9\""));
        assert!(json(&interrupted()).contains("\"interrupted\":true,\"last_tested\":\"abc\""));
    }

    #[test]
    fn json_string_escapes_special_characters() {
        assert_eq!(json_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(json_string("line\nbreak\ttab"), "\"line\\nbreak\\ttab\"");
        assert_eq!(json_string("\u{0001}"), "\"\\u0001\"");
        // non-ASCII stays as-is (valid UTF-8 in JSON)
        assert_eq!(json_string("pässwörd"), "\"pässwörd\"");
    }

    #[test]
    fn elapsed_time_is_readable() {
        assert_eq!(format_elapsed(Duration::from_millis(98)), "0s 98ms");
        assert_eq!(format_elapsed(Duration::from_secs(75)), "1m 15s");
        assert_eq!(format_elapsed(Duration::from_secs(7322)), "2h 2m 2s");
    }
}
