use std::io::{stderr, stdout};
use std::process::exit;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zip_password_finder::args::{Arguments, get_args};
use zip_password_finder::finder::find_password;
use zip_password_finder::finder_errors::FinderError;
use zip_password_finder::output::{EXIT_ERROR, EXIT_INTERRUPTED, exit_code, write_outcome};
use zip_password_finder::progress::Progress;

fn main() {
    exit(run().unwrap_or_else(|err| {
        eprintln!("error: {err}");
        EXIT_ERROR
    }));
}

/// Runs the search, reports the outcome and returns the exit code.
fn run() -> Result<i32, FinderError> {
    let Arguments {
        input_file,
        workers,
        strategy,
        file_number,
        quiet,
        output,
    } = get_args()?;

    // use physical cores by default to avoid issues with hyper-threading
    let workers = workers.unwrap_or_else(num_cpus::get_physical);
    let start_time = Instant::now();

    // The first Ctrl-C stops the workers cleanly, a second one exits right away.
    let stop_signal = Arc::new(AtomicBool::new(false));
    let interrupt = stop_signal.clone();
    ctrlc::set_handler(move || {
        if interrupt.swap(true, Ordering::Relaxed) {
            exit(EXIT_INTERRUPTED);
        }
    })
    .expect("Error setting Ctrl-C handler");

    let outcome = find_password(
        &input_file,
        file_number,
        &strategy,
        workers,
        &Progress::new(quiet),
        &stop_signal,
    )?;
    write_outcome(
        &mut stdout().lock(),
        &mut stderr().lock(),
        output,
        &outcome,
        &input_file,
        start_time.elapsed(),
    )?;
    Ok(exit_code(&outcome))
}
