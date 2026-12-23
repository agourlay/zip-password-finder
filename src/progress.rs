use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

/// Progress bar and status lines, all on stderr so that stdout carries only the
/// result.
#[derive(Clone)]
pub struct Progress {
    bar: ProgressBar,
    quiet: bool,
}

impl Progress {
    pub fn new(quiet: bool) -> Self {
        if quiet {
            return Self::hidden();
        }
        let style = ProgressStyle::default_bar()
            .template("[{elapsed_precise}] {wide_bar} {pos}/{len} throughput:{per_sec} (eta:{eta})")
            .expect("the progress template is valid");
        let bar = ProgressBar::with_draw_target(Some(0), ProgressDrawTarget::stderr_with_hz(2));
        bar.set_style(style);
        Self { bar, quiet }
    }

    pub fn hidden() -> Self {
        Self {
            bar: ProgressBar::hidden(),
            quiet: true,
        }
    }

    /// Print a status line above the bar, or directly when stderr is not a
    /// terminal: the bar is hidden there and would swallow the message.
    pub fn println(&self, message: impl AsRef<str>) {
        if self.quiet {
            return;
        }
        if self.bar.is_hidden() {
            eprintln!("{}", message.as_ref());
        } else {
            self.bar.println(message);
        }
    }

    pub fn start(&self, total: usize, position: usize) {
        self.bar.set_length(total as u64);
        self.bar.set_position(position as u64);
        self.bar.reset_elapsed();
    }

    pub fn set_position(&self, position: usize) {
        self.bar.set_position(position as u64);
    }

    pub fn finish(&self) {
        self.bar.finish_and_clear();
    }
}
