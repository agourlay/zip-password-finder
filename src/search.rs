use crate::finder_errors::FinderError;
use crate::progress::Progress;
use crate::strategy::Strategy;
use crate::verifier::Verifier;
use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;

const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Found(Vec<u8>),
    /// The whole search space was tested without a match.
    Exhausted,
    /// Stopped from outside before the end.
    Interrupted {
        /// Every candidate up to and including this one was tested, so it is
        /// safe to resume from. `None` if not even the first one was.
        last_tested: Option<Vec<u8>>,
    },
}

pub struct Search<'a> {
    pub strategy: &'a Strategy,
    pub workers: usize,
    /// Raised from outside to interrupt the search.
    pub stop_signal: &'a AtomicBool,
    pub progress: &'a Progress,
}

enum WorkerEnd {
    Found(Vec<u8>),
    Exhausted,
    Stopped,
}

/// Number of candidates a worker has tested, on its own cache lines so that
/// workers do not slow each other down when counting.
#[derive(Default)]
#[repr(align(128))]
struct TestedCount(AtomicUsize);

impl Search<'_> {
    /// Split the candidates between the workers and test them until one matches.
    pub fn run<V: Verifier>(
        &self,
        make_verifier: impl Fn() -> Result<V, FinderError> + Sync,
    ) -> Result<Outcome, FinderError> {
        let total = self.strategy.total()?;
        let skipped = self.strategy.skipped();
        if let Some(description) = self.strategy.describe(total) {
            self.progress.println(description);
        }
        self.progress.start(total, skipped);
        self.progress.println(format!(
            "Starting {} workers to test passwords",
            self.workers
        ));

        let tested: Vec<TestedCount> = (0..self.workers).map(|_| TestedCount::default()).collect();
        // Raised once there is a result. Distinct from `stop_signal`, which
        // means that the search was interrupted.
        let done = AtomicBool::new(false);

        let mut found = None;
        let mut error = None;
        let mut interrupted = false;

        thread::scope(|scope| {
            // Unbounded, so that a worker can never block on reporting.
            let (sender, receiver) = channel();
            for (index, count) in tested.iter().enumerate() {
                let sender = sender.clone();
                let (done, make_verifier) = (&done, &make_verifier);
                let spawned = thread::Builder::new()
                    .name(format!("worker-{}", index + 1))
                    .spawn_scoped(scope, move || {
                        let work = || self.run_worker(index, count, done, make_verifier);
                        let end = catch_unwind(AssertUnwindSafe(work))
                            .unwrap_or_else(|panic| Err(worker_panic(panic.as_ref())));
                        // The receiver outlives the workers.
                        let _ = sender.send(end);
                    });
                if let Err(e) = spawned {
                    done.store(true, Ordering::Relaxed);
                    error = Some(e.into());
                    break;
                }
            }
            drop(sender);

            loop {
                match receiver.recv_timeout(PROGRESS_INTERVAL) {
                    Ok(Ok(WorkerEnd::Exhausted)) => {}
                    Ok(Ok(WorkerEnd::Stopped)) => interrupted = true,
                    Ok(Ok(WorkerEnd::Found(password))) => {
                        done.store(true, Ordering::Relaxed);
                        found.get_or_insert(password);
                    }
                    Ok(Err(e)) => {
                        done.store(true, Ordering::Relaxed);
                        error.get_or_insert(e);
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        let tested: usize =
                            tested.iter().map(|c| c.0.load(Ordering::Relaxed)).sum();
                        self.progress.set_position(skipped.saturating_add(tested));
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });
        self.progress.finish();

        match (found, error) {
            (Some(password), _) => Ok(Outcome::Found(password)),
            (None, Some(e)) => Err(e),
            (None, None) if interrupted => Ok(Outcome::Interrupted {
                last_tested: self.last_contiguous_candidate(&tested)?,
            }),
            (None, None) => Ok(Outcome::Exhausted),
        }
    }

    fn run_worker<V: Verifier>(
        &self,
        index: usize,
        tested: &TestedCount,
        done: &AtomicBool,
        make_verifier: impl Fn() -> Result<V, FinderError>,
    ) -> Result<WorkerEnd, FinderError> {
        // the generator logs its progress, make sure only the first one does
        let progress = if index == 0 {
            self.progress.clone()
        } else {
            Progress::hidden()
        };
        let mut verifier = make_verifier()?;
        let mut candidates = self.strategy.candidates(index, self.workers, progress)?;
        // Filled over and over, so that candidates need no allocation.
        let mut batch = vec![Vec::new(); V::BATCH_SIZE];
        let mut count = 0;
        loop {
            // Candidates read before an error are still worth testing.
            let mut end = None;
            let mut filled = 0;
            while filled < batch.len() && end.is_none() {
                match candidates.next_into(&mut batch[filled]) {
                    Ok(true) => filled += 1,
                    Ok(false) => end = Some(Ok(WorkerEnd::Exhausted)),
                    Err(e) => end = Some(Err(e.into())),
                }
            }
            let batch = &batch[..filled];
            // Both loads are negligible next to testing candidates.
            if !batch.is_empty()
                && (done.load(Ordering::Relaxed) || self.stop_signal.load(Ordering::Relaxed))
            {
                return Ok(WorkerEnd::Stopped);
            }
            if let Some(found) = verifier.find_match(batch)? {
                return Ok(WorkerEnd::Found(verifier.effective_password(&batch[found])));
            }
            count += filled;
            tested.0.store(count, Ordering::Relaxed);
            if let Some(end) = end {
                return end;
            }
        }
    }

    /// The last candidate before the first untested one. Workers advance at
    /// their own pace, so this is set by whichever is furthest behind.
    fn last_contiguous_candidate(
        &self,
        tested: &[TestedCount],
    ) -> Result<Option<Vec<u8>>, FinderError> {
        let first_untested = tested
            .iter()
            .enumerate()
            .map(|(index, count)| index + count.0.load(Ordering::Relaxed) * self.workers)
            .min()
            .unwrap_or(0);
        let Some(last_tested) = first_untested.checked_sub(1) else {
            return Ok(None);
        };
        let mut password = Vec::new();
        let exists = self
            .strategy
            .candidates(last_tested, 1, Progress::hidden())?
            .next_into(&mut password)?;
        Ok(exists.then_some(password))
    }
}

fn worker_panic(panic: &(dyn Any + Send)) -> FinderError {
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("unknown panic");
    FinderError::WorkerPanic {
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password_mask::parse_mask;
    use std::collections::HashSet;
    use std::sync::Mutex;

    struct FnVerifier<F>(F);

    impl<F: FnMut(&[u8]) -> Result<bool, FinderError>> Verifier for FnVerifier<F> {
        fn check(&mut self, password: &[u8]) -> Result<bool, FinderError> {
            (self.0)(password)
        }
    }

    fn mask(pattern: &str) -> Strategy {
        Strategy::MaskGenPasswords {
            mask: parse_mask(pattern, &[None, None, None, None]).unwrap(),
        }
    }

    fn run<F: FnMut(&[u8]) -> Result<bool, FinderError>>(
        strategy: &Strategy,
        stop_signal: &AtomicBool,
        check: impl Fn() -> F + Sync,
    ) -> Result<Outcome, FinderError> {
        Search {
            strategy,
            workers: 4,
            stop_signal,
            progress: &Progress::hidden(),
        }
        .run(|| Ok(FnVerifier(check())))
    }

    #[test]
    fn many_matches_do_not_block() {
        let outcome = run(&mask("?d?d?d"), &AtomicBool::new(false), || {
            |_: &[u8]| Ok(true)
        });
        assert!(matches!(outcome, Ok(Outcome::Found(_))));
    }

    #[test]
    fn exhausted_without_match() {
        let outcome = run(&mask("?d?d"), &AtomicBool::new(false), || {
            |_: &[u8]| Ok(false)
        });
        assert_eq!(outcome.unwrap(), Outcome::Exhausted);
    }

    #[test]
    fn worker_failures_are_errors() {
        let stop = AtomicBool::new(false);
        let failed = run(&mask("?d?d"), &stop, || {
            |_: &[u8]| Err(FinderError::invalid_zip("broken"))
        });
        assert!(matches!(failed, Err(FinderError::InvalidZip { .. })));
        let panicked = run(&mask("?d?d"), &stop, || {
            |pw: &[u8]| -> Result<bool, FinderError> { panic!("boom {pw:?}") }
        });
        assert!(matches!(panicked, Err(FinderError::WorkerPanic { .. })));
    }

    #[test]
    fn interrupted_before_the_first_candidate() {
        let outcome = run(&mask("?d"), &AtomicBool::new(true), || |_: &[u8]| Ok(false));
        assert_eq!(outcome.unwrap(), Outcome::Interrupted { last_tested: None });
    }

    #[test]
    fn resume_point_never_skips_an_untested_candidate() {
        // One worker is much slower than the others when the search stops.
        let tested = Mutex::new(HashSet::new());
        let stop = AtomicBool::new(false);
        let outcome = run(&mask("?d?d?d?d?d?d"), &stop, || {
            |pw: &[u8]| {
                let n: usize = std::str::from_utf8(pw).unwrap().parse().unwrap();
                if n % 4 == 2 {
                    thread::sleep(Duration::from_millis(1));
                }
                let mut tested = tested.lock().unwrap();
                tested.insert(n);
                // every worker got somewhere, including the slow one
                if (0..4).all(|worker| tested.contains(&(worker + 4 * 20))) {
                    stop.store(true, Ordering::Relaxed);
                }
                Ok(false)
            }
        });
        let Ok(Outcome::Interrupted {
            last_tested: Some(last),
        }) = outcome
        else {
            panic!("unexpected {outcome:?}");
        };
        let last: usize = String::from_utf8(last).unwrap().parse().unwrap();
        let tested = tested.into_inner().unwrap();
        assert!((0..=last).all(|n| tested.contains(&n)));
        assert!(tested.iter().any(|n| *n > last + 4), "no skew to test");
    }
}
