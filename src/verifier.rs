use crate::finder_errors::FinderError;

/// Checks candidates against one archive. Every worker owns its own instance.
pub trait Verifier {
    /// Whether `password` opens the archive. An error means that no password
    /// can be checked at all, and aborts the search.
    fn check(&mut self, password: &[u8]) -> Result<bool, FinderError>;

    /// How many candidates [`Self::find_match`] is best given at a time. Workers only
    /// react to a stop between two batches, so this must stay a matter of
    /// milliseconds.
    const BATCH_SIZE: usize = 1;

    /// Index of the first of `candidates` that opens the archive.
    fn find_match(&mut self, candidates: &[Vec<u8>]) -> Result<Option<usize>, FinderError> {
        for (index, candidate) in candidates.iter().enumerate() {
            if self.check(candidate)? {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    /// The password to report for a matching candidate, for formats that do not
    /// use the candidate's bytes verbatim.
    fn effective_password(&self, candidate: &[u8]) -> Vec<u8> {
        candidate.to_vec()
    }
}
