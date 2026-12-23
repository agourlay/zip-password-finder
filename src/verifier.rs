use crate::finder_errors::FinderError;

/// Checks candidates against one archive. Every worker owns its own instance.
pub trait Verifier {
    /// Whether `password` opens the archive. An error means that no password
    /// can be checked at all, and aborts the search.
    fn check(&mut self, password: &[u8]) -> Result<bool, FinderError>;

    /// The password to report for a matching candidate, for formats that do not
    /// use the candidate's bytes verbatim.
    fn effective_password(&self, candidate: &[u8]) -> Vec<u8> {
        candidate.to_vec()
    }
}
