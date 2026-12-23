use crate::finder_errors::FinderError;
use crate::progress::Progress;
use crate::search::{Outcome, Search};
use crate::sevenz_archive::{SevenZipVerifier, has_sevenz_signature, validate_sevenz};
use crate::strategy::Strategy;
use crate::zip_archive::{AesVerifier, ZipCryptoVerifier, ZipEncryption, ZipTarget};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::AtomicBool;

#[derive(Debug, PartialEq, Eq)]
enum ArchiveKind {
    Zip,
    SevenZip,
}

impl ArchiveKind {
    /// Decide by content, not extension. Anything without the 7z signature is
    /// left for the zip reader to accept or reject.
    fn detect(path: &Path) -> std::io::Result<Self> {
        let mut signature = Vec::new();
        File::open(path)?.take(6).read_to_end(&mut signature)?;
        Ok(if has_sevenz_signature(&signature) {
            Self::SevenZip
        } else {
            Self::Zip
        })
    }
}

/// Search for the password of the archive at `path`.
///
/// `file_number` selects an entry of a ZIP archive; by default the first one
/// that can be used is picked.
pub fn find_password(
    path: &Path,
    file_number: Option<usize>,
    strategy: &Strategy,
    workers: usize,
    progress: &Progress,
    stop_signal: &AtomicBool,
) -> Result<Outcome, FinderError> {
    let search = Search {
        strategy,
        workers,
        stop_signal,
        progress,
    };
    match ArchiveKind::detect(path)? {
        ArchiveKind::Zip => find_zip_password(path, file_number, &search),
        ArchiveKind::SevenZip if file_number.is_some() => Err(FinderError::cli(
            "'--file-number' does not apply to 7z archives (every entry shares the password)",
        )),
        ArchiveKind::SevenZip => find_sevenz_password(path, &search),
    }
}

fn find_zip_password(
    path: &Path,
    file_number: Option<usize>,
    search: &Search,
) -> Result<Outcome, FinderError> {
    let target = ZipTarget::open(path, file_number)?;
    let index = target.file_number;
    search.progress.println(format!(
        "Targeting file '{}' within the archive",
        target.file_name
    ));
    if file_number.is_none() && index > 0 {
        search.progress.println(format!(
            "It was selected automatically (index {index}); use --file-number to pick another one"
        ));
    }
    match &target.encryption {
        ZipEncryption::ZipCrypto(bytes) => {
            search
                .progress
                .println("Archive encrypted with ZipCrypto - expect a much faster throughput");
            search.run(|| ZipCryptoVerifier::new(bytes.clone(), index))
        }
        ZipEncryption::Aes(info) => {
            search.progress.println(format!(
                "Archive encrypted with AES{} - expect a long wait time",
                info.aes_key_length * 8
            ));
            search.run(|| AesVerifier::new(&target.path, index, info.clone()))
        }
    }
}

fn find_sevenz_password(path: &Path, search: &Search) -> Result<Outcome, FinderError> {
    let archive = validate_sevenz(path)?;
    search.progress.println(
        "7z archive encrypted with AES-256 - expect a slow throughput (heavy key derivation)",
    );
    search.run(|| Ok(SevenZipVerifier(&archive)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charsets::preset_to_charset;
    use crate::password_mask::parse_mask;

    fn find(path: &str, strategy: &Strategy) -> Option<String> {
        // Few workers: these tests already run in parallel, and 7z key
        // derivation is heavy.
        let outcome = find_password(
            Path::new(path),
            None,
            strategy,
            2,
            &Progress::hidden(),
            &AtomicBool::new(false),
        );
        match outcome.unwrap() {
            Outcome::Found(password) => Some(String::from_utf8(password).unwrap()),
            Outcome::Exhausted => None,
            Outcome::Interrupted { .. } => panic!("nothing interrupts this search"),
        }
    }

    fn generated(min_password_len: usize, max_password_len: usize) -> Strategy {
        Strategy::GenPasswords {
            charset: preset_to_charset("l").unwrap(),
            min_password_len,
            max_password_len,
            starting_password: None,
        }
    }

    fn dictionary(path: &str) -> Strategy {
        Strategy::PasswordFile(path.into())
    }

    fn mask(pattern: &str) -> Strategy {
        let mask = parse_mask(pattern, &[None, None, None, None]).unwrap();
        Strategy::MaskGenPasswords { mask }
    }

    fn assert_found(path: &str, strategy: &Strategy, password: &str) {
        assert_eq!(find(path, strategy).as_deref(), Some(password));
    }

    const WORDS: &str = "test-files/generated-passwords-lowercase.txt";
    const ZIP_2: &str = "test-files/2.test.txt.zip";
    const ZIP_3: &str = "test-files/3.test.txt.zip";
    const ZIP_4: &str = "test-files/4.test.txt.zip";
    // Same payload and password: plain headers, then encrypted headers.
    const SEVENZ: &str = "test-files/3.test.txt.7z";
    const SEVENZ_HEADERS: &str = "test-files/3.test.hdr.7z";

    #[test]
    fn detects_archive_kind_by_content() {
        let kind = |path: &str| ArchiveKind::detect(Path::new(path)).unwrap();
        assert_eq!(kind(SEVENZ), ArchiveKind::SevenZip);
        assert_eq!(kind(ZIP_3), ArchiveKind::Zip);
    }

    #[test]
    fn two_letters_password() {
        assert_found(ZIP_2, &generated(1, 2), "ab");
        assert_found(ZIP_2, &dictionary(WORDS), "ab");
        assert_found(ZIP_2, &mask("?l?l"), "ab");
        assert_found(ZIP_2, &mask("a?l"), "ab");
        assert_eq!(find(ZIP_2, &generated(1, 1)), None);
        assert_eq!(find(ZIP_2, &mask("?d?d")), None);
    }

    #[test]
    fn three_letters_password() {
        assert_found(ZIP_3, &generated(1, 3), "abc");
        assert_found(ZIP_3, &dictionary(WORDS), "abc");
        assert_found(ZIP_3, &mask("?l?l?l"), "abc");
        assert_eq!(find(ZIP_3, &generated(1, 2)), None);
    }

    #[test]
    fn four_letters_password_generated() {
        assert_found(ZIP_4, &generated(1, 4), "abcd");
    }

    #[test]
    fn empty_aes_entry_rejects_verifier_collision() {
        // 3.test.txt.zip wraps a 0-byte file with AES-128, so the reader cannot
        // authenticate it and only the weak 2-byte verifier applies. "019061"
        // passes that verifier but is not the real password ("abc"); the manual
        // HMAC auth check must reject it instead of reporting a false positive.
        let collisions = dictionary("test-files/empty-aes-verifier-collisions.txt");
        assert_eq!(find(ZIP_3, &collisions), None);
    }

    #[test]
    fn encrypted_entry_is_selected_automatically() {
        // index 0 is an unencrypted directory, the encrypted file is at index 1
        let path = "test-files/multi-file-with-dir.zip";
        assert_found(path, &generated(1, 2), "ab");
    }

    #[test]
    fn every_zip_encryption_is_cracked() {
        for name in ["zipcrypto", "aes128", "aes192", "aes256", "parent-path"] {
            assert_found(&format!("test-files/abc.{name}.zip"), &mask("ab?l"), "abc");
        }
    }

    #[test]
    fn sevenz_password() {
        for path in [SEVENZ, SEVENZ_HEADERS] {
            assert_found(path, &mask("?l?l?l"), "abc");
        }
        assert_found(SEVENZ, &generated(3, 3), "abc");
        assert_found(SEVENZ, &dictionary("test-files/7z-dict.txt"), "abc");
        assert_eq!(find(SEVENZ, &mask("?d?d")), None);
    }
}
