use crate::finder_errors::FinderError;
use crate::verifier::Verifier;
use sevenz_rust2::{Archive, ArchiveReader, Error as SevenZError, Password};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{self, Cursor};
use std::path::Path;

// 7z archives start with the 6-byte signature "7z\xBC\xAF\x27\x1C".
const SEVENZ_SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

/// Cheap magic-byte check so archive-type routing does not depend on the file
/// extension.
pub fn has_sevenz_signature(bytes: &[u8]) -> bool {
    bytes.len() >= SEVENZ_SIGNATURE.len() && bytes[..SEVENZ_SIGNATURE.len()] == SEVENZ_SIGNATURE
}

/// The single entry a candidate is checked against. Verifying one entry proves
/// the key, so we pick the cheapest one to decode (see [`pick_verify_target`]).
pub struct VerifyTarget {
    name: String,
    size: u64,
}

/// A 7z archive that has been read into memory and confirmed to be encrypted.
///
/// The whole file is kept in memory because every candidate re-opens the archive
/// to attempt decryption; the workers share it by reference.
pub struct ValidatedSevenZip {
    pub bytes: Vec<u8>,
    /// Entry to verify against, chosen from the plaintext headers. `None` when
    /// the headers are encrypted (`-mhe=on`) and cannot be enumerated without
    /// the password — those fall back to the first content entry at read time.
    pub target: Option<VerifyTarget>,
}

/// Choose the cheapest encrypted entry to decode when checking a candidate.
///
/// Decoding starts at the head of the block an entry belongs to, so its cost is
/// its own size plus that of the entries before it in the block. In a non-solid
/// archive every entry has its own block and the smallest one wins; in a solid
/// one the first entry does.
///
/// Returns `None` if there is no non-empty encrypted entry to check.
fn pick_verify_target(archive: &Archive) -> Option<VerifyTarget> {
    let mut decoded_per_block: HashMap<usize, u64> = HashMap::new();
    // Entries are read by name, which resolves to the first one of that name.
    let mut names = HashSet::new();
    let mut cheapest: Option<(u64, usize)> = None;
    for (index, file) in archive.files.iter().enumerate() {
        let first_of_name = names.insert(file.name());
        let block = archive.stream_map.file_block_index.get(index);
        let (Some(Some(block)), true) = (block, file.has_stream() && file.size() > 0) else {
            continue;
        };
        let cost = decoded_per_block.entry(*block).or_default();
        *cost = cost.saturating_add(file.size());
        if first_of_name
            && archive.is_file_encrypted(index)
            && cheapest.is_none_or(|(best, _)| *cost < best)
        {
            cheapest = Some((*cost, index));
        }
    }
    let file = &archive.files[cheapest?.1];
    Some(VerifyTarget {
        name: file.name().to_string(),
        size: file.size(),
    })
}

/// Classify an error raised while opening the archive, which decrypts the
/// headers of a header-encrypted one.
///
/// A wrong key shows as a bad-password hint, a failed CRC check, or a decode/IO
/// failure on the resulting garbage (the in-memory `Cursor` never produces a
/// genuine IO error). Everything else is a malformed container, a structural
/// problem the caller must surface.
fn wrong_password_or_open_error(e: SevenZError) -> Result<bool, SevenZError> {
    let wrong_password = matches!(
        e,
        SevenZError::MaybeBadPassword(_)
            | SevenZError::ChecksumVerificationFailed
            | SevenZError::NextHeaderCrcMismatch
            | SevenZError::PasswordRequired
            | SevenZError::Io(_, _)
    );
    if wrong_password { Ok(false) } else { Err(e) }
}

/// Whether an entry cannot be decoded by this build, whatever the password.
///
/// Any other error raised while reading an entry comes from decoding garbage:
/// the headers were already parsed, and codecs report bad input in various ways.
const fn is_undecodable(e: &SevenZError) -> bool {
    matches!(
        e,
        SevenZError::UnsupportedCompressionMethod(_)
            | SevenZError::Unsupported(_)
            | SevenZError::ExternalUnsupported
            | SevenZError::MaxMemLimited { .. }
            | SevenZError::FileNotFound
    )
}

/// Attempt to decrypt `archive_bytes` with `password`.
///
/// Returns `Ok(true)` if the password is correct, `Ok(false)` if it is wrong,
/// and `Err` for a structural problem (unsupported compression method, corrupt
/// container) that no password can resolve.
///
/// A wrong key yields garbage that fails to decode, fails the stored CRC-32, or
/// stops short of the entry size — all treated as a non-match. For
/// header-encrypted archives (`-mhe=on`) the wrong key already fails when the
/// reader parses the encrypted metadata, before any entry is read.
///
/// When `target` is `Some`, only that entry is decoded (chosen up front to be
/// the cheapest — see [`pick_verify_target`]); otherwise the first content
/// entry is used, which is all that is available for header-encrypted archives.
pub fn try_password(
    archive_bytes: &[u8],
    password: &str,
    target: Option<&VerifyTarget>,
) -> Result<bool, SevenZError> {
    let cursor = Cursor::new(archive_bytes);
    let mut reader = match ArchiveReader::new(cursor, Password::from(password)) {
        Ok(reader) => reader,
        Err(e) => return wrong_password_or_open_error(e),
    };

    match target {
        // Fast path: decode only the pre-selected entry. `read_file` seeks
        // straight to its block (for non-solid archives), so a huge sibling file
        // is never touched. A wrong key errors (decode/CRC) or returns fewer
        // bytes than expected; only a full, error-free read is a match.
        Some(target) => match reader.read_file(&target.name) {
            Ok(data) => Ok(data.len() as u64 == target.size),
            Err(e) if is_undecodable(&e) => Err(e),
            Err(_) => Ok(false),
        },
        None => Ok(verify_first_content_entry(&mut reader)),
    }
}

/// Fallback verification when no target entry was pre-selected (header-encrypted
/// archives): read the first non-empty entry to force decrypt + CRC validation.
fn verify_first_content_entry(reader: &mut ArchiveReader<Cursor<&[u8]>>) -> bool {
    let mut checked_content = false;
    let mut entry_verified = false;
    let iter_result = reader.for_each_entries(|entry, rd| {
        if !entry.has_stream() || entry.size() == 0 {
            return Ok(true); // keep looking for a content entry
        }
        checked_content = true;
        let expected = entry.size();
        // The reader's internal CRC-32 check only fires once the full `expected`
        // size is produced, so both signals matter: an error means decode/CRC
        // failure, and a short read means the wrong key produced garbage that
        // stopped early, skipping the CRC gate. Only a complete, error-free read
        // is the right password.
        entry_verified = matches!(io::copy(rd, &mut io::sink()), Ok(n) if n == expected);
        Ok(false) // one content entry is enough
    });

    match iter_result {
        // With no content entry to validate against, the encrypted headers
        // having parsed cleanly already implies the right password.
        Ok(()) => entry_verified || !checked_content,
        // So does an entry that cannot be decoded: its codec was read from the
        // decrypted headers, which are protected by a CRC.
        Err(e) => is_undecodable(&e),
    }
}

/// Read a `.7z` file into memory and confirm it is a password-protected 7z
/// archive worth attacking.
///
/// Fails if the file is not a 7z container, if it is not encrypted (a random
/// probe password decrypts it), or if it uses a codec this build cannot decode.
pub fn validate_sevenz(file_path: &Path) -> Result<ValidatedSevenZip, FinderError> {
    let bytes = std::fs::read(file_path)?;

    if !has_sevenz_signature(&bytes) {
        return Err(FinderError::invalid_sevenz(
            "not a valid 7z archive (bad signature)",
        ));
    }

    // Enumerate entries from the (plaintext) headers to pick the cheapest
    // verification target. This fails for header-encrypted archives, which
    // cannot be read without the password — those fall back to the first
    // content entry (`target = None`).
    let target = match Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty()) {
        Ok(archive) => Some(pick_verify_target(&archive).ok_or_else(|| {
            FinderError::invalid_sevenz("archive is not password-protected (nothing to crack)")
        })?),
        Err(_) => None,
    };

    // Probe with a password that cannot be the real one. If it "succeeds" the
    // archive is not encrypted; a structural error means we could never crack it
    // regardless of password, so surface it now instead of looping forever.
    let probe = "\u{1}zip-password-finder-probe\u{1}";
    match try_password(&bytes, probe, target.as_ref()) {
        Ok(false) => Ok(ValidatedSevenZip { bytes, target }),
        Ok(true) => Err(FinderError::invalid_sevenz(
            "archive is not password-protected (nothing to crack)",
        )),
        Err(e) => Err(FinderError::invalid_sevenz(format!(
            "cannot process this 7z archive: {e}"
        ))),
    }
}

/// 7z passwords are Unicode, unlike the raw bytes of a ZIP one. A dictionary line
/// that is not valid UTF-8 is most likely Latin-1.
fn decode_password(candidate: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(candidate) {
        Ok(password) => Cow::Borrowed(password),
        Err(_) => Cow::Owned(candidate.iter().map(|&byte| char::from(byte)).collect()),
    }
}

pub struct SevenZipVerifier<'a>(pub &'a ValidatedSevenZip);

impl Verifier for SevenZipVerifier<'_> {
    fn check(&mut self, password: &[u8]) -> Result<bool, FinderError> {
        // Validation already probed the archive and rejected what this build
        // cannot decode, so an error now comes from garbage, not from the archive.
        Ok(try_password(
            &self.0.bytes,
            &decode_password(password),
            self.0.target.as_ref(),
        )
        .unwrap_or(false))
    }

    fn effective_password(&self, candidate: &[u8]) -> Vec<u8> {
        decode_password(candidate).into_owned().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both fixtures hold the same payload behind the password "abc":
    // - 3.test.txt.7z: content encrypted, headers in clear (7z -mhe=off)
    // - 3.test.hdr.7z: headers encrypted as well (7z -mhe=on)
    const CONTENT_ENCRYPTED: &str = "test-files/3.test.txt.7z";
    const HEADER_ENCRYPTED: &str = "test-files/3.test.hdr.7z";

    // A non-solid archive holding a 5-byte file and a ~270 KB file; the target
    // must be the small one so a candidate never decodes the large sibling.
    const MULTI_FILE: &str = "test-files/3.test.multi.7z";

    fn read(path: &str) -> Vec<u8> {
        std::fs::read(path).expect("fixture should exist")
    }

    fn target_for(path: &str) -> Option<VerifyTarget> {
        let bytes = read(path);
        let mut cursor = Cursor::new(bytes.as_slice());
        match Archive::read(&mut cursor, &Password::empty()) {
            Ok(archive) => pick_verify_target(&archive),
            Err(_) => None,
        }
    }

    #[test]
    fn correct_password_content_encrypted() {
        // both with the pre-selected target (fast path) and without (fallback)
        let bytes = read(CONTENT_ENCRYPTED);
        assert!(try_password(&bytes, "abc", target_for(CONTENT_ENCRYPTED).as_ref()).unwrap());
        assert!(try_password(&bytes, "abc", None).unwrap());
    }

    #[test]
    fn correct_password_header_encrypted() {
        // header-encrypted always uses the fallback (target is None)
        assert!(target_for(HEADER_ENCRYPTED).is_none());
        assert!(try_password(&read(HEADER_ENCRYPTED), "abc", None).unwrap());
    }

    #[test]
    fn wrong_password_content_encrypted() {
        let bytes = read(CONTENT_ENCRYPTED);
        let target = target_for(CONTENT_ENCRYPTED);
        for pw in ["abd", "ab", ""] {
            assert!(!try_password(&bytes, pw, target.as_ref()).unwrap());
            assert!(!try_password(&bytes, pw, None).unwrap());
        }
    }

    #[test]
    fn wrong_password_header_encrypted() {
        assert!(!try_password(&read(HEADER_ENCRYPTED), "abd", None).unwrap());
        assert!(!try_password(&read(HEADER_ENCRYPTED), "zzz", None).unwrap());
    }

    #[test]
    fn no_false_positive_across_numeric_sweep() {
        // Regression: a wrong key can make the decoder stop short of the entry
        // size without erroring, which skips the internal CRC check. "39" was
        // one such value that was wrongly accepted; sweep the whole 2-digit
        // space on both verification paths to guard the size-vs-expected check.
        let bytes = read(CONTENT_ENCRYPTED);
        let target = target_for(CONTENT_ENCRYPTED);
        for n in 0..100u32 {
            let pw = format!("{n:02}");
            assert!(
                !try_password(&bytes, &pw, target.as_ref()).unwrap(),
                "false positive (target path) for {pw:?}"
            );
            assert!(
                !try_password(&bytes, &pw, None).unwrap(),
                "false positive (fallback path) for {pw:?}"
            );
        }
    }

    #[test]
    fn target_picks_smallest_non_solid_entry() {
        // large.txt is listed first but small.txt (5 bytes) must be chosen.
        let target = target_for(MULTI_FILE).expect("multi-file archive has a content entry");
        assert_eq!(target.name, "small.txt");
        assert_eq!(target.size, 5);
    }

    #[test]
    fn multi_file_password_check() {
        let bytes = read(MULTI_FILE);
        let target = target_for(MULTI_FILE);
        assert!(try_password(&bytes, "abc", target.as_ref()).unwrap());
        assert!(!try_password(&bytes, "abd", target.as_ref()).unwrap());
    }

    #[test]
    fn signature_detection() {
        assert!(has_sevenz_signature(&read(CONTENT_ENCRYPTED)));
        assert!(!has_sevenz_signature(b"PK\x03\x04 not 7z"));
        assert!(!has_sevenz_signature(b"7z")); // too short
    }

    #[test]
    fn validate_accepts_encrypted_archive() {
        assert!(validate_sevenz(Path::new(CONTENT_ENCRYPTED)).is_ok());
        assert!(validate_sevenz(Path::new(HEADER_ENCRYPTED)).is_ok());
    }

    #[test]
    fn validate_rejects_non_sevenz() {
        // a zip fixture is not a 7z archive
        let result = validate_sevenz(Path::new("test-files/3.test.txt.zip"));
        assert!(matches!(result, Err(FinderError::InvalidSevenZip { .. })));
    }

    #[test]
    fn encrypted_entry_is_targeted_among_plain_ones() {
        // plain.txt is smaller than the encrypted secret.txt
        let archive = validate_sevenz(Path::new("test-files/abc.mixed.7z")).unwrap();
        assert_eq!(archive.target.as_ref().unwrap().name, "secret.txt");
        let mut verifier = SevenZipVerifier(&archive);
        assert!(verifier.check(b"abc").unwrap());
        assert!(!verifier.check(b"abd").unwrap());
    }

    #[test]
    fn garbage_rejected_by_a_codec_is_a_wrong_password() {
        // PPMd reports the garbage of a wrong key as a generic error
        let archive = validate_sevenz(Path::new("test-files/abc.ppmd.7z")).unwrap();
        let mut verifier = SevenZipVerifier(&archive);
        assert!(verifier.check(b"abc").unwrap());
        assert!(!verifier.check(b"abd").unwrap());
    }

    #[test]
    fn unsupported_codec() {
        // visible in plain headers: refused up front
        let refused = validate_sevenz(Path::new("test-files/abc.unsupported-codec.7z"));
        assert!(matches!(refused, Err(FinderError::InvalidSevenZip { .. })));
        // in encrypted headers: decrypting them is enough to prove the password
        let path = Path::new("test-files/abc.unsupported-codec-hdr.7z");
        let archive = validate_sevenz(path).unwrap();
        let mut verifier = SevenZipVerifier(&archive);
        assert!(verifier.check(b"abc").unwrap());
        assert!(!verifier.check(b"abd").unwrap());
    }

    #[test]
    fn non_utf8_candidates_are_read_as_latin1() {
        assert_eq!(decode_password(b"p\xe9ss"), "p\u{e9}ss");
        assert_eq!(decode_password("p\u{e9}ss".as_bytes()), "p\u{e9}ss");
    }
}
