use crate::finder_errors::FinderError;
use crate::verifier::Verifier;
use crate::zipcrypto::ZipCryptoFilter;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zip::result::ZipError;
use zip::{CompressionMethod, ZipArchive};

// WinZip-AES appends a 10-byte HMAC-SHA1-80 authentication code after the
// ciphertext (https://www.winzip.com/win/en/aes_info.html).
const AES_AUTH_CODE_LEN: usize = 10;
const AES_VERIFIER_LEN: usize = 2;
const AES_PBKDF2_ITERATIONS: u32 = 1000;

/// How many entries to show when listing the archive in an error message.
const MAX_LISTED_ENTRIES: usize = 20;

#[derive(Clone, Debug)]
pub struct AesInfo {
    pub aes_key_length: usize,
    pub verification_value: [u8; AES_VERIFIER_LEN],
    pub salt: Vec<u8>,
    /// Authentication code of the target entry, captured only when that entry
    /// has no ciphertext (a zero-length encrypted file). The `zip` reader skips
    /// HMAC verification for empty entries, leaving only the 2-byte verifier,
    /// which false-accepts 1 password in 65 536, so [`AesVerifier`] checks this
    /// code itself instead. `None` for non-empty entries, which the reader
    /// authenticates correctly on its own.
    pub empty_entry_auth: Option<[u8; AES_AUTH_CODE_LEN]>,
}

impl AesInfo {
    /// The derived key is `encryption key | HMAC key | verifier`.
    const fn derived_key_length(&self) -> usize {
        2 * self.aes_key_length + AES_VERIFIER_LEN
    }
}

#[derive(Clone, Debug)]
pub enum ZipEncryption {
    /// Holds the whole archive, which is accessed for every candidate.
    ZipCrypto(Arc<[u8]>),
    Aes(AesInfo),
}

/// The encrypted entry that candidates are checked against.
#[derive(Debug)]
pub struct ZipTarget {
    pub path: PathBuf,
    pub file_number: usize,
    pub file_name: String,
    pub encryption: ZipEncryption,
}

/// Whether an entry can be used to check passwords.
enum EntryStatus {
    Usable,
    NotEncrypted,
    /// ZipCrypto has a single check byte, so without content to verify, 1 wrong
    /// password in 256 would be accepted.
    EmptyZipCrypto,
    UnsupportedCompression(CompressionMethod),
}

impl EntryStatus {
    fn of(archive: &mut ZipArchive<File>, index: usize) -> Result<Self, FinderError> {
        let (encrypted, empty, compression) = {
            let entry = archive.by_index_raw(index)?;
            (entry.encrypted(), entry.size() == 0, entry.compression())
        };
        Ok(if !encrypted {
            Self::NotEncrypted
        } else if !is_supported(compression) {
            Self::UnsupportedCompression(compression)
        } else if empty && archive.get_aes_verification_key_and_salt(index)?.is_none() {
            Self::EmptyZipCrypto
        } else {
            Self::Usable
        })
    }

    fn into_error(self, name: &str) -> Option<FinderError> {
        let reason = match self {
            Self::Usable => return None,
            Self::NotEncrypted => "is not encrypted".to_string(),
            Self::EmptyZipCrypto => {
                "is empty, which is not enough to verify a ZipCrypto password".to_string()
            }
            Self::UnsupportedCompression(method) => {
                format!("uses an unsupported compression method ({method:?})")
            }
        };
        Some(FinderError::invalid_zip(format!("file '{name}' {reason}")))
    }
}

/// Whether the `zip` crate can decompress `method`. Its own list,
/// `SUPPORTED_COMPRESSION_METHODS`, leaves out LZMA, which it does decompress.
#[allow(deprecated)] // only constructing the variant is discouraged
const fn is_supported(method: CompressionMethod) -> bool {
    !matches!(method, CompressionMethod::Unsupported(_))
}

impl ZipTarget {
    /// Open the archive and pick the entry to attack: `file_number` if given,
    /// otherwise the first one that passwords can be checked against.
    pub fn open(path: &Path, file_number: Option<usize>) -> Result<Self, FinderError> {
        let mut archive = ZipArchive::new(File::open(path)?)?;
        let file_number = match file_number {
            Some(index) => {
                check_explicit_entry(&mut archive, index)?;
                index
            }
            None => find_usable_entry(&mut archive)?,
        };
        let encryption = match archive.get_aes_verification_key_and_salt(file_number)? {
            Some(info) => {
                let aes_key_length = info.aes_mode.key_length();
                ZipEncryption::Aes(AesInfo {
                    aes_key_length,
                    verification_value: info.verification_value,
                    salt: info.salt,
                    empty_entry_auth: read_empty_entry_auth(
                        &mut archive,
                        path,
                        file_number,
                        aes_key_length,
                    ),
                })
            }
            None => ZipEncryption::ZipCrypto(std::fs::read(path)?.into()),
        };
        Ok(Self {
            path: path.to_path_buf(),
            file_number,
            file_name: entry_name(&archive, file_number),
            encryption,
        })
    }
}

fn entry_name<R: Read + Seek>(archive: &ZipArchive<R>, index: usize) -> String {
    archive
        .name_for_index(index)
        .and_then(Result::ok)
        .map_or_else(|| "<unknown>".to_string(), |name| name.into_owned())
}

fn check_explicit_entry(archive: &mut ZipArchive<File>, index: usize) -> Result<(), FinderError> {
    if index >= archive.len() {
        return Err(FinderError::cli(format!(
            "'--file-number' {index} is out of range\n{}",
            format_archive_listing(archive)
        )));
    }
    let name = entry_name(archive, index);
    EntryStatus::of(archive, index)?
        .into_error(&name)
        .map_or(Ok(()), Err)
}

fn find_usable_entry(archive: &mut ZipArchive<File>) -> Result<usize, FinderError> {
    // why the first unusable entry was passed over
    let mut unusable = None;
    for index in 0..archive.len() {
        let error = match EntryStatus::of(archive, index) {
            Ok(EntryStatus::Usable) => return Ok(index),
            Ok(EntryStatus::NotEncrypted) => None,
            Ok(status) => status.into_error(&entry_name(archive, index)),
            // a corrupt entry does not prevent using another one
            Err(e) => Some(e),
        };
        unusable = unusable.or(error);
    }
    Err(unusable.unwrap_or_else(|| {
        FinderError::invalid_zip(format!(
            "no encrypted file found in archive\n{}",
            format_archive_listing(archive)
        ))
    }))
}

/// List the first entries of the archive for diagnostics.
fn format_archive_listing(archive: &mut ZipArchive<File>) -> String {
    let total = archive.len();
    let mut lines = vec![format!("Archive contents ({total} files):")];
    for index in 0..total.min(MAX_LISTED_ENTRIES) {
        let name = entry_name(archive, index);
        let kind = if name.ends_with('/') { "dir" } else { "file" };
        let encrypted = archive.by_index_raw(index).is_ok_and(|e| e.encrypted());
        let suffix = if encrypted { ", encrypted" } else { "" };
        lines.push(format!("  [{index}] {name} ({kind}{suffix})"));
    }
    if total > MAX_LISTED_ENTRIES {
        lines.push(format!(
            "  ... and {} more files",
            total - MAX_LISTED_ENTRIES
        ));
    }
    lines.join("\n")
}

/// Read the 10-byte authentication code of `index` when it is an empty (no
/// ciphertext) AES entry; returns `None` otherwise. The entry layout is
/// `salt | 2-byte verifier | ciphertext | 10-byte auth`, and the salt length is
/// half the AES key length (8/12/16 bytes for AES-128/192/256).
fn read_empty_entry_auth(
    archive: &mut ZipArchive<File>,
    file_path: &Path,
    index: usize,
    aes_key_length: usize,
) -> Option<[u8; AES_AUTH_CODE_LEN]> {
    let header_len = (aes_key_length / 2 + AES_VERIFIER_LEN) as u64;
    let (data_start, compressed_size) = {
        let raw = archive.by_index_raw(index).ok()?;
        (raw.data_start()?, raw.compressed_size())
    };
    // Only the ciphertext-less case needs help; the reader authenticates the rest.
    if compressed_size != header_len + AES_AUTH_CODE_LEN as u64 {
        return None;
    }
    let mut file = File::open(file_path).ok()?;
    file.seek(SeekFrom::Start(data_start + header_len)).ok()?;
    let mut auth = [0u8; AES_AUTH_CODE_LEN];
    file.read_exact(&mut auth).ok()?;
    Some(auth)
}

/// Decrypt the whole entry, so that its checksum or authentication code is
/// verified. The up-front password check alone accepts wrong passwords.
fn decrypts<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    file_number: usize,
    password: &[u8],
) -> Result<bool, FinderError> {
    match archive.by_index_decrypt(file_number, password) {
        Err(ZipError::InvalidPassword) => Ok(false),
        Err(e) => Err(e.into()),
        Ok(mut entry) => {
            let size = entry.size();
            // A read error means garbage: the password check was a collision.
            Ok(matches!(io::copy(&mut entry, &mut io::sink()), Ok(read) if read == size))
        }
    }
}

pub struct ZipCryptoVerifier {
    archive: ZipArchive<Cursor<Arc<[u8]>>>,
    file_number: usize,
    filter: Option<ZipCryptoFilter>,
}

impl ZipCryptoVerifier {
    pub fn new(archive_bytes: Arc<[u8]>, file_number: usize) -> Result<Self, FinderError> {
        Ok(Self {
            filter: ZipCryptoFilter::read(Cursor::new(archive_bytes.clone()), file_number),
            archive: ZipArchive::new(Cursor::new(archive_bytes))?,
            file_number,
        })
    }
}

/// How many ZipCrypto candidates are filtered side by side.
const ZIPCRYPTO_LANES: usize = 4;

impl Verifier for ZipCryptoVerifier {
    const BATCH_SIZE: usize = 16 * ZIPCRYPTO_LANES;

    fn check(&mut self, password: &[u8]) -> Result<bool, FinderError> {
        decrypts(&mut self.archive, self.file_number, password)
    }

    fn find_match(&mut self, candidates: &[Vec<u8>]) -> Result<Option<usize>, FinderError> {
        let (groups, rest) = candidates.as_chunks::<ZIPCRYPTO_LANES>();
        for (group_index, group) in groups.iter().enumerate() {
            let accepted = match &self.filter {
                Some(filter) => filter.accepts_each(group.each_ref().map(Vec::as_slice)),
                None => [true; ZIPCRYPTO_LANES],
            };
            for (lane, candidate) in group.iter().enumerate() {
                if accepted[lane] && self.check(candidate)? {
                    return Ok(Some(group_index * ZIPCRYPTO_LANES + lane));
                }
            }
        }
        for (index, candidate) in rest.iter().enumerate() {
            if self.check(candidate)? {
                return Ok(Some(groups.len() * ZIPCRYPTO_LANES + index));
            }
        }
        Ok(None)
    }
}

pub struct AesVerifier {
    archive: ZipArchive<BufReader<File>>,
    file_number: usize,
    info: AesInfo,
}

impl AesVerifier {
    pub fn new(path: &Path, file_number: usize, info: AesInfo) -> Result<Self, FinderError> {
        Ok(Self {
            archive: ZipArchive::new(BufReader::new(File::open(path)?))?,
            file_number,
            info,
        })
    }

    /// Authenticate an empty entry: HMAC-SHA1-80 over the empty message, keyed
    /// with the second part of the derived key.
    fn authenticates_empty_entry(&self, password: &[u8], expected: &[u8]) -> bool {
        let mut derived_key = vec![0; self.info.derived_key_length()];
        pbkdf2::pbkdf2::<Hmac<Sha1>>(
            password,
            &self.info.salt,
            AES_PBKDF2_ITERATIONS,
            &mut derived_key,
        )
        .expect("PBKDF2 should not fail");
        let key_length = self.info.aes_key_length;
        let mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&derived_key[key_length..2 * key_length])
            .expect("HMAC accepts any key length");
        mac.finalize().into_bytes()[..AES_AUTH_CODE_LEN] == *expected
    }
}

impl Verifier for AesVerifier {
    fn check(&mut self, password: &[u8]) -> Result<bool, FinderError> {
        // Cheap filter, rejects 65 535 wrong candidates out of 65 536.
        let info = &self.info;
        let verifier = pbkdf2_aes_verifier(password, &info.salt, info.derived_key_length());
        if verifier != info.verification_value {
            return Ok(false);
        }
        match &info.empty_entry_auth {
            Some(expected) => Ok(self.authenticates_empty_entry(password, expected)),
            None => decrypts(&mut self.archive, self.file_number, password),
        }
    }
}

/// Derive only the 2-byte WinZip-AES password verifier (the last two bytes of
/// the PBKDF2-HMAC-SHA1 derived key).
///
/// PBKDF2 output blocks are computed independently, and the verifier always sits
/// in the final block, so only that block needs the full 1000-iteration
/// derivation. This avoids materializing the full key (2, 3 or 4 SHA-1 blocks
/// for AES-128/192/256) for the overwhelming majority of candidates, which the
/// cheap verifier comparison then rejects.
fn pbkdf2_aes_verifier(password: &[u8], salt: &[u8], derived_key_len: usize) -> [u8; 2] {
    const H_LEN: usize = 20; // SHA-1 output size
    // Index (1-based) of the last PBKDF2 block, which holds the verifier.
    let block_index = derived_key_len.div_ceil(H_LEN) as u32;
    // Offset of the verifier within that block.
    let offset = (derived_key_len - 2) - (block_index as usize - 1) * H_LEN;

    // PRF keyed on the password; set up the ipad/opad state once and clone it for
    // every iteration, like the pbkdf2 crate does internally.
    let prf =
        <Hmac<Sha1> as KeyInit>::new_from_slice(password).expect("HMAC accepts any key length");

    // U_1 = PRF(salt || INT_BE(block_index))
    let mut mac = prf.clone();
    mac.update(salt);
    mac.update(&block_index.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut t = u; // T = U_1

    // T = U_1 ^ U_2 ^ ... ^ U_c
    for _ in 1..AES_PBKDF2_ITERATIONS {
        let mut mac = prf.clone();
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (t_byte, u_byte) in t.iter_mut().zip(u.iter()) {
            *t_byte ^= *u_byte;
        }
    }

    [t[offset], t[offset + 1]]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checks(path: &str, password: &str) -> bool {
        let target = ZipTarget::open(Path::new(path), None).unwrap();
        // among enough wrong candidates to go through every code path
        let mut candidates: Vec<_> = (0..70u32).map(|n| n.to_string().into_bytes()).collect();
        candidates.insert(37, password.as_bytes().to_vec());
        let found = match target.encryption {
            ZipEncryption::ZipCrypto(bytes) => ZipCryptoVerifier::new(bytes, target.file_number)
                .unwrap()
                .find_match(&candidates),
            ZipEncryption::Aes(info) => AesVerifier::new(&target.path, target.file_number, info)
                .unwrap()
                .find_match(&candidates),
        }
        .unwrap();
        assert!(matches!(found, None | Some(37)));
        found.is_some()
    }

    fn open_error(path: &str, file_number: Option<usize>) -> String {
        ZipTarget::open(Path::new(path), file_number)
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn every_encryption_accepts_only_the_right_password() {
        for name in [
            "zipcrypto",
            "zipcrypto-crc",
            "aes128",
            "aes192",
            "aes256",
            "parent-path",
            "lzma",
        ] {
            let path = format!("test-files/abc.{name}.zip");
            assert!(checks(&path, "abc"), "{path}");
            for wrong in ["", "ab", "abd"] {
                assert!(!checks(&path, wrong), "{path} {wrong:?}");
            }
        }
    }

    #[test]
    fn empty_zipcrypto_entry_is_refused() {
        let error = open_error("test-files/abc.empty-zipcrypto.zip", None);
        assert!(error.contains("is empty"), "{error}");
    }

    #[test]
    fn empty_zipcrypto_entry_is_passed_over() {
        // the empty entry comes first, but a usable one follows
        let path = Path::new("test-files/abc.empty-first-zipcrypto.zip");
        assert_eq!(ZipTarget::open(path, None).unwrap().file_number, 1);
        assert!(ZipTarget::open(path, Some(0)).is_err());
    }

    #[test]
    fn corrupt_entry_is_passed_over() {
        let path = Path::new("test-files/abc.corrupt-first.zip");
        assert_eq!(ZipTarget::open(path, None).unwrap().file_number, 1);
        assert!(ZipTarget::open(path, Some(0)).is_err());
        assert!(checks("test-files/abc.corrupt-first.zip", "abc"));
    }

    #[test]
    fn unsupported_compression_is_refused() {
        let error = open_error("test-files/abc.unsupported-method.zip", None);
        assert!(error.contains("Unsupported(97)"), "{error}");
    }

    #[test]
    fn explicit_file_number_is_honoured() {
        let path = "test-files/multi-file-with-dir.zip";
        assert!(ZipTarget::open(Path::new(path), Some(1)).is_ok());
        assert!(open_error(path, Some(0)).contains("is not encrypted"));
        let out_of_range = open_error(path, Some(99));
        assert!(out_of_range.contains("out of range"), "{out_of_range}");
        assert!(out_of_range.contains("[1]"), "{out_of_range}");
    }

    #[test]
    fn verifier_matches_full_pbkdf2_derivation() {
        // The fast single-block verifier must equal the last two bytes of the
        // full derived key for every AES key length (16/24/32 -> dkLen 34/50/66).
        let salt = b"0123456789abcdef";
        for aes_key_length in [16usize, 24, 32] {
            let derived_key_len = 2 * aes_key_length + 2;
            for password in [b"abc".as_slice(), b"", b"a-longer-password-123"] {
                let mut full = vec![0u8; derived_key_len];
                pbkdf2::pbkdf2::<Hmac<Sha1>>(password, salt, 1000, &mut full).unwrap();
                let expected = [full[derived_key_len - 2], full[derived_key_len - 1]];
                let actual = pbkdf2_aes_verifier(password, salt, derived_key_len);
                assert_eq!(actual, expected, "key_len={aes_key_length} pw={password:?}");
            }
        }
    }
}
