use std::io::{Read, Seek, SeekFrom};
use zip::ZipArchive;

const HEADER_LEN: usize = 12;
const CENTRAL_HEADER_SIGNATURE: [u8; 4] = *b"PK\x01\x02";
/// General purpose flag: sizes and CRC follow the data
const DATA_DESCRIPTOR_FLAG: u16 = 1 << 3;

const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

const fn crc32(crc: u32, byte: u8) -> u32 {
    (crc >> 8) ^ CRC_TABLE[(crc as u8 ^ byte) as usize]
}

#[derive(Clone, Copy)]
struct Keys(u32, u32, u32);

impl Keys {
    #[inline(always)]
    fn update(&mut self, plain: u8) {
        self.0 = crc32(self.0, plain);
        self.1 = self
            .1
            .wrapping_add(self.0 & 0xff)
            .wrapping_mul(0x0808_8405)
            .wrapping_add(1);
        self.2 = crc32(self.2, (self.1 >> 24) as u8);
    }

    #[inline(always)]
    fn stream_byte(&self) -> u8 {
        let base = self.2 as u16 | 2;
        (base.wrapping_mul(base ^ 1) >> 8) as u8
    }
}

/// Checks a password against the encryption header of a ZipCrypto entry, whose
/// last byte is known. This rejects 255 wrong passwords out of 256 without going
/// through the archive.
#[derive(Clone, Debug)]
pub struct ZipCryptoFilter {
    header: [u8; HEADER_LEN],
    check_byte: u8,
}

impl ZipCryptoFilter {
    /// `None` if the entry is not laid out as expected, in which case every
    /// password has to be checked by decrypting the entry.
    pub fn read<R: Read + Seek>(archive_bytes: R, file_number: usize) -> Option<Self> {
        let mut archive = ZipArchive::new(archive_bytes).ok()?;
        let entry = archive.by_index_raw(file_number).ok()?;
        let data_start = entry.data_start()?;
        let central_header_start = entry.central_header_start();
        let crc = entry.crc32();
        let time = entry.last_modified().map_or(0, |time| time.timepart());
        if entry.compressed_size() < HEADER_LEN as u64 {
            return None;
        }
        drop(entry);

        let mut reader = archive.into_inner();
        // signature, version made by, version needed, flags
        let mut central_header = [0; 10];
        reader.seek(SeekFrom::Start(central_header_start)).ok()?;
        reader.read_exact(&mut central_header).ok()?;
        if central_header[..4] != CENTRAL_HEADER_SIGNATURE {
            return None;
        }
        let flags = u16::from_le_bytes([central_header[8], central_header[9]]);
        let check_byte = if flags & DATA_DESCRIPTOR_FLAG == 0 {
            (crc >> 24) as u8
        } else {
            // the CRC was not known yet when the header was written
            (time >> 8) as u8
        };

        let mut header = [0; HEADER_LEN];
        reader.seek(SeekFrom::Start(data_start)).ok()?;
        reader.read_exact(&mut header).ok()?;
        Some(Self { header, check_byte })
    }

    pub fn accepts(&self, password: &[u8]) -> bool {
        let [accepted] = self.accepts_each([password]);
        accepted
    }

    /// Every step of the cipher waits for the previous one, so the CPU is mostly
    /// idle on a single password. Interleaving several keeps it busy.
    #[inline]
    pub fn accepts_each<const N: usize>(&self, passwords: [&[u8]; N]) -> [bool; N] {
        let mut keys = [Keys(0x1234_5678, 0x2345_6789, 0x3456_7890); N];
        // The candidates of a batch nearly always have the same length.
        let common = passwords.iter().map(|p| p.len()).min().unwrap_or(0);
        for position in 0..common {
            for (keys, password) in keys.iter_mut().zip(&passwords) {
                keys.update(password[position]);
            }
        }
        for (keys, password) in keys.iter_mut().zip(&passwords) {
            for &byte in &password[common..] {
                keys.update(byte);
            }
        }
        for cipher in &self.header[..HEADER_LEN - 1] {
            for keys in &mut keys {
                keys.update(cipher ^ keys.stream_byte());
            }
        }
        keys.map(|keys| self.header[HEADER_LEN - 1] ^ keys.stream_byte() == self.check_byte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use zip::result::ZipError;

    #[test]
    fn agrees_with_the_zip_crate() {
        // checked against the modification time, then against the CRC
        for name in ["zipcrypto", "zipcrypto-crc"] {
            let path = format!("test-files/abc.{name}.zip");
            let filter = ZipCryptoFilter::read(File::open(&path).unwrap(), 0).unwrap();
            assert!(filter.accepts(b"abc"));
            let mut archive = ZipArchive::new(File::open(&path).unwrap()).unwrap();
            let mut accepted = 0;
            for n in 0..5_000u32 {
                let password = format!("{n:x}").into_bytes();
                let expected = match archive.by_index_decrypt(0, &password) {
                    Ok(_) => true,
                    Err(ZipError::InvalidPassword) => false,
                    Err(e) => panic!("{e}"),
                };
                assert_eq!(filter.accepts(&password), expected, "{path} {n:x}");
                accepted += u32::from(expected);
            }
            assert!(accepted > 0, "no collision to compare");
        }
    }

    #[test]
    fn interleaving_does_not_change_the_result() {
        let file = File::open("test-files/abc.zipcrypto.zip").unwrap();
        let filter = ZipCryptoFilter::read(file, 0).unwrap();
        for n in 0..2_000u32 {
            // different lengths, with the right password among them
            let passwords = [n.to_string(), format!("{n:b}"), "abc".into(), String::new()];
            let passwords = passwords.each_ref().map(|p| p.as_bytes());
            assert_eq!(
                filter.accepts_each(passwords),
                passwords.map(|p| filter.accepts(p))
            );
        }
    }
}
