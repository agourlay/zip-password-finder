use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

/// Number of lines in the file.
pub fn password_reader_count(file_path: &Path) -> io::Result<usize> {
    let mut reader = BufReader::new(File::open(file_path)?);
    let mut count = 0;
    while reader.skip_until(b'\n')? != 0 {
        count += 1;
    }
    Ok(count)
}

/// Reads passwords as raw bytes, without assuming that they are valid UTF-8.
pub struct DictionaryReader {
    reader: BufReader<File>,
    /// Lines to skip before the next password
    to_skip: usize,
    step: usize,
}

impl DictionaryReader {
    /// Read every `step`-th line, starting with the one at position `offset`.
    pub fn new(file_path: &Path, offset: usize, step: usize) -> io::Result<Self> {
        Ok(Self {
            reader: BufReader::new(File::open(file_path)?),
            to_skip: offset,
            step,
        })
    }

    fn read_password(&mut self) -> io::Result<Option<Vec<u8>>> {
        for _ in 0..self.to_skip {
            if self.reader.skip_until(b'\n')? == 0 {
                return Ok(None);
            }
        }
        self.to_skip = self.step - 1;

        let mut line = Vec::new();
        if self.reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        if line.last() == Some(&b'\n') {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
        }
        Ok(Some(line))
    }
}

impl Iterator for DictionaryReader {
    type Item = io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.read_password().transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_passwords_from_dictionary() {
        let path = Path::new("test-files/generated-passwords-lowercase.txt");
        let iter = DictionaryReader::new(path, 0, 1).unwrap();
        assert_eq!(iter.count(), 18278);
    }

    #[test]
    fn password_count_matches_iterator_count() {
        let path = Path::new("test-files/generated-passwords-lowercase.txt");
        let count = password_reader_count(path).unwrap();
        assert_eq!(count, 18278);
    }

    #[test]
    fn dictionary_reader_trims_lines() {
        let path = Path::new("test-files/generated-passwords-lowercase.txt");
        let mut iter = DictionaryReader::new(path, 0, 1).unwrap();
        let first = iter.next().unwrap().unwrap();
        // should not contain trailing newline or carriage return
        assert!(!first.ends_with(b"\n"));
        assert!(!first.ends_with(b"\r"));
        assert_eq!(first, b"a");
    }
}
