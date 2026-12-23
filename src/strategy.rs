use crate::password_gen::{
    PasswordGenerator, password_count_already_generated, password_generator_count,
};
use crate::password_mask::{MaskPasswordGenerator, ParsedMask, mask_password_count};
use crate::password_reader::{DictionaryReader, password_reader_count};
use crate::progress::Progress;
use std::io;
use std::path::PathBuf;

/// Where the candidate passwords come from.
#[derive(Clone, Debug)]
pub enum Strategy {
    PasswordFile(PathBuf),
    GenPasswords {
        charset: Vec<char>,
        min_password_len: usize,
        max_password_len: usize,
        starting_password: Option<String>,
    },
    MaskGenPasswords {
        mask: ParsedMask,
    },
}

impl Strategy {
    /// Size of the whole search space, saturating at `usize::MAX`.
    pub fn total(&self) -> io::Result<usize> {
        match self {
            Self::PasswordFile(path) => password_reader_count(path),
            Self::GenPasswords {
                charset,
                min_password_len,
                max_password_len,
                ..
            } => Ok(password_generator_count(
                charset.len(),
                *min_password_len,
                *max_password_len,
            )),
            Self::MaskGenPasswords { mask } => Ok(mask_password_count(mask)),
        }
    }

    /// How many passwords of the search space precede the first candidate.
    pub fn skipped(&self) -> usize {
        match self {
            Self::GenPasswords {
                charset,
                min_password_len,
                starting_password: Some(starting_password),
                ..
            } => {
                // the count includes the starting password, still to be tried
                password_count_already_generated(charset, *min_password_len, starting_password)
                    .saturating_sub(1)
            }
            _ => 0,
        }
    }

    pub fn describe(&self, total: usize) -> Option<String> {
        match self {
            Self::PasswordFile(path) => Some(format!(
                "Using passwords dictionary {path:?} with {total} candidates."
            )),
            Self::MaskGenPasswords { .. } => {
                Some(format!("Using mask attack with {total} candidates."))
            }
            // the generator announces its own progress, length by length
            Self::GenPasswords { .. } => None,
        }
    }

    /// Every `step`-th candidate, starting with the one at position `offset`.
    pub fn candidates(
        &self,
        offset: usize,
        step: usize,
        progress: Progress,
    ) -> io::Result<Candidates> {
        Ok(match self {
            Self::PasswordFile(path) => {
                Candidates::Dictionary(DictionaryReader::new(path, offset, step)?)
            }
            Self::GenPasswords {
                charset,
                min_password_len,
                max_password_len,
                starting_password,
            } => Candidates::Generated(PasswordGenerator::new(
                charset,
                *min_password_len,
                *max_password_len,
                starting_password.as_deref(),
                offset,
                step,
                progress,
            )),
            Self::MaskGenPasswords { mask } => {
                Candidates::Mask(MaskPasswordGenerator::new(mask, offset, step))
            }
        })
    }
}

pub enum Candidates {
    Dictionary(DictionaryReader),
    Generated(PasswordGenerator),
    Mask(MaskPasswordGenerator),
}

impl Candidates {
    /// Write the next candidate to `buffer`; `false` once there are none left.
    pub fn next_into(&mut self, buffer: &mut Vec<u8>) -> io::Result<bool> {
        match self {
            Self::Dictionary(reader) => reader.next_into(buffer),
            Self::Generated(generator) => Ok(generator.next_into(buffer)),
            Self::Mask(generator) => Ok(generator.next_into(buffer)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password_mask::parse_mask;

    fn collect(strategy: &Strategy, offset: usize, step: usize) -> Vec<Vec<u8>> {
        let mut candidates = strategy
            .candidates(offset, step, Progress::hidden())
            .unwrap();
        let mut all = Vec::new();
        let mut buffer = Vec::new();
        while candidates.next_into(&mut buffer).unwrap() {
            all.push(buffer.clone());
        }
        all
    }

    #[test]
    fn workers_partition_every_strategy() {
        let generated = |starting_password: Option<&str>| Strategy::GenPasswords {
            charset: vec!['a', 'b', 'c'],
            min_password_len: 1,
            max_password_len: 4,
            starting_password: starting_password.map(str::to_string),
        };
        let strategies = [
            Strategy::PasswordFile("test-files/7z-dict.txt".into()),
            generated(None),
            generated(Some("cb")),
            Strategy::MaskGenPasswords {
                mask: parse_mask("x?d?h", &[None, None, None, None]).unwrap(),
            },
        ];
        for strategy in strategies {
            let all = collect(&strategy, 0, 1);
            assert_eq!(all.len(), strategy.total().unwrap() - strategy.skipped());
            for workers in [2, 3, 7, 200] {
                for index in 0..workers {
                    let expected: Vec<_> =
                        all.iter().skip(index).step_by(workers).cloned().collect();
                    assert_eq!(collect(&strategy, index, workers), expected);
                }
            }
        }
    }
}
