use crate::odometer::Odometer;
use crate::progress::Progress;
use std::sync::Arc;

/// Number of passwords of exactly `len` characters, `None` if it overflows.
fn checked_space(charset_len: usize, len: usize) -> Option<usize> {
    if charset_len == 1 {
        return Some(1);
    }
    charset_len.checked_pow(u32::try_from(len).ok()?)
}

/// Compute the number of passwords to generate for range [`min_size`, `max_size`].
///
/// Saturates at `usize::MAX`: it is only used for display, the generator stops on
/// the password length.
pub fn password_generator_count(charset_len: usize, min_size: usize, max_size: usize) -> usize {
    if charset_len == 1 {
        return max_size.saturating_add(1).saturating_sub(min_size);
    }
    let mut total: usize = 0;
    for len in min_size..=max_size {
        match checked_space(charset_len, len).and_then(|count| total.checked_add(count)) {
            Some(sum) => total = sum,
            None => return usize::MAX,
        }
    }
    total
}

/// Compute the number of passwords generated from `min_size` up to and including
/// `starting_password`, saturating at `usize::MAX`.
pub fn password_count_already_generated(
    charset: &[char],
    min_size: usize,
    starting_password: &str,
) -> usize {
    let base = charset.len();
    let len = starting_password.chars().count();
    let shorter = if len > min_size {
        password_generator_count(base, min_size, len - 1)
    } else {
        0
    };
    // the starting password read as a base-N number
    let same_length = starting_password.chars().fold(0usize, |value, c| {
        let digit = charset
            .iter()
            .position(|x| *x == c)
            .expect("the starting password was validated against the charset");
        value.saturating_mul(base).saturating_add(digit)
    });
    shorter.saturating_add(same_length).saturating_add(1)
}

pub struct PasswordGenerator {
    charset: Arc<[u8]>,
    /// `None` once the search space is exhausted
    odometer: Option<Odometer>,
    current_len: usize,
    max_size: usize,
    step: usize,
    progress: Progress,
}

impl PasswordGenerator {
    /// Generate every `step`-th password, from position `offset` counted from
    /// `starting_password` or else from the first password of `min_size`.
    pub fn new(
        charset: &[char],
        min_size: usize,
        max_size: usize,
        starting_password: Option<&str>,
        offset: usize,
        step: usize,
        progress: Progress,
    ) -> Self {
        let from = starting_password.map_or_else(String::new, |s| format!(" starting from {s}"));
        progress.println(format!(
            "Generating passwords with length from {min_size} to {max_size}{from} for charset with length {}\n{}",
            charset.len(),
            charset.iter().collect::<String>()
        ));

        let bytes: Arc<[u8]> = charset.iter().map(|&c| c as u8).collect();
        let current_len = starting_password.map_or(min_size, str::len);
        let charsets = vec![bytes.clone(); current_len];
        let odometer = match starting_password {
            Some(password) => Odometer::starting_at(charsets, password.as_bytes())
                .expect("the starting password was validated against the charset"),
            None => Odometer::new(charsets),
        };
        let mut generator = Self {
            charset: bytes,
            odometer: Some(odometer),
            current_len,
            max_size,
            step,
            progress,
        };
        generator.announce_length();
        generator.advance(offset);
        generator
    }

    fn announce_length(&self) {
        let len = self.current_len;
        let possibilities = checked_space(self.charset.len(), len)
            .map_or_else(|| format!("over {}", usize::MAX), |count| count.to_string());
        self.progress.println(format!(
            "Starting search space for password length {len} ({possibilities} possibilities)"
        ));
    }

    /// Write the next password to `buffer`; `false` once there are none left.
    pub fn next_into(&mut self, buffer: &mut Vec<u8>) -> bool {
        let Some(odometer) = &self.odometer else {
            return false;
        };
        buffer.clear();
        buffer.extend_from_slice(odometer.password());
        self.advance(self.step);
        true
    }

    fn advance(&mut self, step: usize) {
        let mut remaining = step;
        while let Some(odometer) = &mut self.odometer {
            let Err(overflow) = odometer.advance(remaining) else {
                return;
            };
            // Past the last password of this length: carry on with the next one.
            remaining = overflow;
            self.odometer = None;
            if self.current_len < self.max_size {
                self.current_len += 1;
                self.odometer = Some(Odometer::new(vec![self.charset.clone(); self.current_len]));
                self.announce_length();
            }
        }
    }
}

impl Iterator for PasswordGenerator {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut password = Vec::new();
        self.next_into(&mut password).then_some(password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charsets::charset_lowercase_letters;
    use std::fs;

    fn generate(
        charset: &[char],
        min_size: usize,
        max_size: usize,
        starting_password: Option<&str>,
    ) -> PasswordGenerator {
        let progress = Progress::hidden();
        PasswordGenerator::new(
            charset,
            min_size,
            max_size,
            starting_password,
            0,
            1,
            progress,
        )
    }

    #[test]
    fn generate_password_max_size_two() {
        let mut iter = generate(&['a', 'b', 'c'], 1, 2, None);
        assert_eq!(iter.next(), Some(b"a".to_vec()));
        assert_eq!(iter.next(), Some(b"b".to_vec()));
        assert_eq!(iter.next(), Some(b"c".to_vec()));
        assert_eq!(iter.next(), Some(b"aa".to_vec()));
        assert_eq!(iter.next(), Some(b"ab".to_vec()));
        assert_eq!(iter.next(), Some(b"ac".to_vec()));
        assert_eq!(iter.next(), Some(b"ba".to_vec()));
        assert_eq!(iter.next(), Some(b"bb".to_vec()));
        assert_eq!(iter.next(), Some(b"bc".to_vec()));
        assert_eq!(iter.next(), Some(b"ca".to_vec()));
        assert_eq!(iter.next(), Some(b"cb".to_vec()));
        assert_eq!(iter.next(), Some(b"cc".to_vec()));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn generate_password_max_size_two_starting_from() {
        let mut iter = generate(&['a', 'b', 'c'], 1, 2, Some("bb"));
        assert_eq!(iter.next(), Some(b"bb".to_vec()));
        assert_eq!(iter.next(), Some(b"bc".to_vec()));
        assert_eq!(iter.next(), Some(b"ca".to_vec()));
        assert_eq!(iter.next(), Some(b"cb".to_vec()));
        // The last password of the search space must not be skipped.
        assert_eq!(iter.next(), Some(b"cc".to_vec()));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn generate_password_starting_from_last_password() {
        let mut iter = generate(&['a', 'b', 'c'], 1, 2, Some("cc"));
        assert_eq!(iter.next(), Some(b"cc".to_vec()));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn generate_password_starting_from_saturated_search_space() {
        // 95^10 exceeds usize::MAX, so both the total and the already generated
        // counts saturate; the generator must still continue past the first password.
        let charset: Vec<char> = (b' '..=b'~').map(char::from).collect();
        let mut iter = generate(&charset, 10, 10, Some("password00"));
        assert_eq!(iter.next(), Some(b"password00".to_vec()));
        assert_eq!(iter.next(), Some(b"password01".to_vec()));
        assert_eq!(iter.next(), Some(b"password02".to_vec()));
    }

    #[test]
    fn test_already_generated_count() {
        let count = password_count_already_generated(&['a', 'b', 'c'], 1, "a");
        assert_eq!(count, 1);
        let count = password_count_already_generated(&['a', 'b', 'c'], 1, "b");
        assert_eq!(count, 2);
        let count = password_count_already_generated(&['a', 'b', 'c'], 1, "c");
        assert_eq!(count, 3);
        let count = password_count_already_generated(&['a', 'b', 'c'], 1, "aa");
        assert_eq!(count, 4);
        let count = password_count_already_generated(&['a', 'b', 'c'], 1, "bb");
        assert_eq!(count, 8);
        let count = password_count_already_generated(&['a', 'b', 'c', 'd'], 1, "abcd");
        assert_eq!(count, 112);
        let charset: Vec<char> = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            .chars()
            .collect();
        let count = password_count_already_generated(&charset, 1, "abcd");
        assert_eq!(count, 246_206);
    }

    #[test]
    fn generate_password_min_max_size_two() {
        let mut iter = generate(&['a', 'b', 'c'], 2, 2, None);
        assert_eq!(iter.next(), Some(b"aa".to_vec()));
        assert_eq!(iter.next(), Some(b"ab".to_vec()));
        assert_eq!(iter.next(), Some(b"ac".to_vec()));
        assert_eq!(iter.next(), Some(b"ba".to_vec()));
        assert_eq!(iter.next(), Some(b"bb".to_vec()));
        assert_eq!(iter.next(), Some(b"bc".to_vec()));
        assert_eq!(iter.next(), Some(b"ca".to_vec()));
        assert_eq!(iter.next(), Some(b"cb".to_vec()));
        assert_eq!(iter.next(), Some(b"cc".to_vec()));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn password_count_single_length() {
        assert_eq!(password_generator_count(3, 1, 1), 3);
        assert_eq!(password_generator_count(26, 1, 1), 26);
        assert_eq!(password_generator_count(10, 3, 3), 1000);
    }

    #[test]
    fn password_count_saturates_on_overflow() {
        // 95^20 vastly exceeds usize::MAX; it must saturate, not wrap to a small
        // value (which would make the generator stop early and miss passwords).
        assert_eq!(password_generator_count(95, 1, 20), usize::MAX);
    }

    #[test]
    fn already_generated_count_saturates_on_overflow() {
        let charset: Vec<char> = (0..95u8).map(|b| (b + 32) as char).collect();
        let starting: String = std::iter::repeat_n('~', 20).collect();
        // No panic / wrap; the value is clamped to usize::MAX.
        assert_eq!(
            password_count_already_generated(&charset, 1, &starting),
            usize::MAX
        );
    }

    #[test]
    fn password_count_range() {
        // charset size 3, lengths 1-2: 3 + 9 = 12
        assert_eq!(password_generator_count(3, 1, 2), 12);
        // charset size 2, lengths 1-3: 2 + 4 + 8 = 14
        assert_eq!(password_generator_count(2, 1, 3), 14);
    }

    #[test]
    fn generate_password_single_char_charset() {
        let mut iter = generate(&['a'], 1, 3, None);
        assert_eq!(iter.next(), Some(b"a".to_vec()));
        assert_eq!(iter.next(), Some(b"aa".to_vec()));
        assert_eq!(iter.next(), Some(b"aaa".to_vec()));
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn oversized_length_does_not_overflow() {
        // 62^11 exceeds usize::MAX
        let charset: Vec<char> = ('0'..='9').chain('A'..='Z').chain('a'..='z').collect();
        assert_eq!(checked_space(62, 11), None);
        assert_eq!(
            generate(&charset, 11, 11, None).nth(1),
            Some(b"00000000001".to_vec())
        );
    }

    #[test]
    fn generate_password_large() {
        let mut iter = generate(&charset_lowercase_letters(), 1, 3, None);
        let gold_path = "test-files/generated-passwords-lowercase.txt";
        let gold = fs::read_to_string(gold_path).expect("gold file not found!");
        for (i1, l1) in gold.lines().enumerate() {
            let l2 = iter.next().unwrap();
            let l2_str = String::from_utf8(l2).unwrap();
            if l1.trim_end() != l2_str.trim_end() {
                eprintln!("## GOLD line {} ##", i1 + 1);
                eprintln!("{}", l1.trim_end());
                eprintln!("## ACTUAL ##");
                eprintln!("{}", l2_str.trim_end());
                eprintln!("#####");
                assert_eq!(l1, l2_str);
            }
        }
    }
}
