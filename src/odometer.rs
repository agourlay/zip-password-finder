use std::sync::Arc;

/// A fixed-length password whose positions each cycle through their own charset,
/// the rightmost one fastest.
///
/// It can advance by any number of steps in one go, so that a worker reaches its
/// next candidate without generating the ones that belong to other workers.
pub struct Odometer {
    charsets: Vec<Arc<[u8]>>,
    digits: Vec<usize>,
    password: Vec<u8>,
}

impl Odometer {
    /// Start at the first password. Charsets must not be empty.
    pub fn new(charsets: Vec<Arc<[u8]>>) -> Self {
        Self {
            digits: vec![0; charsets.len()],
            password: charsets.iter().map(|charset| charset[0]).collect(),
            charsets,
        }
    }

    /// Start at `password`; `None` if it does not fit the charsets.
    pub fn starting_at(charsets: Vec<Arc<[u8]>>, password: &[u8]) -> Option<Self> {
        if charsets.len() != password.len() {
            return None;
        }
        let digits = charsets
            .iter()
            .zip(password)
            .map(|(charset, byte)| charset.iter().position(|b| b == byte))
            .collect::<Option<_>>()?;
        Some(Self {
            charsets,
            digits,
            password: password.to_vec(),
        })
    }

    pub fn password(&self) -> &[u8] {
        &self.password
    }

    /// Move `step` passwords forward.
    ///
    /// Returns `Err(overflow)` when that goes past the last password, where
    /// `overflow` is how far past the end it landed (0 = right after the last).
    pub fn advance(&mut self, step: usize) -> Result<(), usize> {
        let mut carry = step;
        for (i, charset) in self.charsets.iter().enumerate().rev() {
            if carry == 0 {
                return Ok(());
            }
            let base = charset.len();
            // `carry % base` first, so that the sum cannot overflow
            let mut digit = self.digits[i] + carry % base;
            carry /= base;
            if digit >= base {
                digit -= base;
                carry += 1;
            }
            self.digits[i] = digit;
            self.password[i] = charset[digit];
        }
        if carry == 0 {
            return Ok(());
        }

        // The digits wrapped `carry` times. Everything below is bounded by
        // `step`, so it cannot overflow.
        let bases = || self.charsets.iter().map(|charset| charset.len());
        let wrapped = self
            .digits
            .iter()
            .zip(bases())
            .fold(0, |acc, (digit, base)| acc * base + digit);
        let full_cycles = if carry > 1 {
            (carry - 1) * bases().product::<usize>()
        } else {
            0
        };
        Err(full_cycles + wrapped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn odometer(charsets: &[&[u8]]) -> Odometer {
        Odometer::new(charsets.iter().map(|c| Arc::from(*c)).collect())
    }

    #[test]
    fn jumping_matches_single_steps() {
        let charsets: [&[u8]; 3] = [b"ab", b"xyz", b"0123"];
        let mut walker = odometer(&charsets);
        let mut all = vec![walker.password().to_vec()];
        while walker.advance(1).is_ok() {
            all.push(walker.password().to_vec());
        }
        assert_eq!(all.len(), 24);
        for start in 0..24 {
            for step in 0..80 {
                let mut o = odometer(&charsets);
                o.advance(start).unwrap();
                match o.advance(step) {
                    Ok(()) => assert_eq!(o.password(), all[start + step]),
                    Err(overflow) => assert_eq!(overflow, start + step - 24),
                }
            }
        }
    }

    #[test]
    fn huge_spaces_and_steps_do_not_overflow() {
        let big: Vec<&[u8]> = vec![b"0123456789"; 40];
        let mut o = odometer(&big);
        o.advance(usize::MAX).unwrap();
        assert!(o.password().ends_with(usize::MAX.to_string().as_bytes()));
        assert_eq!(
            odometer(&[b"a", b"a"]).advance(usize::MAX),
            Err(usize::MAX - 1)
        );
    }

    #[test]
    fn starting_at_rejects_foreign_passwords() {
        let charsets = || vec![Arc::from(b"abc".as_slice()); 2];
        assert_eq!(
            Odometer::starting_at(charsets(), b"bc").unwrap().password(),
            b"bc"
        );
        assert!(Odometer::starting_at(charsets(), b"bz").is_none());
        assert!(Odometer::starting_at(charsets(), b"b").is_none());
    }
}
