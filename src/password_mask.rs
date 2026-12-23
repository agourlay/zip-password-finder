use crate::charsets::{builtin_charset, ensure_ascii};
use crate::finder_errors::FinderError;
use crate::odometer::Odometer;
use std::str::Chars;

/// A parsed mask is a sequence of positions, each with its own charset.
#[derive(Clone, Debug)]
pub struct ParsedMask {
    pub positions: Vec<Vec<char>>,
}

/// One element of a mask or of a custom charset definition.
enum Token {
    /// A plain character, or `??` for a literal question mark
    Literal(char),
    /// `?x`
    Reference(char),
}

/// Splits a pattern into tokens; `None` marks a trailing incomplete `?`.
struct Tokens<'a>(Chars<'a>);

impl Iterator for Tokens<'_> {
    type Item = Option<Token>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(match self.0.next()? {
            '?' => self.0.next().map(|c| match c {
                '?' => Token::Literal('?'),
                other => Token::Reference(other),
            }),
            literal => Some(Token::Literal(literal)),
        })
    }
}

/// Parse a custom charset definition string into a charset.
///
/// Custom charset definitions can contain:
/// - Built-in tokens like `?l`, `?d`, `?u`, etc. which expand to their charsets
/// - Literal characters
///
/// For example: `?l?d` expands to lowercase letters + digits,
/// `aeiou` is just those 5 vowels, `?l@#$` is lowercase + @, #, $.
pub fn parse_custom_charset(definition: &str) -> Result<Vec<char>, FinderError> {
    let mut expanded = Vec::new();
    for token in Tokens(definition.chars()) {
        match token {
            Some(Token::Literal(c)) => expanded.push(c),
            Some(Token::Reference(c)) => expanded.extend(builtin_charset(c).ok_or_else(|| {
                FinderError::cli(format!("Unknown token '?{c}' in custom charset definition"))
            })?),
            None => {
                return Err(FinderError::cli(
                    "Custom charset definition ends with incomplete token '?'",
                ));
            }
        }
    }
    if expanded.is_empty() {
        return Err(FinderError::cli("Custom charset definition is empty"));
    }
    ensure_ascii(&expanded)?;

    // deduplicate while preserving order
    let mut charset = Vec::new();
    for c in expanded {
        if !charset.contains(&c) {
            charset.push(c);
        }
    }
    Ok(charset)
}

/// Custom charsets `?1` through `?4`, indexed 0-3.
pub type CustomCharsets = [Option<Vec<char>>; 4];

/// Parse a mask pattern string into a `ParsedMask`.
///
/// Mask tokens:
/// - `?l` = lowercase letters (a-z)
/// - `?u` = uppercase letters (A-Z)
/// - `?d` = digits (0-9)
/// - `?s` = symbols
/// - `?a` = all printable (l+u+d+s)
/// - `?h` = lowercase hex (0-9a-f)
/// - `?H` = uppercase hex (0-9A-F)
/// - `?1`..`?4` = custom charsets
/// - `??` = literal '?'
/// - Any other character = literal
pub fn parse_mask(mask: &str, custom_charsets: &CustomCharsets) -> Result<ParsedMask, FinderError> {
    let mut positions = Vec::new();
    for token in Tokens(mask.chars()) {
        positions.push(match token {
            Some(Token::Literal(c)) => vec![c],
            Some(Token::Reference(c @ '1'..='4')) => {
                let index = c as usize - '1' as usize;
                custom_charsets[index].clone().ok_or_else(|| {
                    FinderError::cli(format!(
                        "Custom charset ?{c} used in mask but --custom-charset-{c} not provided"
                    ))
                })?
            }
            Some(Token::Reference(c)) => builtin_charset(c)
                .ok_or_else(|| FinderError::cli(format!("Unknown mask token '?{c}'")))?,
            None => return Err(FinderError::cli("Mask ends with incomplete token '?'")),
        });
    }
    if positions.is_empty() {
        return Err(FinderError::cli("Mask pattern is empty"));
    }
    // Built-in tokens are ASCII; literal characters in the mask may not be.
    for position in &positions {
        ensure_ascii(position)?;
    }
    Ok(ParsedMask { positions })
}

/// Compute the total number of passwords for a parsed mask, saturating at
/// `usize::MAX`.
pub fn mask_password_count(mask: &ParsedMask) -> usize {
    mask.positions
        .iter()
        .fold(1, |count: usize, p| count.saturating_mul(p.len()))
}

pub struct MaskPasswordGenerator {
    /// `None` once the search space is exhausted
    odometer: Option<Odometer>,
    step: usize,
}

impl MaskPasswordGenerator {
    /// Generate every `step`-th password from position `offset`.
    pub fn new(mask: &ParsedMask, offset: usize, step: usize) -> Self {
        let charsets = mask
            .positions
            .iter()
            .map(|chars| chars.iter().map(|&c| c as u8).collect())
            .collect();
        let mut generator = Self {
            odometer: Some(Odometer::new(charsets)),
            step,
        };
        generator.advance(offset);
        generator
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
        if let Some(odometer) = &mut self.odometer
            && odometer.advance(step).is_err()
        {
            self.odometer = None;
        }
    }
}

impl Iterator for MaskPasswordGenerator {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut password = Vec::new();
        self.next_into(&mut password).then_some(password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_CUSTOM: CustomCharsets = [None, None, None, None];

    #[test]
    fn parse_simple_mask() {
        let mask = parse_mask("?l?d", &NO_CUSTOM).unwrap();
        assert_eq!(mask.positions.len(), 2);
        assert_eq!(mask.positions[0].len(), 26); // lowercase
        assert_eq!(mask.positions[1].len(), 10); // digits
    }

    #[test]
    fn parse_literal_chars() {
        let mask = parse_mask("abc", &NO_CUSTOM).unwrap();
        assert_eq!(mask.positions.len(), 3);
        assert_eq!(mask.positions[0], vec!['a']);
        assert_eq!(mask.positions[1], vec!['b']);
        assert_eq!(mask.positions[2], vec!['c']);
    }

    #[test]
    fn parse_escaped_question_mark() {
        let mask = parse_mask("??", &NO_CUSTOM).unwrap();
        assert_eq!(mask.positions.len(), 1);
        assert_eq!(mask.positions[0], vec!['?']);
    }

    #[test]
    fn parse_mixed_mask() {
        let mask = parse_mask("prefix?d?l", &NO_CUSTOM).unwrap();
        assert_eq!(mask.positions.len(), 8); // 6 literals + 2 tokens
        // first 6 are literals
        assert_eq!(mask.positions[0], vec!['p']);
        assert_eq!(mask.positions[5], vec!['x']);
        // last 2 are charsets
        assert_eq!(mask.positions[6].len(), 10); // digits
        assert_eq!(mask.positions[7].len(), 26); // lowercase
    }

    #[test]
    fn parse_empty_mask_error() {
        assert!(parse_mask("", &NO_CUSTOM).is_err());
    }

    #[test]
    fn parse_incomplete_token_error() {
        assert!(parse_mask("abc?", &NO_CUSTOM).is_err());
    }

    #[test]
    fn parse_unknown_token_error() {
        assert!(parse_mask("?z", &NO_CUSTOM).is_err());
    }

    #[test]
    fn mask_count() {
        let mask = parse_mask("?d?d", &NO_CUSTOM).unwrap();
        assert_eq!(mask_password_count(&mask), 100);
    }

    #[test]
    fn mask_count_with_literal() {
        let mask = parse_mask("a?d", &NO_CUSTOM).unwrap();
        assert_eq!(mask_password_count(&mask), 10);
    }

    #[test]
    fn generate_small_mask() {
        let mask = parse_mask("?d", &NO_CUSTOM).unwrap();
        let passwords: Vec<Vec<u8>> = MaskPasswordGenerator::new(&mask, 0, 1).collect();
        assert_eq!(passwords.len(), 10);
        assert_eq!(passwords[0], b"0");
        assert_eq!(passwords[9], b"9");
    }

    #[test]
    fn generate_two_digit_mask() {
        let mask = parse_mask("?d?d", &NO_CUSTOM).unwrap();
        let passwords: Vec<Vec<u8>> = MaskPasswordGenerator::new(&mask, 0, 1).collect();
        assert_eq!(passwords.len(), 100);
        assert_eq!(passwords[0], b"00");
        assert_eq!(passwords[1], b"01");
        assert_eq!(passwords[9], b"09");
        assert_eq!(passwords[10], b"10");
        assert_eq!(passwords[99], b"99");
    }

    #[test]
    fn generate_literal_prefix_mask() {
        let mask = parse_mask("ab?d", &NO_CUSTOM).unwrap();
        let passwords: Vec<Vec<u8>> = MaskPasswordGenerator::new(&mask, 0, 1).collect();
        assert_eq!(passwords.len(), 10);
        assert_eq!(passwords[0], b"ab0");
        assert_eq!(passwords[9], b"ab9");
    }

    #[test]
    fn generate_all_literals() {
        let mask = parse_mask("hello", &NO_CUSTOM).unwrap();
        let passwords: Vec<Vec<u8>> = MaskPasswordGenerator::new(&mask, 0, 1).collect();
        assert_eq!(passwords.len(), 1);
        assert_eq!(passwords[0], b"hello");
    }

    #[test]
    fn parse_all_token_types() {
        let mask = parse_mask("?l?u?d?s?a?h?H", &NO_CUSTOM).unwrap();
        assert_eq!(mask.positions.len(), 7);
        assert_eq!(mask.positions[0].len(), 26); // lowercase
        assert_eq!(mask.positions[1].len(), 26); // uppercase
        assert_eq!(mask.positions[2].len(), 10); // digits
        assert_eq!(mask.positions[3].len(), 33); // symbols
        assert_eq!(mask.positions[4].len(), 95); // all (26+26+10+33)
        assert_eq!(mask.positions[5].len(), 16); // lowercase hex
        assert_eq!(mask.positions[6].len(), 16); // uppercase hex
    }

    // Custom charset tests

    #[test]
    fn parse_custom_charset_literal() {
        let charset = parse_custom_charset("aeiou").unwrap();
        assert_eq!(charset, vec!['a', 'e', 'i', 'o', 'u']);
    }

    #[test]
    fn parse_custom_charset_with_builtin() {
        let charset = parse_custom_charset("?l?d").unwrap();
        assert_eq!(charset.len(), 36); // 26 lowercase + 10 digits
    }

    #[test]
    fn parse_custom_charset_mixed() {
        let charset = parse_custom_charset("@#?d").unwrap();
        assert_eq!(charset.len(), 12); // @ + # + 10 digits
        assert_eq!(charset[0], '@');
        assert_eq!(charset[1], '#');
    }

    #[test]
    fn parse_custom_charset_deduplicates() {
        let charset = parse_custom_charset("aab").unwrap();
        assert_eq!(charset, vec!['a', 'b']);
    }

    #[test]
    fn parse_custom_charset_empty_error() {
        assert!(parse_custom_charset("").is_err());
    }

    #[test]
    fn parse_custom_charset_incomplete_token_error() {
        assert!(parse_custom_charset("abc?").is_err());
    }

    #[test]
    fn parse_custom_charset_unknown_token_error() {
        assert!(parse_custom_charset("?z").is_err());
    }

    #[test]
    fn parse_custom_charset_escaped_question_mark() {
        let charset = parse_custom_charset("a??b").unwrap();
        assert_eq!(charset, vec!['a', '?', 'b']);
    }

    #[test]
    fn mask_with_custom_charset() {
        let custom: CustomCharsets = [Some(vec!['x', 'y', 'z']), None, None, None];
        let mask = parse_mask("?1?d", &custom).unwrap();
        assert_eq!(mask.positions.len(), 2);
        assert_eq!(mask.positions[0], vec!['x', 'y', 'z']);
        assert_eq!(mask.positions[1].len(), 10); // digits
    }

    #[test]
    fn mask_with_multiple_custom_charsets() {
        let custom: CustomCharsets = [Some(vec!['a', 'b']), Some(vec!['1', '2', '3']), None, None];
        let mask = parse_mask("?1?2", &custom).unwrap();
        let passwords: Vec<Vec<u8>> = MaskPasswordGenerator::new(&mask, 0, 1).collect();
        assert_eq!(passwords.len(), 6); // 2 * 3
        assert_eq!(passwords[0], b"a1");
        assert_eq!(passwords[1], b"a2");
        assert_eq!(passwords[2], b"a3");
        assert_eq!(passwords[3], b"b1");
        assert_eq!(passwords[4], b"b2");
        assert_eq!(passwords[5], b"b3");
    }

    #[test]
    fn mask_with_undefined_custom_charset_error() {
        assert!(parse_mask("?1?d", &NO_CUSTOM).is_err());
    }

    #[test]
    fn mask_custom_charset4() {
        let custom: CustomCharsets = [None, None, None, Some(vec!['!', '@'])];
        let mask = parse_mask("?4", &custom).unwrap();
        assert_eq!(mask.positions[0], vec!['!', '@']);
    }

    #[test]
    fn custom_charset_with_overlapping_builtins_deduplicates() {
        // ?h includes 0-9 and a-f; ?d includes 0-9 — overlap on digits should be deduped
        let charset = parse_custom_charset("?h?d").unwrap();
        assert_eq!(charset.len(), 16); // same as ?h alone since ?d is a subset
    }

    #[test]
    fn custom_charset_rejects_custom_references() {
        // ?1 through ?4 are not valid inside custom charset definitions
        assert!(parse_custom_charset("?1").is_err());
        assert!(parse_custom_charset("?2").is_err());
        assert!(parse_custom_charset("?3").is_err());
        assert!(parse_custom_charset("?4").is_err());
    }

    #[test]
    fn mask_with_all_four_custom_charsets() {
        let custom: CustomCharsets = [
            Some(vec!['a', 'b']),
            Some(vec!['1', '2']),
            Some(vec!['x']),
            Some(vec!['!', '@', '#']),
        ];
        let mask = parse_mask("?1?2?3?4", &custom).unwrap();
        assert_eq!(mask_password_count(&mask), 12); // 2 * 2 * 1 * 3
        let passwords: Vec<Vec<u8>> = MaskPasswordGenerator::new(&mask, 0, 1).collect();
        assert_eq!(passwords.len(), 12);
        assert_eq!(passwords[0], b"a1x!");
        assert_eq!(passwords[11], b"b2x#");
    }

    #[test]
    fn mask_count_saturates_on_overflow() {
        // 20 positions of ?a (95 chars each) overflows usize; it must saturate.
        let mask = parse_mask(&"?a".repeat(20), &NO_CUSTOM).unwrap();
        assert_eq!(mask_password_count(&mask), usize::MAX);
    }

    #[test]
    fn parse_mask_rejects_non_ascii_literal() {
        assert!(parse_mask("abcé", &NO_CUSTOM).is_err());
    }

    #[test]
    fn parse_custom_charset_rejects_non_ascii() {
        assert!(parse_custom_charset("abcé").is_err());
    }

    #[test]
    fn mask_count_with_custom_charset() {
        let custom: CustomCharsets = [Some(vec!['a', 'b', 'c']), None, None, None];
        let mask = parse_mask("?1?1?d", &custom).unwrap();
        assert_eq!(mask_password_count(&mask), 3 * 3 * 10); // 90
    }
}
