use crate::finder_errors::FinderError;
use std::path::{Path, PathBuf};

pub enum CharsetChoice {
    File(PathBuf),
    Preset(String),
}

/// The sorted, duplicate-free, non-empty charset for `charset_choice`.
pub fn charset_from_choice(charset_choice: &CharsetChoice) -> Result<Vec<char>, FinderError> {
    let mut charset = match charset_choice {
        CharsetChoice::File(file_path) => charset_from_file(file_path)?,
        CharsetChoice::Preset(preset) => preset_to_charset(preset)?,
    };
    charset.sort_unstable();
    charset.dedup();
    ensure_ascii(&charset)?;
    if charset.is_empty() {
        return Err(FinderError::cli("the charset is empty"));
    }
    Ok(charset)
}

/// The generators operate one byte per character, so non-ASCII characters cannot
/// be represented faithfully. Reject them with a clear error.
pub fn ensure_ascii(charset: &[char]) -> Result<(), FinderError> {
    match charset.iter().find(|c| !c.is_ascii()) {
        Some(c) => Err(FinderError::cli(format!(
            "charset contains non-ASCII character '{c}'; only ASCII characters are supported"
        ))),
        None => Ok(()),
    }
}

/// Line endings are not part of the charset: most editors append one.
fn charset_from_file(path: &Path) -> Result<Vec<char>, FinderError> {
    let charset = std::fs::read_to_string(path)?;
    Ok(charset
        .chars()
        .filter(|c| !matches!(c, '\n' | '\r'))
        .collect())
}

pub fn preset_to_charset(presets: &str) -> Result<Vec<char>, FinderError> {
    let mut charset = vec![];
    for symbol in presets.chars() {
        let preset = builtin_charset(symbol)
            .ok_or_else(|| FinderError::cli(format!("Unknown charset option '{symbol}'")))?;
        charset.extend(preset);
    }
    Ok(charset)
}

/// The built-in charset behind a `--charset` preset or a `?x` mask token.
pub fn builtin_charset(symbol: char) -> Option<Vec<char>> {
    Some(match symbol {
        'l' => charset_lowercase_letters(),
        'u' => charset_uppercase_letters(),
        'd' => charset_digits(),
        's' => charset_symbols(),
        'a' => [
            charset_lowercase_letters(),
            charset_uppercase_letters(),
            charset_digits(),
            charset_symbols(),
        ]
        .concat(),
        'h' => charset_lowercase_hex(),
        'H' => charset_uppercase_hex(),
        _ => return None,
    })
}

pub fn charset_lowercase_letters() -> Vec<char> {
    ('a'..='z').collect()
}

pub fn charset_uppercase_letters() -> Vec<char> {
    ('A'..='Z').collect()
}

pub fn charset_digits() -> Vec<char> {
    ('0'..='9').collect()
}

/// Printable ASCII that is neither a letter nor a digit, space included.
pub fn charset_symbols() -> Vec<char> {
    (' '..='~').filter(|c| !c.is_ascii_alphanumeric()).collect()
}

pub fn charset_lowercase_hex() -> Vec<char> {
    ('0'..='9').chain('a'..='f').collect()
}

pub fn charset_uppercase_hex() -> Vec<char> {
    ('0'..='9').chain('A'..='F').collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_charset() {
        let charset = preset_to_charset("l").unwrap();
        assert_eq!(charset, charset_lowercase_letters());
        let charset = preset_to_charset("u").unwrap();
        assert_eq!(charset, charset_uppercase_letters());
        let charset = preset_to_charset("d").unwrap();
        assert_eq!(charset, charset_digits());
        let charset = preset_to_charset("s").unwrap();
        assert_eq!(charset, charset_symbols());
        let charset = preset_to_charset("h").unwrap();
        assert_eq!(charset, charset_lowercase_hex());
        let charset = preset_to_charset("H").unwrap();
        assert_eq!(charset, charset_uppercase_hex());
    }

    #[test]
    fn test_combined_charsets() {
        let charset = preset_to_charset("lu").unwrap();
        assert_eq!(
            charset,
            [charset_lowercase_letters(), charset_uppercase_letters()].concat()
        );

        let charset = preset_to_charset("lud").unwrap();
        assert_eq!(
            charset,
            [
                charset_lowercase_letters(),
                charset_uppercase_letters(),
                charset_digits(),
            ]
            .concat()
        );
    }

    #[test]
    fn test_charset_from_file() {
        let charset = charset_from_file(Path::new("test-files/file-charset.txt")).unwrap();
        assert_eq!(
            charset,
            vec![
                'a', '"', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O', 'U', '2', '4', '6', '8', '0',
                '*', '#', '$'
            ]
        );
    }

    #[test]
    fn test_invalid_preset_char() {
        let result = preset_to_charset("x");
        assert!(result.is_err());
    }

    #[test]
    fn test_charset_from_choice_deduplicates() {
        // 'h' (hex: 0-9a-f) and 'd' (digits: 0-9) overlap on digits
        let charset = charset_from_choice(&CharsetChoice::Preset("hd".to_string())).unwrap();
        // charset_from_choice sorts and deduplicates
        let mut expected = charset_lowercase_hex();
        expected.extend(charset_digits());
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(charset, expected);
        assert_eq!(charset.len(), 16); // 0-9 + a-f, no duplicates
    }

    #[test]
    fn ensure_ascii_rejects_non_ascii() {
        assert!(ensure_ascii(&['a', 'b', 'c']).is_ok());
        assert!(ensure_ascii(&['a', 'é', 'c']).is_err());
        assert!(ensure_ascii(&['€']).is_err());
    }

    #[test]
    fn test_charset_from_nonexistent_file() {
        let result = charset_from_file(Path::new("nonexistent-file.txt"));
        assert!(result.is_err());
    }

    #[test]
    fn charset_file_line_ending_is_ignored() {
        let path = std::env::temp_dir().join(format!("zpf-charset-{}.txt", std::process::id()));
        std::fs::write(&path, "abc\r\n").unwrap();
        let charset = charset_from_choice(&CharsetChoice::File(path.clone()));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(charset.unwrap(), vec!['a', 'b', 'c']);
    }

    #[test]
    fn empty_charset_is_rejected() {
        assert!(charset_from_choice(&CharsetChoice::Preset(String::new())).is_err());
    }

    #[test]
    fn printable_preset_covers_printable_ascii() {
        let charset = charset_from_choice(&CharsetChoice::Preset("a".to_string())).unwrap();
        assert_eq!(charset, (' '..='~').collect::<Vec<_>>());
    }
}
