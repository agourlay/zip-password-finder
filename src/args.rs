use crate::charsets::{CharsetChoice, charset_from_choice};
use crate::finder_errors::FinderError;
use crate::output::OutputMode;
use crate::password_mask::{CustomCharsets, parse_custom_charset, parse_mask};
use crate::strategy::Strategy;
use clap::parser::ValueSource;
use clap::{Arg, ArgAction, ArgMatches, Command};
use clap::{crate_authors, crate_name, crate_version, value_parser};
use std::path::{Path, PathBuf};

/// Default for `--max-password-len`, raised when the other options need more.
const DEFAULT_MAX_PASSWORD_LEN: &str = "6";

const CUSTOM_CHARSET_IDS: [&str; 4] = [
    "customCharset1",
    "customCharset2",
    "customCharset3",
    "customCharset4",
];

fn command() -> Command {
    Command::new(crate_name!())
        .version(crate_version!())
        .author(crate_authors!("\n"))
        .about("Find the password of protected ZIP and 7z archives")
        .arg(
            Arg::new("inputFile")
                .help("path to the zip or 7z input file")
                .value_parser(value_parser!(PathBuf))
                .value_name("file")
                .index(1)
                .required(true),
        )
        .arg(
            Arg::new("workers")
                .value_parser(value_parser!(usize))
                .help("number of workers [default: number of physical CPU cores]")
                .value_name("count")
                .long("workers")
                .short('w')
                .num_args(1)
                .required(false),
        )
        .arg(
            Arg::new("passwordDictionary")
                .help("path to a password dictionary file")
                .value_parser(value_parser!(PathBuf))
                .value_name("file")
                .long("password-dictionary")
                .alias("passwordDictionary")
                .short('p')
                .num_args(1)
                .required(false),
        )
        .arg(
            Arg::new("charset")
                .help("charset preset(s) to combine for brute force")
                .long_help(
                    "charset preset(s) to combine for brute force:\n  \
                     l  lowercase [a-z]\n  \
                     u  uppercase [A-Z]\n  \
                     d  digits [0-9]\n  \
                     h  lowercase hex [0-9a-f]\n  \
                     H  uppercase hex [0-9A-F]\n  \
                     s  symbols\n  \
                     a  all printable (luds)\n\
                     Combine several, e.g. 'lud' = lowercase + uppercase + digits.",
                )
                .value_name("preset")
                .long("charset")
                .short('c')
                .conflicts_with_all(["passwordDictionary", "mask", "charsetFile"])
                .default_value("lud")
                .required(false),
        )
        .arg(
            Arg::new("charsetFile")
                .help("path to a charset file")
                .value_parser(value_parser!(PathBuf))
                .value_name("file")
                .long("charset-file")
                .alias("charsetFile")
                .num_args(1)
                .conflicts_with_all(["passwordDictionary", "mask"])
                .required(false),
        )
        .arg(
            Arg::new("minPasswordLen")
                .value_parser(value_parser!(u16).range(1..))
                .help("minimum password length")
                .value_name("len")
                .long("min-password-len")
                .alias("minPasswordLen")
                .num_args(1)
                .conflicts_with_all(["passwordDictionary", "mask"])
                .default_value("1")
                .required(false),
        )
        .arg(
            Arg::new("maxPasswordLen")
                .value_parser(value_parser!(u16).range(1..))
                .help("maximum password length")
                .value_name("len")
                .long("max-password-len")
                .alias("maxPasswordLen")
                .num_args(1)
                .conflicts_with_all(["passwordDictionary", "mask"])
                .default_value(DEFAULT_MAX_PASSWORD_LEN)
                .required(false),
        )
        .arg(
            Arg::new("fileNumber")
                .value_parser(value_parser!(usize))
                .help("index of the file to attack in the zip archive [default: first usable one]")
                .value_name("index")
                .long("file-number")
                .alias("fileNumber")
                .num_args(1)
                .required(false),
        )
        .arg(
            Arg::new("startingPassword")
                .help("password to start from")
                .value_name("password")
                .long("starting-password")
                .alias("startingPassword")
                .short('s')
                .conflicts_with_all(["passwordDictionary", "mask"])
                .required(false),
        )
        .arg(
            Arg::new("mask")
                .help("mask pattern for mask attack (e.g. '?l?l?l?d?d')")
                .long_help("mask pattern for mask attack (e.g. '?l?l?l?d?d' for 3 lowercase + 2 digits).\n\nAvailable tokens:\n  ?l  lowercase letters [a-z]\n  ?u  uppercase letters [A-Z]\n  ?d  digits [0-9]\n  ?s  symbols\n  ?a  all printable (?l?u?d?s)\n  ?h  lowercase hex [0-9a-f]\n  ?H  uppercase hex [0-9A-F]\n  ?1  custom charset 1 (--custom-charset-1)\n  ?2  custom charset 2 (--custom-charset-2)\n  ?3  custom charset 3 (--custom-charset-3)\n  ?4  custom charset 4 (--custom-charset-4)\n  ??  literal '?'\n\nAny other character is treated as a literal.")
                .value_name("pattern")
                .long("mask")
                .short('m')
                .num_args(1)
                .conflicts_with("passwordDictionary")
                .required(false),
        )
        .arg(
            Arg::new("customCharset1")
                .help("custom charset 1 for mask attack, referenced as ?1 (e.g. 'aeiou' or '?l?d')")
                .value_name("chars")
                .long("custom-charset-1")
                .alias("customCharset1")
                .short('1')
                .num_args(1)
                .requires("mask")
                .required(false),
        )
        .arg(
            Arg::new("customCharset2")
                .help("custom charset 2 for mask attack, referenced as ?2")
                .value_name("chars")
                .long("custom-charset-2")
                .alias("customCharset2")
                .short('2')
                .num_args(1)
                .requires("mask")
                .required(false),
        )
        .arg(
            Arg::new("customCharset3")
                .help("custom charset 3 for mask attack, referenced as ?3")
                .value_name("chars")
                .long("custom-charset-3")
                .alias("customCharset3")
                .short('3')
                .num_args(1)
                .requires("mask")
                .required(false),
        )
        .arg(
            Arg::new("customCharset4")
                .help("custom charset 4 for mask attack, referenced as ?4")
                .value_name("chars")
                .long("custom-charset-4")
                .alias("customCharset4")
                .short('4')
                .num_args(1)
                .requires("mask")
                .required(false),
        )
        .arg(
            Arg::new("quiet")
                .help("suppress progress and status output (print only the result on stdout)")
                .long("quiet")
                .short('q')
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("json")
                .help("print the result as a JSON object on stdout")
                .long("json")
                .action(ArgAction::SetTrue),
        )
}

#[derive(Debug)]
pub struct Arguments {
    pub input_file: PathBuf,
    pub workers: Option<usize>,
    pub strategy: Strategy,
    pub file_number: Option<usize>,
    /// Hide progress and status
    pub quiet: bool,
    pub output: OutputMode,
}

pub fn get_args() -> Result<Arguments, FinderError> {
    parse_matches(&command().get_matches())
}

/// Clap enforces which options go together; the checks on their values are here.
fn parse_matches(matches: &ArgMatches) -> Result<Arguments, FinderError> {
    let input_file: &PathBuf = matches.get_one("inputFile").expect("required argument");
    check_file("input file", input_file)?;

    let workers = matches.get_one("workers").copied();
    if workers == Some(0) {
        return Err(FinderError::cli("'--workers' must be positive"));
    }

    let quiet = matches.get_flag("quiet");
    let output = if matches.get_flag("json") {
        OutputMode::Json
    } else if quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    };
    Ok(Arguments {
        input_file: input_file.clone(),
        workers,
        strategy: parse_strategy(matches)?,
        file_number: matches.get_one("fileNumber").copied(),
        quiet,
        output,
    })
}

fn parse_strategy(matches: &ArgMatches) -> Result<Strategy, FinderError> {
    if let Some(path) = matches.get_one::<PathBuf>("passwordDictionary") {
        check_file("'--password-dictionary' file", path)?;
        return Ok(Strategy::PasswordFile(path.clone()));
    }
    if let Some(pattern) = matches.get_one::<String>("mask") {
        let mut custom_charsets: CustomCharsets = [None, None, None, None];
        for (charset, id) in custom_charsets.iter_mut().zip(CUSTOM_CHARSET_IDS) {
            if let Some(definition) = matches.get_one::<String>(id) {
                *charset = Some(parse_custom_charset(definition)?);
            }
        }
        let mask = parse_mask(pattern, &custom_charsets)?;
        return Ok(Strategy::MaskGenPasswords { mask });
    }
    parse_brute_force(matches)
}

fn parse_brute_force(matches: &ArgMatches) -> Result<Strategy, FinderError> {
    let charset_choice = match matches.get_one::<PathBuf>("charsetFile") {
        Some(path) => {
            check_file("'--charset-file' file", path)?;
            CharsetChoice::File(path.clone())
        }
        None => {
            let preset: &String = matches.get_one("charset").expect("has a default");
            CharsetChoice::Preset(preset.clone())
        }
    };
    let charset = charset_from_choice(&charset_choice)?;

    let starting_password: Option<&String> = matches.get_one("startingPassword");
    if let Some(password) = starting_password
        && password.chars().any(|c| !charset.contains(&c))
    {
        return Err(FinderError::cli(
            "'--starting-password' uses characters out of the generation charset",
        ));
    }
    let starting_len = starting_password.map(|password| password.chars().count());

    let length = |id| usize::from(*matches.get_one::<u16>(id).expect("has a default"));
    let min_password_len = length("minPasswordLen");
    let mut max_password_len = length("maxPasswordLen");
    if matches.value_source("maxPasswordLen") == Some(ValueSource::DefaultValue) {
        max_password_len = max_password_len
            .max(min_password_len)
            .max(starting_len.unwrap_or(0));
    }
    if max_password_len < min_password_len {
        return Err(FinderError::cli(
            "'--max-password-len' must be equal to or greater than '--min-password-len'",
        ));
    }
    if starting_len.is_some_and(|len| !(min_password_len..=max_password_len).contains(&len)) {
        return Err(FinderError::cli(
            "the length of '--starting-password' is not between '--min-password-len' and '--max-password-len'",
        ));
    }

    Ok(Strategy::GenPasswords {
        charset,
        min_password_len,
        max_password_len,
        starting_password: starting_password.cloned(),
    })
}

/// The files are read several times over, which rules out pipes.
fn check_file(what: &str, path: &Path) -> Result<(), FinderError> {
    let problem = match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => return Ok(()),
        Ok(_) => "is not a regular file".to_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "does not exist".to_string(),
        Err(e) => format!("cannot be accessed: {e}"),
    };
    Err(FinderError::cli(format!(
        "{what} '{}' {problem}",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZIP: &str = "test-files/2.test.txt.zip";

    /// Parse the options, going through both clap and our own validation.
    fn parse(options: &[&str]) -> Result<Arguments, String> {
        let args = ["zip-password-finder", ZIP].iter().chain(options);
        let matches = command()
            .try_get_matches_from(args)
            .map_err(|e| e.to_string())?;
        parse_matches(&matches).map_err(|e| e.to_string())
    }

    fn lengths(options: &[&str]) -> (usize, usize) {
        match parse(options).unwrap().strategy {
            Strategy::GenPasswords {
                min_password_len,
                max_password_len,
                ..
            } => (min_password_len, max_password_len),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn verify_command() {
        command().debug_assert();
    }

    #[test]
    fn default_maximum_length_follows_the_other_options() {
        assert_eq!(lengths(&[]), (1, 6));
        assert_eq!(lengths(&["--min-password-len", "8"]), (8, 8));
        assert_eq!(lengths(&["-s", "abcdefgh"]), (1, 8));
        assert!(parse(&["--min-password-len", "3", "--max-password-len", "2"]).is_err());
        assert!(parse(&["-s", "abc", "--max-password-len", "2"]).is_err());
    }

    #[test]
    fn options_of_another_attack_mode_are_rejected() {
        for mode in [["-m", "?d"], ["-p", "test-files/7z-dict.txt"]] {
            assert!(parse(&mode).is_ok());
            for option in [
                ["-c", "l"],
                ["--min-password-len", "2"],
                ["--max-password-len", "2"],
                ["-s", "abc"],
                ["--charset-file", "test-files/file-charset.txt"],
            ] {
                let error = parse(&[mode, option].concat()).unwrap_err();
                assert!(error.contains("cannot be used with"), "{error}");
            }
        }
        assert!(parse(&["-c", "l", "--charset-file", "test-files/file-charset.txt"]).is_err());
    }

    #[test]
    fn invalid_values_are_rejected() {
        for options in [
            ["-c", ""],
            ["-c", "x"],
            ["-w", "0"],
            ["-s", "é"],
            ["--min-password-len", "0"],
            ["--max-password-len", "0"],
            // more than any archive format can hold, and enough to exhaust memory
            ["--min-password-len", "999999999999999"],
            ["-m", "?1"],
        ] {
            assert!(parse(&options).is_err(), "{options:?}");
        }
    }

    #[test]
    fn unusable_files_are_named() {
        let missing = parse(&["-p", "nope.txt"]).unwrap_err();
        assert_eq!(
            missing,
            "'--password-dictionary' file 'nope.txt' does not exist"
        );
        let directory = parse(&["--charset-file", "src"]).unwrap_err();
        assert_eq!(
            directory,
            "'--charset-file' file 'src' is not a regular file"
        );
    }

    #[test]
    fn output_mode() {
        let mode = |options: &[&str]| {
            let arguments = parse(options).unwrap();
            (arguments.output, arguments.quiet)
        };
        assert_eq!(mode(&[]), (OutputMode::Human, false));
        assert_eq!(mode(&["-q"]), (OutputMode::Quiet, true));
        assert_eq!(mode(&["--json"]), (OutputMode::Json, false));
        assert_eq!(mode(&["--json", "-q"]), (OutputMode::Json, true));
    }

    #[test]
    fn custom_charsets_reach_the_mask() {
        match parse(&["-1", "ab", "-m", "?1?d"]).unwrap().strategy {
            Strategy::MaskGenPasswords { mask } => {
                assert_eq!(mask.positions[0], vec!['a', 'b']);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
