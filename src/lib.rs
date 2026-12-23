//! Password search for protected ZIP and 7z archives.
//!
//! `finder` picks the archive type, `search` runs the workers, and the two
//! archive modules provide the [`verifier::Verifier`] each worker checks its
//! candidates with.
pub mod aes_kdf;
pub mod args;
pub mod charsets;
pub mod finder;
pub mod finder_errors;
pub mod odometer;
pub mod output;
pub mod password_gen;
pub mod password_mask;
pub mod password_reader;
pub mod progress;
pub mod search;
pub mod sevenz_archive;
pub mod strategy;
pub mod verifier;
pub mod zip_archive;
pub mod zipcrypto;
