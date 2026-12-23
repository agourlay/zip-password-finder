use thiserror::Error;
use zip::result::ZipError;

#[derive(Error, Debug)]
pub enum FinderError {
    #[error("I/O error: {0}")]
    StdIoError(#[from] std::io::Error),
    #[error("invalid zip file: {message}")]
    InvalidZip { message: String },
    #[error("invalid 7z file: {message}")]
    InvalidSevenZip { message: String },
    #[error("{message}")]
    CliArgumentError { message: String },
    #[error("a worker stopped unexpectedly: {message}")]
    WorkerPanic { message: String },
}

impl FinderError {
    pub fn cli(message: impl Into<String>) -> Self {
        Self::CliArgumentError {
            message: message.into(),
        }
    }

    pub fn invalid_zip(message: impl Into<String>) -> Self {
        Self::InvalidZip {
            message: message.into(),
        }
    }

    pub fn invalid_sevenz(message: impl Into<String>) -> Self {
        Self::InvalidSevenZip {
            message: message.into(),
        }
    }
}

impl From<ZipError> for FinderError {
    fn from(e: ZipError) -> Self {
        Self::invalid_zip(e.to_string())
    }
}
