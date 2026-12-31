//! The `opki` command line: a thin front end over the library.

pub mod commands;
pub mod config;
pub mod out;
pub mod pki;

pub type CliError = Box<dyn std::error::Error + Send + Sync>;
pub type CliResult<T> = Result<T, CliError>;

pub fn fail<T>(message: impl Into<String>) -> CliResult<T> {
    Err(message.into().into())
}
