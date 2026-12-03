use std::process::ExitCode;

pub const CLEAN: ExitCode = ExitCode::SUCCESS;
pub const CHANGES: ExitCode = ExitCode::FAILURE;
pub fn error() -> ExitCode {
    ExitCode::from(2)
}
