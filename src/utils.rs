use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::Path;

use crate::error::{CryptoError, Result};

/// Read raw bytes from a file path.
pub fn read_file(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    Ok(fs::read(path)?)
}

/// Read UTF-8 text from a file path.
pub fn read_text_file(path: impl AsRef<Path>) -> Result<String> {
    Ok(fs::read_to_string(path)?)
}

/// Write raw bytes to a file path, creating parent directories if needed.
pub fn write_file(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.as_ref().parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(fs::write(path, data)?)
}

/// Format byte count into a human-readable string.
pub fn format_bytes(size: usize) -> String {
    let mut val = size as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if val < 1024.0 || unit == "TB" {
            return format!("{val:.1} {unit}");
        }
        val /= 1024.0;
    }
    format!("{size} B")
}

/// Check if stdin is connected to a pipe (not a TTY).
pub fn is_pipe() -> bool {
    !io::stdin().is_terminal()
}

/// Read all bytes from stdin.
pub fn get_stdin_data() -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf)?;
    Ok(buf)
}

/// Resolve input bytes from `--text`, `--stdin`/pipe, or `--input` file (`-` for stdin).
pub fn resolve_input(
    input_file: Option<&str>,
    text: Option<&str>,
    use_stdin: bool,
) -> Result<Option<Vec<u8>>> {
    if let Some(t) = text {
        return Ok(Some(t.as_bytes().to_vec()));
    }
    if use_stdin || is_pipe() {
        return Ok(Some(get_stdin_data()?));
    }
    if let Some(path) = input_file {
        if path == "-" {
            return Ok(Some(get_stdin_data()?));
        }
        return Ok(Some(read_file(path)?));
    }
    Ok(None)
}

/// Copy text to the system clipboard. Returns `Ok(())` or an error description.
pub fn copy_to_clipboard(text: &str) -> std::result::Result<(), String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    cb.set_text(text.to_owned()).map_err(|e| e.to_string())
}

/// Prompt securely for a password on the terminal.
pub fn prompt_password(confirm: bool) -> Result<String> {
    let pwd = rpassword::prompt_password("Enter password: ")
        .map_err(|e| CryptoError::InvalidInput(format!("Failed to read password: {e}")))?;
    if confirm {
        let confirm_pwd = rpassword::prompt_password("Confirm password: ")
            .map_err(|e| CryptoError::InvalidInput(format!("Failed to read password: {e}")))?;
        if pwd != confirm_pwd {
            return Err(CryptoError::InvalidInput(
                "Passwords do not match.".to_string(),
            ));
        }
    }
    Ok(pwd)
}
