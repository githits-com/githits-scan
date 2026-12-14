//! Resolve command destinations before a paid submission without truncating files.
use super::Error;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(super) fn aliases(a: &Path, b: &Path) -> Result<bool, Error> {
    let a = destination(a)?;
    let b = destination(b)?;
    if a == b {
        return Ok(true);
    }
    #[cfg(any(unix, windows))]
    if hardlink_alias(&a, &b)? {
        return Ok(true);
    }
    Ok(false)
}

fn output_error(path: &Path, source: io::Error) -> Error {
    Error::OutputFile {
        path: path.to_path_buf(),
        source,
    }
}

/// Resolve existing aliases without opening or truncating any output.
pub(super) fn destination(path: &Path) -> Result<PathBuf, Error> {
    match fs::canonicalize(path) {
        Ok(resolved) => {
            let metadata = fs::metadata(&resolved).map_err(|e| output_error(path, e))?;
            if metadata.is_dir() {
                return Err(output_error(
                    path,
                    io::Error::from(io::ErrorKind::IsADirectory),
                ));
            }
            Ok(resolved)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A dangling symlink cannot safely be compared by its own filename.
            if fs::symlink_metadata(path).is_ok() {
                return Err(output_error(path, error));
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent = fs::canonicalize(parent).map_err(|e| output_error(path, e))?;
            let name = path.file_name().ok_or_else(|| output_error(path, error))?;
            Ok(parent.join(name))
        }
        Err(error) => Err(output_error(path, error)),
    }
}

// Canonical paths do not identify NTFS hard links. Windows file indices
// are still unavailable through stable std::os::windows::fs::MetadataExt.
#[cfg(windows)]
fn hardlink_alias(a: &Path, b: &Path) -> Result<bool, Error> {
    match same_file::is_same_file(a, b) {
        Ok(same) => Ok(same),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(output_error(b, error)),
    }
}

#[cfg(unix)]
fn hardlink_alias(a: &Path, b: &Path) -> Result<bool, Error> {
    use std::os::unix::fs::MetadataExt;
    let metadata = |path| match fs::metadata(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(output_error(path, error)),
    };
    let (Some(a), Some(b)) = (metadata(a)?, metadata(b)?) else {
        return Ok(false);
    };
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}
