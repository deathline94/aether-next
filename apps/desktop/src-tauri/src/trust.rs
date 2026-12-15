//! Binary validation for the official `CluvexStudio/Aether` core executable.
use crate::error::CommandError;
use std::fs;
use std::path::{Path, PathBuf};

/// Ensure a binary path is a regular, non-empty, non-reparse PE binary inside an
/// allowed root (or explicitly configured via `allow_custom`).
pub fn validate_trusted_binary(
    path: &PathBuf,
    label: &str,
    allow_custom: bool,
) -> Result<(), CommandError> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file").into());
    }
    if meta.len() == 0 {
        return Err(format!("{label} is empty").into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{label} must not be a reparse point/symlink").into());
        }
        let mut hdr = [0u8; 2];
        let mut f = fs::File::open(path).map_err(|e| format!("{label}: cannot open: {e}"))?;
        use std::io::Read;
        f.read_exact(&mut hdr)
            .map_err(|e| format!("{label}: cannot read PE header: {e}"))?;
        if hdr != *b"MZ" {
            return Err(format!("{label} is not a Windows PE binary").into());
        }
    }
    if allow_custom {
        return Ok(());
    }
    let app_root = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let canon = path.canonicalize().map_err(|e| {
        CommandError::new(
            "validation",
            format!("{label} rejected: its final path cannot be resolved ({e})"),
        )
    })?;
    let roots = allowed_binary_roots(app_root.as_deref());
    for root in &roots {
        if canon.starts_with(root) {
            return Ok(());
        }
    }
    Err(format!(
        "{label} rejected: must live under the app install directory (got {})",
        canon.display()
    )
    .into())
}

pub fn allowed_binary_roots(exe_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dir) = exe_dir {
        for candidate in [dir.to_path_buf(), dir.join("resources"), dir.join("engine")] {
            roots.push(candidate.canonicalize().unwrap_or(candidate));
        }
    }
    roots
}

pub fn file_sha256_hex(path: &Path) -> Result<String, CommandError> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}
