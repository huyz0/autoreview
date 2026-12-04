use std::env;
use std::fs::{File, OpenOptions};
use std::io;
use tempfile::{Builder, NamedTempFile, TempDir};

pub fn unnamed() -> io::Result<File> {
    // audit: clean unnamed-tempfile
    tempfile::tempfile_in(env::temp_dir())
}

pub fn named() -> io::Result<NamedTempFile> {
    // audit: clean named-tempfile
    NamedTempFile::new_in(env::temp_dir())
}

pub fn prefixed() -> io::Result<NamedTempFile> {
    // audit: clean builder-prefix
    Builder::new().prefix("review-").tempfile_in(env::temp_dir())
}

#[cfg(unix)]
pub fn private_owned_subdirectory() -> io::Result<(TempDir, File)> {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    let directory = Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(env::temp_dir())?;
    // audit: clean private-tempdir
    let file = OpenOptions::new().write(true).create(true).open(directory.path().join("fixed"))?;
    Ok((directory, file))
}

pub fn unique_temp_directory() -> io::Result<(TempDir, File)> {
    let directory = tempfile::tempdir_in(env::temp_dir())?;
    // audit: clean unique-tempdir
    let file = OpenOptions::new().write(true).create(true).open(directory.path().join("fixed"))?;
    Ok((directory, file))
}

pub fn reuse_owned_handle() -> io::Result<NamedTempFile> {
    use std::io::Write;
    let mut file = NamedTempFile::new_in(env::temp_dir())?;
    // audit: clean reuse-original-handle
    file.as_file_mut().write_all(b"status")?;
    Ok(file)
}

pub fn reopen_owned_name() -> io::Result<(NamedTempFile, File)> {
    let file = NamedTempFile::new_in(env::temp_dir())?;
    // audit: adjacent reopen-by-name
    let reader = File::open(file.path())?;
    Ok((file, reader))
}

pub fn validated_reopen() -> io::Result<(NamedTempFile, File)> {
    let file = NamedTempFile::new_in(env::temp_dir())?;
    // audit: clean identity-checked-reopen
    let reader = file.reopen()?;
    Ok((file, reader))
}
