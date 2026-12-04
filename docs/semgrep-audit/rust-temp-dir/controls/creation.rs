use std::env as system_env;
use std::fs::{File, OpenOptions as FileOptions};
use std::io;
use std::path::PathBuf;

pub fn lookup_only() -> PathBuf {
    // audit: clean lookup-only
    system_env::temp_dir()
}

pub fn direct_create() -> io::Result<File> {
    let path: PathBuf = system_env::temp_dir().join("review-lease"); // audit: origin direct-create
    // audit: positive direct-create
    std::fs::OpenOptions::new().write(true).create(true).open(path)
}

pub fn split_builder() -> io::Result<File> {
    let mut path: PathBuf = system_env::temp_dir();
    path.push("review-output");
    let mut options: FileOptions = FileOptions::new();
    options.write(true);
    options.create(true);
    // audit: unresolved split-builder
    options.open(&path)
}

pub fn append_create() -> io::Result<File> {
    FileOptions::new().append(true).create(true)
        // audit: positive append-create
        .open(std::env::temp_dir().join("review-journal")) // audit: origin append-create
}

pub fn exclusive_then_disabled() -> io::Result<File> {
    FileOptions::new().write(true).create(true).create_new(true).create_new(false)
        // audit: positive exclusive-then-disabled
        .open(system_env::temp_dir().join("review-policy")) // audit: origin exclusive-then-disabled
}

pub fn exclusive_wins() -> io::Result<File> {
    // audit: clean exclusive-wins
    FileOptions::new().write(true).create_new(true).create(true).truncate(true)
        .open(system_env::temp_dir().join("review-lock"))
}

pub fn inherited_exclusive() -> io::Result<File> {
    let path = system_env::temp_dir().join("review-staging");
    let mut options = FileOptions::new();
    options.write(true).create(true).create_new(true);
    // audit: clean local-exclusive
    options.open(path)
}

pub fn create_disabled() -> io::Result<File> {
    // audit: clean create-disabled
    FileOptions::new().write(true).create(true).create(false)
        .open(system_env::temp_dir().join("review-existing"))
}

pub fn create_without_write() -> io::Result<File> {
    // audit: clean no-write-or-append
    FileOptions::new().read(true).create(true).open(system_env::temp_dir().join("review-input"))
}

pub fn explicit_read_only() -> io::Result<File> {
    // audit: clean regular-read
    FileOptions::new().read(true).open(system_env::temp_dir().join("review-read"))
}

pub fn not_system_temp() -> io::Result<File> {
    // audit: clean non-temp-root
    FileOptions::new().write(true).create(true).open("review-local")
}

pub fn dynamic_component(name: &str) -> io::Result<File> {
    // audit: unresolved dynamic-component
    FileOptions::new().write(true).create(true).open(system_env::temp_dir().join(name))
}

pub fn nested_root() -> io::Result<File> {
    // audit: unresolved nested-owner
    FileOptions::new().write(true).create(true)
        .open(system_env::temp_dir().join("existing-app-dir").join("fixed"))
}

pub fn maybe_exclusive(exclusive: bool) -> io::Result<File> {
    // audit: unresolved runtime-exclusive
    FileOptions::new().write(true).create(true).create_new(exclusive)
        .open(system_env::temp_dir().join("runtime-policy"))
}

pub fn options_escape(configure: impl FnOnce(&mut FileOptions)) -> io::Result<File> {
    let mut options = FileOptions::new();
    options.write(true).create(true);
    configure(&mut options);
    // audit: unresolved options-escape
    options.open(system_env::temp_dir().join("configure-policy"))
}

pub fn shadowed_temp_dir() -> io::Result<File> {
    fn temp_dir() -> PathBuf {
        PathBuf::from("application-state")
    }
    // audit: clean shadowed-temp-dir
    FileOptions::new().write(true).create(true).open(temp_dir().join("review-status"))
}

pub fn typed_homonym() -> io::Result<File> {
    struct OpenOptions;
    impl OpenOptions {
        fn new() -> Self { Self }
        fn write(self, _: bool) -> Self { self }
        fn create(self, _: bool) -> Self { self }
        fn open(self, path: PathBuf) -> io::Result<File> {
            FileOptions::new().write(true).create_new(true).open(path)
        }
    }
    // audit: clean homonym-open-options
    OpenOptions::new().write(true).create(true).open(system_env::temp_dir().join("wrapper-path"))
}

#[cfg(unix)]
pub fn restrictive_mode() -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // audit: adjacent created-mode-does-not-protect-existing
    FileOptions::new().write(true).create(true).mode(0o600)
        .open(system_env::temp_dir().join("private-mode"))
}

#[cfg(unix)]
pub fn native_flags(flags: i32) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // audit: unresolved platform-flags
    FileOptions::new().write(true).create(true).custom_flags(flags)
        .open(system_env::temp_dir().join("flag-policy"))
}

pub fn file_create() -> io::Result<File> {
    // audit: adjacent file-create
    File::create(system_env::temp_dir().join("review-file-create"))
}

pub fn whole_file_write(bytes: &[u8]) -> io::Result<()> {
    // audit: adjacent fs-write
    std::fs::write(system_env::temp_dir().join("review-byte-write"), bytes)
}

pub fn write_disabled() -> io::Result<File> {
    // audit: clean write-disabled
    FileOptions::new().read(true).write(true).create(true).write(false)
        .open(system_env::temp_dir().join("read-access"))
}

#[cfg(unix)]
pub fn absolute_join_replaces_root() -> io::Result<File> {
    // audit: clean absolute-join-replaces-temp-root
    FileOptions::new().write(true).create(true).open(system_env::temp_dir().join("/var/lib/review/state"))
}

pub fn conditional_mutation(exclusive: bool) -> io::Result<File> {
    let mut options = FileOptions::new();
    options.write(true).create(true);
    if exclusive {
        options.create_new(true);
    }
    // audit: unresolved branch-controls-exclusivity
    options.open(system_env::temp_dir().join("conditional-policy"))
}
