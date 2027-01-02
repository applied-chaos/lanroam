//! Files that only their owner may read.
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Writes a new file, and leaves none behind if that fails. An existing file or link is an `AlreadyExists` error.
fn write_new(path: &Path, text: &str) -> io::Result<()> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let written = file.write_all(text.as_bytes()).and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// Replaces `path` in one step, so a crash leaves either the old or the new content.
pub fn replace(path: &Path, text: &str) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.tmp", crate::pkce::random_token(6)));
    let temp = PathBuf::from(temp);
    write_new(&temp, text)?;
    let renamed = std::fs::rename(&temp, path);
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    renamed
}

/// Saves a diagnostics export under a name not yet taken in `dir`.
pub fn save_diagnostics(dir: &Path, now: u64, text: &str) -> io::Result<PathBuf> {
    let mut path = dir.join(format!("lanroam-diagnostics-{now}.json"));
    let mut n = 1;
    loop {
        match write_new(&path, text) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                n += 1;
                path = dir.join(format!("lanroam-diagnostics-{now}-{n}.json"));
            }
            r => return r.map(|()| path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_in_the_same_second_keep_both_files_private() {
        let dir = std::env::temp_dir().join(format!("lrd{}", crate::pkce::random_token(6).replace(['-', '_'], "x")));
        std::fs::create_dir_all(&dir).unwrap();
        let a = save_diagnostics(&dir, 7, "one").unwrap();
        let b = save_diagnostics(&dir, 7, "two").unwrap();
        assert_eq!(a, dir.join("lanroam-diagnostics-7.json"));
        assert_eq!(b, dir.join("lanroam-diagnostics-7-2.json"));
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&a, &b] {
                assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
            }
            let target = dir.join("target");
            std::os::unix::fs::symlink(&target, dir.join("lanroam-diagnostics-8.json")).unwrap();
            assert_eq!(save_diagnostics(&dir, 8, "x").unwrap(), dir.join("lanroam-diagnostics-8-2.json"));
            assert!(!target.exists(), "wrote through a planted link");
        }
        assert!(save_diagnostics(&dir.join("missing"), 7, "x").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
