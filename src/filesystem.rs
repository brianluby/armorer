//! Bounded, symlink-refusing transaction I/O shared by every provisioning path.
//! Owner-only staging primitives. On a non-Unix platform the private staging primitives fail
//! before creating anything, but the by-path transaction fallbacks (`ensure_parent`, `lock`,
//! `replace` and `remove`) may create or change files and directories before the durable-sync
//! step returns the unsupported-platform error, so a non-Unix failure is not proof that nothing was written.
//!
//! On Unix every managed read, write, removal and parent-directory creation
//! below a repository root goes through directory handles: the root is opened
//! once, each intermediate component is opened (or created with `mkdirat`)
//! relative to its parent with `O_DIRECTORY | O_NOFOLLOW`, and the leaf is
//! opened, created, renamed or unlinked relative to the held parent handle,
//! which is also the handle fsynced afterwards. A symlink at any component is
//! refused and never followed, so a component swapped after validation cannot
//! redirect the operation away from the directory inode that was walked.
//! Outside this module and `lib.rs`, nothing removes, creates directories or
//! reads managed files by path; a source guard test enforces that.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, TryLockError},
    io,
    path::Path,
};

/// Request private directory permissions in the creation syscall, including under a permissive umask.
pub(crate) fn private_tempdir(
    prefix: &str,
    parent: Option<&Path>,
) -> io::Result<tempfile::TempDir> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = tempfile::Builder::new();
        builder
            .prefix(prefix)
            .permissions(std::fs::Permissions::from_mode(0o700));
        match parent {
            Some(parent) => builder.tempdir_in(parent),
            None => builder.tempdir(),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (prefix, parent);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private staging requires a supported Unix host",
        ))
    }
}

/// Create one new owner-only leaf without replacing an existing file or symlink.
pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private staging requires a supported Unix host",
        ))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Retain a duplicate descriptor while requiring immediate post-transaction reacquisition.
    #[test]
    fn transaction_lock_releases_before_duplicate_descriptors_close() {
        let root = tempfile::tempdir().unwrap();
        let guard = lock(root.path()).unwrap();
        let inherited = guard.0.try_clone().unwrap();
        assert!(matches!(
            lock(root.path()),
            Err(Error::Transaction("another Armorer transaction is active"))
        ));
        drop(guard);
        let next = lock(root.path()).unwrap();
        drop(inherited);
        // Closing the previous duplicate must not release the new independent lock.
        assert!(matches!(
            lock(root.path()),
            Err(Error::Transaction("another Armorer transaction is active"))
        ));
        drop(next);
        lock(root.path()).unwrap();
    }

    #[test]
    /// Directory and leaf modes are private without later chmod and creation never clobbers another inode.
    fn private_creation_and_no_clobber() {
        let directory = private_tempdir("armorer-private-test-", None).unwrap();
        assert_eq!(
            directory.path().metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        let path = directory.path().join("snapshot");
        let file = private_file(&path).unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            private_file(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let linked = directory.path().join("link");
        // Dangling target: O_NOFOLLOW must reject the link itself, not report target-exists.
        std::os::unix::fs::symlink(directory.path().join("missing-target"), &linked).unwrap();
        assert_eq!(
            private_file(&linked).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let nested = private_tempdir("request-", Some(directory.path())).unwrap();
        assert_eq!(
            nested.path().metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    use super::handles::{self, STAGING_PREFIX};
    use std::{
        ffi::OsStr,
        fs,
        os::unix::fs::{MetadataExt, symlink},
    };

    /// Sorted entry names of one directory, without following anything.
    fn listing(path: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Assert the shared symlink refusal, not an incidental I/O failure.
    #[track_caller]
    fn assert_symlink_refusal<T: std::fmt::Debug>(result: Result<T>) {
        assert!(
            matches!(&result, Err(Error::Path(message)) if message == crate::SYMLINK_COMPONENT),
            "{result:?}"
        );
    }

    /// Assert that no staging entry survived in a directory.
    #[track_caller]
    fn assert_no_staging(path: &Path) {
        let names = listing(path);
        assert!(
            names.iter().all(|name| !name.starts_with(STAGING_PREFIX)),
            "{names:?}"
        );
    }

    /// Record bytes, mode and modification time so any outside change is visible.
    fn fingerprint(path: &Path) -> (Vec<u8>, u32, i64, i64) {
        let metadata = fs::symlink_metadata(path).unwrap();
        (
            fs::read(path).unwrap(),
            metadata.mode(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        )
    }

    /// A lock symlink to an outside regular file is refused before that file is created, opened or locked.
    #[test]
    fn lock_refuses_symlinked_lock_file_outside_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target");
        fs::write(&target, b"outside bytes").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fingerprint(&target);
        fs::create_dir(root.path().join(".armorer")).unwrap();
        let link = root.path().join(".armorer/apply.lock");
        symlink(&target, &link).unwrap();
        assert_symlink_refusal(lock(root.path()).map(|_| ()));
        assert_eq!(fingerprint(&target), before);
        assert_eq!(listing(outside.path()), ["target"]);
        // Nothing holds a lock on the outside file.
        File::open(&target).unwrap().try_lock().unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // A dangling link must not create its outside target either.
        fs::remove_file(&link).unwrap();
        symlink(outside.path().join("created"), &link).unwrap();
        assert_symlink_refusal(lock(root.path()).map(|_| ()));
        assert_eq!(listing(outside.path()), ["target"]);
        assert_eq!(listing(&root.path().join(".armorer")), ["apply.lock"]);
    }

    /// A symlinked control directory is refused and nothing is created through it.
    #[test]
    fn lock_refuses_symlinked_control_directory() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), root.path().join(".armorer")).unwrap();
        assert_symlink_refusal(lock(root.path()).map(|_| ()));
        assert!(listing(outside.path()).is_empty());
        // Dangling control directory link: the outside directory is not created.
        fs::remove_file(root.path().join(".armorer")).unwrap();
        symlink(outside.path().join("made"), root.path().join(".armorer")).unwrap();
        assert_symlink_refusal(lock(root.path()).map(|_| ()));
        assert!(listing(outside.path()).is_empty());
    }

    /// The lock creates a real control directory and regular lock file, and refuses special files unopened.
    #[test]
    fn lock_creates_regular_control_files_and_refuses_special_files() {
        let root = tempfile::tempdir().unwrap();
        let guard = lock(root.path()).unwrap();
        let control = fs::symlink_metadata(root.path().join(".armorer")).unwrap();
        assert!(control.is_dir());
        let lock_file = fs::symlink_metadata(root.path().join(".armorer/apply.lock")).unwrap();
        assert!(lock_file.is_file());
        drop(guard);

        let fifo_root = tempfile::tempdir().unwrap();
        fs::create_dir(fifo_root.path().join(".armorer")).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(fifo_root.path().join(".armorer/apply.lock"))
            .status()
            .unwrap();
        assert!(status.success());
        assert!(matches!(
            lock(fifo_root.path()),
            Err(Error::Transaction("apply lock must be a regular file"))
        ));

        let file_root = tempfile::tempdir().unwrap();
        fs::write(file_root.path().join(".armorer"), b"not a directory").unwrap();
        assert!(matches!(
            lock(file_root.path()),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists
        ));
    }

    /// Leaf symlinks, existing or dangling, are refused for both creation and update.
    #[test]
    fn replace_refuses_symlinked_leaf() {
        for absent in [true, false] {
            for dangling in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let outside = tempfile::tempdir().unwrap();
                let target = outside.path().join("target");
                if !dangling {
                    fs::write(&target, b"outside bytes").unwrap();
                }
                fs::create_dir(root.path().join("dir")).unwrap();
                let link = root.path().join("dir/leaf");
                symlink(&target, &link).unwrap();
                assert_symlink_refusal(replace(root.path(), "dir/leaf", b"new", absent));
                assert_eq!(listing(&root.path().join("dir")), ["leaf"]);
                assert!(
                    fs::symlink_metadata(&link)
                        .unwrap()
                        .file_type()
                        .is_symlink()
                );
                if dangling {
                    assert!(listing(outside.path()).is_empty());
                } else {
                    assert_eq!(listing(outside.path()), ["target"]);
                    assert_eq!(fs::read(&target).unwrap(), b"outside bytes");
                }
            }
        }
    }

    /// Any symlinked intermediate directory, existing or dangling, refuses the write.
    #[test]
    fn replace_refuses_symlinked_intermediate_directory() {
        for relative in ["linked/file", "real/linked/file", "real/linked/deeper/file"] {
            for dangling in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let outside = tempfile::tempdir().unwrap();
                fs::create_dir(root.path().join("real")).unwrap();
                let target = if dangling {
                    outside.path().join("missing")
                } else {
                    fs::create_dir(outside.path().join("deeper")).unwrap();
                    outside.path().to_path_buf()
                };
                let link = if relative.starts_with("real/") {
                    root.path().join("real/linked")
                } else {
                    root.path().join("linked")
                };
                symlink(&target, &link).unwrap();
                let outside_before = listing(outside.path());
                for absent in [true, false] {
                    assert_symlink_refusal(replace(root.path(), relative, b"new", absent));
                }
                assert_eq!(listing(outside.path()), outside_before, "{relative}");
                if !dangling {
                    assert!(listing(&outside.path().join("deeper")).is_empty());
                }
                assert_no_staging(root.path());
                assert_no_staging(&root.path().join("real"));
            }
        }
    }

    /// A newly created managed file requests 0644 under the process umask; updates keep their mode.
    #[test]
    fn replace_creates_new_files_with_shared_mode() {
        use std::os::unix::fs::OpenOptionsExt;
        let root = tempfile::tempdir().unwrap();
        // Same request through std reveals the umask without changing it.
        let reference = root.path().join("reference");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&reference)
            .unwrap();
        let expected = fs::metadata(&reference).unwrap().mode() & 0o7777;
        replace(root.path(), "created", b"new", true).unwrap();
        let created = root.path().join("created");
        assert_eq!(fs::metadata(&created).unwrap().mode() & 0o7777, expected);
        assert_eq!(expected & !0o644, 0, "never wider than requested");
        fs::set_permissions(&created, fs::Permissions::from_mode(0o600)).unwrap();
        replace(root.path(), "created", b"updated", false).unwrap();
        assert_eq!(fs::metadata(&created).unwrap().mode() & 0o7777, 0o600);
    }

    /// Journals are the only new files created private; every journal constant must match.
    #[test]
    fn journal_paths_are_private_and_constants_are_covered() {
        for journal in [
            crate::bootstrap::JOURNAL,
            crate::upgrade::JOURNAL,
            ".armorer/journal.json",
        ] {
            assert!(is_journal(journal), "{journal}");
        }
        for committed in [
            ".armorer/state.json",
            ".armorer/ci-policy.toml",
            ".armorer/sub/upgrade-journal-v1.json",
            "upgrade-journal-v1.json",
            "other/.armorer/journal.json",
            ".github/workflows/ci.yml",
        ] {
            assert!(!is_journal(committed), "{committed}");
        }
    }

    /// A new journal requests 0600 and a new workflow 0644, both under the process umask.
    #[test]
    fn replace_creates_journals_private_and_workflows_shared() {
        use std::os::unix::fs::OpenOptionsExt;
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".armorer")).unwrap();
        fs::create_dir_all(root.path().join(".github/workflows")).unwrap();
        let umask_applied = |relative: &str, requested: u32| {
            let reference = root
                .path()
                .join(format!("reference-{}", relative.replace('/', "_")));
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(requested)
                .open(&reference)
                .unwrap();
            fs::metadata(&reference).unwrap().mode() & 0o7777
        };
        for (relative, requested) in [
            (crate::upgrade::JOURNAL, 0o600),
            (crate::bootstrap::JOURNAL, 0o600),
            (".github/workflows/ci.yml", 0o644),
            (".armorer/ci-policy.toml", 0o644),
        ] {
            replace(root.path(), relative, b"new", true).unwrap();
            let mode = fs::metadata(root.path().join(relative)).unwrap().mode() & 0o7777;
            assert_eq!(mode, umask_applied(relative, requested), "{relative}");
            assert_eq!(
                mode & !requested,
                0,
                "{relative} never wider than requested"
            );
        }
    }

    /// Creation never clobbers a destination that already exists.
    #[test]
    fn replace_absent_refuses_existing_destination() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("file"), b"keep").unwrap();
        assert!(matches!(
            replace(root.path(), "file", b"new", true),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read(root.path().join("file")).unwrap(), b"keep");
        assert_eq!(listing(root.path()), ["file"]);
    }

    /// Successful writes land exact bytes, keep an updated file's mode and leave no staging entry.
    #[test]
    fn replace_writes_exact_bytes_and_preserves_existing_mode() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".github/workflows")).unwrap();
        let relative = ".github/workflows/ci.yml";
        let path = root.path().join(relative);
        let bytes: Vec<u8> = (0..=255).cycle().take(70_000).collect();
        replace(root.path(), relative, &bytes, true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(listing(path.parent().unwrap()), ["ci.yml"]);
        for mode in [0o640, 0o755, 0o600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let inode = fs::metadata(&path).unwrap().ino();
            replace(
                root.path(),
                relative,
                format!("mode {mode:o}").as_bytes(),
                false,
            )
            .unwrap();
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file());
            assert_eq!(metadata.mode() & 0o7777, mode);
            assert_ne!(metadata.ino(), inode, "replacement is a new inode");
            assert_eq!(
                fs::read(&path).unwrap(),
                format!("mode {mode:o}").as_bytes()
            );
            assert_eq!(listing(path.parent().unwrap()), ["ci.yml"]);
        }
        // Updating a missing destination fails without leaving staging entries.
        assert!(matches!(
            replace(root.path(), ".github/workflows/missing.yml", b"x", false),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        // A missing parent fails the same way it did before handle-based writes.
        assert!(matches!(
            replace(root.path(), "absent/dir/file", b"x", true),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        assert_eq!(listing(path.parent().unwrap()), ["ci.yml"]);
        assert_eq!(listing(root.path()), [".github"]);
    }

    /// Optional reads refuse symlinks anywhere, preserve absence and keep the regular-file and size rules.
    #[test]
    fn optional_bytes_reads_through_handles() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"outside").unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        fs::write(root.path().join("dir/file"), b"inside").unwrap();
        assert_eq!(
            optional_bytes(root.path(), "dir/file").unwrap().as_deref(),
            Some(&b"inside"[..])
        );
        assert!(optional_bytes(root.path(), "dir/absent").unwrap().is_none());
        assert!(
            optional_bytes(root.path(), "absent/file")
                .unwrap()
                .is_none()
        );
        assert!(
            optional_bytes(&root.path().join("no-root"), "file")
                .unwrap()
                .is_none()
        );

        symlink(outside.path(), root.path().join("linked")).unwrap();
        assert_symlink_refusal(optional_bytes(root.path(), "linked/secret"));
        symlink(outside.path().join("gone"), root.path().join("dangling")).unwrap();
        assert_symlink_refusal(optional_bytes(root.path(), "dangling/secret"));
        symlink(outside.path().join("secret"), root.path().join("dir/leaf")).unwrap();
        assert_symlink_refusal(optional_bytes(root.path(), "dir/leaf"));
        symlink(outside.path().join("gone"), root.path().join("dir/dead")).unwrap();
        assert_symlink_refusal(optional_bytes(root.path(), "dir/dead"));

        fs::write(root.path().join("limit"), vec![b'x'; 1_048_576]).unwrap();
        assert_eq!(
            optional_bytes(root.path(), "limit").unwrap().unwrap().len(),
            1_048_576
        );
        fs::write(root.path().join("large"), vec![b'x'; 1_048_577]).unwrap();
        assert!(matches!(
            optional_bytes(root.path(), "large"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            optional_bytes(root.path(), "dir"),
            Err(Error::Path(message)) if message == crate::REGULAR_INPUT
        ));

        let status = std::process::Command::new("mkfifo")
            .arg(root.path().join("fifo"))
            .status()
            .unwrap();
        assert!(status.success());
        let fifo_root = root.path().to_path_buf();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            sender
                .send(optional_bytes(&fifo_root, "fifo").map(|_| ()))
                .unwrap();
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("FIFO read must not block");
        assert!(matches!(
            result,
            Err(Error::Path(message)) if message == crate::REGULAR_INPUT
        ));
    }

    /// Race regression: a parent swapped for a symlink after the walk cannot redirect the held handle.
    #[test]
    fn held_parent_handle_survives_directory_swap() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("managed")).unwrap();
        fs::write(root.path().join("managed/existing"), b"before").unwrap();
        let walked = fs::metadata(root.path().join("managed")).unwrap().ino();
        let parent = handles::open_parent(root.path(), "managed/existing")
            .unwrap()
            .unwrap();
        // Swap the validated directory for a symlink to an outside directory.
        fs::rename(root.path().join("managed"), root.path().join("original")).unwrap();
        symlink(outside.path(), root.path().join("managed")).unwrap();

        const NEW: rustix::fs::RawMode = handles::NEW_FILE_MODE;
        handles::replace_at(&parent.directory, &parent.leaf, b"after", false, NEW).unwrap();
        handles::replace_at(&parent.directory, OsStr::new("created"), b"new", true, NEW).unwrap();
        assert_eq!(
            handles::read_at(&parent.directory, &parent.leaf)
                .unwrap()
                .as_deref(),
            Some(&b"after"[..])
        );
        assert_eq!(parent.directory.metadata().unwrap().ino(), walked);
        let original = root.path().join("original");
        assert_eq!(fs::metadata(&original).unwrap().ino(), walked);
        assert_eq!(fs::read(original.join("existing")).unwrap(), b"after");
        assert_eq!(fs::read(original.join("created")).unwrap(), b"new");
        assert_eq!(listing(&original), ["created", "existing"]);
        assert!(listing(outside.path()).is_empty());

        // A fresh walk now sees the symlink and refuses it.
        assert_symlink_refusal(optional_bytes(root.path(), "managed/existing"));
        assert_symlink_refusal(replace(root.path(), "managed/existing", b"x", false));
        assert!(listing(outside.path()).is_empty());
    }

    /// The handle walk and `safe_path` share one lexical gate and agree on every hostile input.
    #[test]
    fn lexical_rejections_match_safe_path() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("a")).unwrap();
        fs::create_dir(root.path().join(".armorer")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), root.path().join("linked")).unwrap();
        // Recorded `safe_path` behavior before directory handles: `None` is the lexical refusal.
        let table: &[(&str, Option<&str>)] = &[
            ("", None),
            ("..", None),
            ("a/..", None),
            ("a/../b", None),
            ("../a", None),
            (".", None),
            ("./a", None),
            ("/", None),
            ("/a", None),
            ("a\\b", None),
            ("a\0b", None),
            ("a\nb", None),
            ("a\tb", None),
            ("a\u{7f}b", None),
            ("a\u{85}b", None),
            ("a//b", Some("a/b")),
            ("a/", Some("a")),
            ("a/./b", Some("a/b")),
            ("a/.", Some("a")),
            ("a", Some("a")),
            (".armorer/apply.lock", Some(".armorer/apply.lock")),
        ];
        for (input, expected) in table {
            let safe = crate::safe_path(root.path(), input);
            let walked = handles::open_parent(root.path(), input);
            match expected {
                None => {
                    for message in [
                        safe.map(|_| ()).unwrap_err().to_string(),
                        walked.map(|_| ()).unwrap_err().to_string(),
                    ] {
                        assert_eq!(
                            message,
                            "unsafe or unsupported repository path: expected a plain relative path",
                            "{input:?}"
                        );
                    }
                }
                Some(expected) => {
                    let joined = safe.unwrap();
                    assert_eq!(joined, root.path().join(expected), "{input:?}");
                    let parent = walked.unwrap().unwrap();
                    assert_eq!(Some(parent.leaf.as_os_str()), joined.file_name());
                    assert_eq!(
                        parent.directory.metadata().unwrap().ino(),
                        fs::metadata(joined.parent().unwrap()).unwrap().ino(),
                        "{input:?}"
                    );
                }
            }
        }
        for input in ["linked", "linked/x", "linked/x/y"] {
            assert_symlink_refusal(crate::safe_path(root.path(), input));
            if input != "linked" {
                assert_symlink_refusal(handles::open_parent(root.path(), input).map(|_| ()));
            }
            assert_symlink_refusal(optional_bytes(root.path(), input));
        }
    }

    /// Create a FIFO with the system tool, as the existing special-file tests do.
    fn mkfifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Run `operation` on another thread and fail instead of hanging if it blocks.
    fn without_blocking<T: Send + 'static>(operation: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(operation()).unwrap());
        receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("operation on a special file must not block")
    }

    /// Assert an I/O not-found error, the shape a by-path open or unlink of a missing entry reports.
    #[track_caller]
    fn assert_not_found<T: std::fmt::Debug>(result: Result<T>) {
        assert!(
            matches!(&result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound),
            "{result:?}"
        );
    }

    /// Assert the shared regular-file refusal.
    #[track_caller]
    fn assert_regular_refusal<T: std::fmt::Debug>(result: Result<T>) {
        assert!(
            matches!(&result, Err(Error::Path(message)) if message == crate::REGULAR_INPUT),
            "{result:?}"
        );
    }

    /// Removal refuses a symlinked intermediate directory, existing or dangling, and touches nothing outside.
    #[test]
    fn remove_refuses_symlinked_intermediate_directory() {
        for relative in ["linked/file", "real/linked/file"] {
            for dangling in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let outside = tempfile::tempdir().unwrap();
                fs::write(outside.path().join("file"), b"outside bytes").unwrap();
                let before = fingerprint(&outside.path().join("file"));
                fs::create_dir(root.path().join("real")).unwrap();
                let target = if dangling {
                    outside.path().join("missing")
                } else {
                    outside.path().to_path_buf()
                };
                let link = root.path().join(relative).parent().unwrap().to_path_buf();
                symlink(&target, &link).unwrap();
                assert_symlink_refusal(remove(root.path(), relative, "invalid parent").map(|_| ()));
                assert_eq!(listing(outside.path()), ["file"], "{relative}");
                assert_eq!(fingerprint(&outside.path().join("file")), before);
                assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
            }
        }
    }

    /// Removal refuses a symlinked leaf, existing or dangling, without unlinking the link or its target.
    #[test]
    fn remove_refuses_symlinked_leaf() {
        for dangling in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let target = outside.path().join("target");
            if !dangling {
                fs::write(&target, b"outside bytes").unwrap();
            }
            fs::create_dir(root.path().join("dir")).unwrap();
            let link = root.path().join("dir/leaf");
            symlink(&target, &link).unwrap();
            assert_symlink_refusal(remove(root.path(), "dir/leaf", "invalid parent").map(|_| ()));
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
            assert_eq!(listing(&root.path().join("dir")), ["leaf"]);
            if dangling {
                assert!(listing(outside.path()).is_empty());
            } else {
                assert_eq!(fs::read(&target).unwrap(), b"outside bytes");
            }
        }
    }

    /// Removal unlinks exactly one regular file, keeps its siblings and syncs the held parent.
    #[test]
    fn remove_unlinks_regular_file_and_keeps_siblings() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".armorer/nested")).unwrap();
        fs::write(root.path().join(".armorer/journal.json"), b"journal").unwrap();
        fs::write(root.path().join(".armorer/state.json"), b"state").unwrap();
        fs::write(root.path().join("top"), b"top").unwrap();
        remove(root.path(), ".armorer/journal.json", "invalid parent")
            .unwrap()
            .sync()
            .unwrap();
        assert_eq!(
            listing(&root.path().join(".armorer")),
            ["nested", "state.json"]
        );
        assert_eq!(
            fs::read(root.path().join(".armorer/state.json")).unwrap(),
            b"state"
        );
        // A leaf directly under the root is removed relative to the root handle.
        remove(root.path(), "top", "invalid parent")
            .unwrap()
            .sync()
            .unwrap();
        assert_eq!(listing(root.path()), [".armorer"]);
    }

    /// Absence is a not-found error for removal itself, while an approved deletion of an absent file is a no-op.
    #[test]
    fn remove_reports_absence_as_each_caller_expects() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        // Journal removal: a missing journal fails exactly like a by-path `remove_file`.
        assert_not_found(remove(root.path(), "dir/absent", "invalid parent").map(|_| ()));
        assert_not_found(remove(root.path(), "missing/absent", "invalid parent").map(|_| ()));
        assert_not_found(
            remove(&root.path().join("no-root"), "file", "invalid parent").map(|_| ()),
        );
        // Approved deletion: `write_image` checks presence first, so absence is success.
        crate::transaction::write_image(root.path(), "dir/absent", None, false, "invalid parent")
            .unwrap();
        crate::transaction::write_image(root.path(), "missing/x", None, false, "invalid parent")
            .unwrap();
        assert_eq!(listing(root.path()), ["dir"]);
        assert!(listing(&root.path().join("dir")).is_empty());
        // And a present regular file is deleted through the same path.
        fs::write(root.path().join("dir/present"), b"bytes").unwrap();
        crate::transaction::write_image(root.path(), "dir/present", None, false, "invalid parent")
            .unwrap();
        assert!(listing(&root.path().join("dir")).is_empty());
    }

    /// Directories and special files are never unlinked; a FIFO is refused without blocking.
    #[test]
    fn remove_refuses_directory_and_special_leaves() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("dir/leaf")).unwrap();
        assert_regular_refusal(remove(root.path(), "dir/leaf", "invalid parent").map(|_| ()));
        assert!(
            fs::symlink_metadata(root.path().join("dir/leaf"))
                .unwrap()
                .is_dir()
        );
        mkfifo(&root.path().join("dir/fifo"));
        let fifo_root = root.path().to_path_buf();
        assert_regular_refusal(without_blocking(move || {
            remove(&fifo_root, "dir/fifo", "invalid parent").map(|_| ())
        }));
        assert_eq!(listing(&root.path().join("dir")), ["fifo", "leaf"]);
    }

    /// Missing parents are created nested, each with the mode `fs::create_dir` would give it.
    #[test]
    fn ensure_parent_creates_nested_missing_directories() {
        let root = tempfile::tempdir().unwrap();
        let reference = root.path().join("reference");
        fs::create_dir(&reference).unwrap();
        let expected = fs::metadata(&reference).unwrap().mode() & 0o7777;
        ensure_parent(root.path(), ".github/workflows/nested/ci.yml").unwrap();
        let created = root.path().join(".github/workflows/nested");
        for directory in [
            root.path().join(".github"),
            root.path().join(".github/workflows"),
            created.clone(),
        ] {
            let metadata = fs::symlink_metadata(&directory).unwrap();
            assert!(metadata.is_dir(), "{directory:?}");
            assert_eq!(metadata.mode() & 0o7777, expected, "{directory:?}");
        }
        // Only directories are created; the leaf is never touched.
        assert!(listing(&created).is_empty());
        assert_eq!(listing(root.path()), [".github", "reference"]);
        // A leaf directly under the root needs no directory.
        ensure_parent(root.path(), "armorer.lock").unwrap();
        assert_eq!(listing(root.path()), [".github", "reference"]);
    }

    /// Existing parents are reused untouched, so the call is a no-op.
    #[test]
    fn ensure_parent_is_a_no_op_when_parents_exist() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".github/workflows")).unwrap();
        fs::write(root.path().join(".github/workflows/ci.yml"), b"keep").unwrap();
        let before: Vec<_> = [".github", ".github/workflows"]
            .iter()
            .map(|relative| {
                let metadata = fs::symlink_metadata(root.path().join(relative)).unwrap();
                (metadata.ino(), metadata.mtime(), metadata.mtime_nsec())
            })
            .collect();
        ensure_parent(root.path(), ".github/workflows/ci.yml").unwrap();
        let after: Vec<_> = [".github", ".github/workflows"]
            .iter()
            .map(|relative| {
                let metadata = fs::symlink_metadata(root.path().join(relative)).unwrap();
                (metadata.ino(), metadata.mtime(), metadata.mtime_nsec())
            })
            .collect();
        assert_eq!(before, after);
        assert_eq!(
            fs::read(root.path().join(".github/workflows/ci.yml")).unwrap(),
            b"keep"
        );
    }

    /// A symlinked intermediate, existing or dangling, refuses creation and nothing appears outside.
    #[test]
    fn ensure_parent_refuses_symlinked_intermediate_directory() {
        for relative in [
            "linked/new/file",
            "real/linked/new/file",
            "real/linked/file",
        ] {
            for dangling in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let outside = tempfile::tempdir().unwrap();
                fs::write(outside.path().join("marker"), b"outside").unwrap();
                fs::create_dir(root.path().join("real")).unwrap();
                let target = if dangling {
                    outside.path().join("missing")
                } else {
                    outside.path().to_path_buf()
                };
                let link = if relative.starts_with("real/") {
                    root.path().join("real/linked")
                } else {
                    root.path().join("linked")
                };
                symlink(&target, &link).unwrap();
                let outside_before = listing(outside.path());
                assert_symlink_refusal(ensure_parent(root.path(), relative));
                assert_eq!(listing(outside.path()), outside_before, "{relative}");
                assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
                assert_eq!(
                    listing(&root.path().join("real")).len(),
                    usize::from(relative.starts_with("real/"))
                );
            }
        }
    }

    /// A regular file at an intermediate component reports the creation conflict; a symlinked leaf is refused.
    #[test]
    fn ensure_parent_refuses_file_intermediate_and_symlinked_leaf() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".github"), b"not a directory").unwrap();
        assert!(matches!(
            ensure_parent(root.path(), ".github/workflows/ci.yml"),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(
            fs::read(root.path().join(".github")).unwrap(),
            b"not a directory"
        );
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        symlink(outside.path().join("target"), root.path().join("dir/leaf")).unwrap();
        assert_symlink_refusal(ensure_parent(root.path(), "dir/leaf"));
        assert!(listing(outside.path()).is_empty());
        // The recorded messages and lexical gate are unchanged, and nothing is created first.
        assert!(matches!(
            ensure_parent(root.path(), ""),
            Err(Error::Transaction("invalid bootstrap parent"))
        ));
        for hostile in ["new/../escape", "/absolute/file", "../escape"] {
            assert!(
                matches!(ensure_parent(root.path(), hostile), Err(Error::Path(_))),
                "{hostile}"
            );
        }
        assert_eq!(listing(root.path()), [".github", "dir"]);
    }

    /// Managed reads keep `read_small(&safe_path(..))`'s refusals, bound and absence error.
    #[test]
    fn read_managed_refuses_symlinks_special_files_and_oversize() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"outside").unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        fs::write(root.path().join("dir/file"), b"inside").unwrap();
        assert_eq!(read_managed(root.path(), "dir/file").unwrap(), b"inside");
        assert_not_found(read_managed(root.path(), "dir/absent"));
        assert_not_found(read_managed(root.path(), "absent/file"));
        assert_not_found(read_managed(&root.path().join("no-root"), "file"));

        symlink(outside.path(), root.path().join("linked")).unwrap();
        assert_symlink_refusal(read_managed(root.path(), "linked/secret"));
        symlink(outside.path().join("secret"), root.path().join("dir/leaf")).unwrap();
        assert_symlink_refusal(read_managed(root.path(), "dir/leaf"));
        symlink(outside.path().join("gone"), root.path().join("dir/dead")).unwrap();
        assert_symlink_refusal(read_managed(root.path(), "dir/dead"));

        fs::write(root.path().join("limit"), vec![b'x'; 1_048_576]).unwrap();
        assert_eq!(read_managed(root.path(), "limit").unwrap().len(), 1_048_576);
        fs::write(root.path().join("large"), vec![b'x'; 1_048_577]).unwrap();
        assert!(matches!(
            read_managed(root.path(), "large"),
            Err(Error::Invalid(_))
        ));
        assert_regular_refusal(read_managed(root.path(), "dir"));
        mkfifo(&root.path().join("fifo"));
        let fifo_root = root.path().to_path_buf();
        assert_regular_refusal(without_blocking(move || read_managed(&fifo_root, "fifo")));
        // Errors match the path-based read they replace, input by input.
        for relative in [
            "dir/file",
            "dir/absent",
            "linked/secret",
            "dir/leaf",
            "dir/dead",
            "large",
            "dir",
        ] {
            let old = crate::safe_path(root.path(), relative)
                .and_then(|path| crate::read_small(&path))
                .map_err(|error| error.to_string());
            let new = read_managed(root.path(), relative).map_err(|error| error.to_string());
            assert_eq!(new, old, "{relative}");
        }
    }

    /// The existence probe refuses symlinks like `safe_path` and reports any entry type as present.
    #[test]
    fn exists_probes_through_handles() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("dir")).unwrap();
        fs::write(root.path().join("dir/file"), b"x").unwrap();
        mkfifo(&root.path().join("dir/fifo"));
        assert!(exists(root.path(), "dir/file").unwrap());
        assert!(exists(root.path(), "dir").unwrap());
        assert!(exists(root.path(), "dir/fifo").unwrap());
        assert!(!exists(root.path(), "dir/absent").unwrap());
        assert!(!exists(root.path(), "absent/file").unwrap());
        assert!(!exists(&root.path().join("no-root"), "file").unwrap());
        symlink(outside.path(), root.path().join("linked")).unwrap();
        symlink(outside.path().join("gone"), root.path().join("dir/dead")).unwrap();
        for relative in ["linked", "linked/file", "dir/dead"] {
            assert_symlink_refusal(exists(root.path(), relative));
        }
        assert!(listing(outside.path()).is_empty());
    }

    /// Race regression: removal through a held parent lands in the walked inode after a symlink swap.
    #[test]
    fn held_parent_handle_survives_directory_swap_for_removal() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("managed")).unwrap();
        fs::write(root.path().join("managed/journal"), b"inside").unwrap();
        fs::write(root.path().join("managed/sibling"), b"sibling").unwrap();
        // The outside directory holds a same-named victim a path-based unlink would delete.
        fs::write(outside.path().join("journal"), b"outside").unwrap();
        let walked = fs::metadata(root.path().join("managed")).unwrap().ino();
        let parent = handles::open_parent(root.path(), "managed/journal")
            .unwrap()
            .unwrap();
        fs::rename(root.path().join("managed"), root.path().join("original")).unwrap();
        symlink(outside.path(), root.path().join("managed")).unwrap();

        handles::remove_at(&parent.directory, &parent.leaf).unwrap();
        parent.directory.sync_all().unwrap();
        assert_eq!(parent.directory.metadata().unwrap().ino(), walked);
        assert_eq!(listing(&root.path().join("original")), ["sibling"]);
        assert_eq!(listing(outside.path()), ["journal"]);
        assert_eq!(
            fs::read(outside.path().join("journal")).unwrap(),
            b"outside"
        );

        // A fresh walk now sees the symlink and refuses it.
        assert_symlink_refusal(
            remove(root.path(), "managed/journal", "invalid parent").map(|_| ()),
        );
        assert_eq!(listing(outside.path()), ["journal"]);
    }

    /// Race regression: directory creation through a held parent lands in the walked inode after a symlink swap.
    #[test]
    fn held_parent_handle_survives_directory_swap_for_creation() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("managed")).unwrap();
        let walked = fs::metadata(root.path().join("managed")).unwrap().ino();
        // The walk `create_parents` starts with: hold `managed`, the last existing component.
        let parent = handles::open_parent(root.path(), "managed/workflows")
            .unwrap()
            .unwrap();
        fs::rename(root.path().join("managed"), root.path().join("original")).unwrap();
        symlink(outside.path(), root.path().join("managed")).unwrap();

        let created = handles::directory_at(&parent.directory, OsStr::new("workflows")).unwrap();
        let nested = handles::directory_at(&created, OsStr::new("nested")).unwrap();
        assert_eq!(parent.directory.metadata().unwrap().ino(), walked);
        let original = root.path().join("original");
        assert_eq!(listing(&original), ["workflows"]);
        assert_eq!(listing(&original.join("workflows")), ["nested"]);
        assert_eq!(
            nested.metadata().unwrap().ino(),
            fs::metadata(original.join("workflows/nested"))
                .unwrap()
                .ino()
        );
        assert!(listing(outside.path()).is_empty());

        // A fresh walk now sees the symlink and refuses it, creating nothing outside.
        assert_symlink_refusal(ensure_parent(root.path(), "managed/other/ci.yml"));
        assert!(listing(outside.path()).is_empty());
    }
}

/// Not-found in the I/O category, as a by-path open of a missing entry reports it.
#[cfg(unix)]
fn not_found() -> Error {
    Error::Io(rustix::io::Errno::NOENT.into())
}

/// Read a bounded regular managed file under `root`, reporting absence as an I/O not-found error.
///
/// The Unix walk holds directory handles, so this keeps every guarantee of
/// `read_small(&safe_path(root, relative)?)` (symlink refusal at any component,
/// the regular-file rule, the 1 MiB bound and the same error variants) while a
/// component swapped after validation cannot redirect the read.
pub(crate) fn read_managed(root: &Path, relative: &str) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        optional_bytes(root, relative)?.ok_or_else(not_found)
    }
    #[cfg(not(unix))]
    {
        crate::read_small(&crate::safe_path(root, relative)?)
    }
}

/// Report whether a managed entry of any type exists under `root`.
///
/// Symlinks are refused at every component, including the leaf, exactly as
/// `safe_path` refuses them; a missing root or intermediate directory is absence.
pub(crate) fn exists(root: &Path, relative: &str) -> Result<bool> {
    #[cfg(unix)]
    {
        match handles::open_parent(root, relative)? {
            Some(parent) => handles::probe_at(&parent.directory, &parent.leaf),
            None => Ok(false),
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(crate::safe_path(root, relative)?) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

/// Create only the missing parent directories of a managed path, syncing each creation.
///
/// On Unix every intermediate component is created with `mkdirat` relative to
/// its held parent and then opened with `O_DIRECTORY | O_NOFOLLOW`; the parent
/// of each directory actually created is fsynced before descending. A symlink or
/// non-directory at an intermediate component is refused, as is a symlinked leaf.
/// Empty created directories are retained on rollback; unrelated directories are
/// never removed.
pub(crate) fn ensure_parent(root: &Path, relative: &str) -> Result<()> {
    #[cfg(unix)]
    {
        Path::new(relative)
            .parent()
            .ok_or(Error::Transaction("invalid bootstrap parent"))?;
        handles::create_parents(root, relative)
    }
    #[cfg(not(unix))]
    {
        let parent = Path::new(relative)
            .parent()
            .ok_or(Error::Transaction("invalid bootstrap parent"))?;
        let mut current = std::path::PathBuf::new();
        for component in parent.components() {
            current.push(component);
            let relative = current
                .to_str()
                .ok_or(Error::Transaction("invalid bootstrap path"))?;
            let directory = crate::safe_path(root, relative)?;
            match std::fs::create_dir(&directory) {
                Ok(()) => sync_directory(
                    directory
                        .parent()
                        .ok_or(Error::Transaction("invalid directory parent"))?,
                )?,
                Err(error)
                    if error.kind() == std::io::ErrorKind::AlreadyExists
                        && std::fs::symlink_metadata(&directory)?.is_dir() => {}
                Err(error) => return Err(error.into()),
            }
        }
        crate::safe_path(root, relative)?;
        Ok(())
    }
}

/// A managed leaf already unlinked from its parent directory, whose removal is not yet durable.
///
/// The caller decides how a failed directory sync is reported; on Unix the sync
/// goes through the parent handle that performed the unlink, never a fresh walk.
#[must_use = "a removal is durable only after its parent directory is synced"]
pub(crate) struct Removed {
    #[cfg(unix)]
    parent: File,
    #[cfg(not(unix))]
    parent: std::path::PathBuf,
}

impl Removed {
    /// Sync the parent directory so the removed entry stays removed after a crash.
    pub(crate) fn sync(self) -> Result<()> {
        #[cfg(unix)]
        {
            self.parent.sync_all()?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            sync_directory(&self.parent)
        }
    }
}

/// Unlink one regular managed file relative to its held parent directory.
///
/// A symlink at any component, including the leaf, is refused and nothing is
/// unlinked; any other non-regular leaf is refused with the regular-file rule.
/// A missing leaf or parent directory is an I/O not-found error, as a by-path
/// `remove_file` reported it. `parent_msg` is the refusal for a path without a
/// parent directory, which only the non-Unix path walk can reach.
pub(crate) fn remove(root: &Path, relative: &str, parent_msg: &'static str) -> Result<Removed> {
    #[cfg(unix)]
    {
        let _ = parent_msg;
        let parent = handles::open_parent(root, relative)?.ok_or_else(not_found)?;
        handles::remove_at(&parent.directory, &parent.leaf)?;
        Ok(Removed {
            parent: parent.directory,
        })
    }
    #[cfg(not(unix))]
    {
        let path = crate::safe_path(root, relative)?;
        std::fs::remove_file(&path)?;
        Ok(Removed {
            parent: path
                .parent()
                .ok_or(Error::Transaction(parent_msg))?
                .to_path_buf(),
        })
    }
}

/// Read a regular optional input while preserving absence and propagating unsafe-file failures.
pub(crate) fn optional_bytes(root: &Path, relative: &str) -> Result<Option<Vec<u8>>> {
    #[cfg(unix)]
    {
        match handles::open_parent(root, relative)? {
            Some(parent) => handles::read_at(&parent.directory, &parent.leaf),
            None => Ok(None),
        }
    }
    #[cfg(not(unix))]
    {
        let path = crate::safe_path(root, relative)?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Ok(Some(crate::read_small(&path)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

/// Encode the record as stable JSON bytes for persistence and identity checks.
pub(crate) fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|_| Error::Json)?;
    if bytes.len() > 1_048_576 {
        return Err(Error::Transaction("transaction exceeds 1 MiB"));
    }
    Ok(bytes)
}

/// Convert exact record bytes to UTF-8, rejecting unsupported text.
pub(crate) fn text(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::Transaction("managed input must be UTF-8"))
}

// serde's Value/BTreeMap parsers otherwise accept repeated object keys. Strict
// parsing also checks nested metadata, whose Cargo-facing structs tolerate extras.
struct StrictValue(serde_json::Value);

impl<'de> Deserialize<'de> for StrictValue {
    /// Use the strict JSON visitor so duplicate fields and unsupported values cannot conceal record content.
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StrictValue;
            /// Describe the strict JSON value shape to the deserializer without echoing input values.
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("JSON without duplicate keys")
            }
            /// Retain a JSON boolean without numeric coercion.
            fn visit_bool<E: serde::de::Error>(
                self,
                value: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            /// Retain a signed integer as a JSON number.
            fn visit_i64<E: serde::de::Error>(
                self,
                value: i64,
            ) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            /// Retain an unsigned integer as a JSON number.
            fn visit_u64<E: serde::de::Error>(
                self,
                value: u64,
            ) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            /// Reject nonfinite floating-point values before constructing a JSON number.
            fn visit_f64<E: serde::de::Error>(
                self,
                value: f64,
            ) -> std::result::Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(|number| StrictValue(number.into()))
                    .ok_or_else(|| E::custom("invalid JSON number"))
            }
            /// Copy a borrowed JSON string into the strict value tree.
            fn visit_str<E: serde::de::Error>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            /// Retain an owned JSON string without interpreting it as another type.
            fn visit_string<E: serde::de::Error>(
                self,
                value: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            /// Represent an absent optional JSON value as null.
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(serde_json::Value::Null))
            }
            /// Represent a JSON unit value as null.
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                self.visit_none()
            }
            /// Recursively deserialize each array member through the same strict value reader.
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictValue(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(StrictValue(values.into()))
            }
            /// Reject duplicate object keys while recursively reading every value.
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((key, StrictValue(value))) =
                    map.next_entry::<String, StrictValue>()?
                {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(StrictValue(values.into()))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Parse the bounded JSON record through the strict duplicate-key-rejecting reader.
pub(crate) fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let StrictValue(value) = serde_json::from_slice(bytes)
        .map_err(|_| Error::Transaction("invalid transaction JSON"))?;
    let typed: T = serde_json::from_value(value.clone())
        .map_err(|_| Error::Transaction("invalid transaction JSON"))?;
    if serde_json::to_value(&typed).map_err(|_| Error::Json)? != value {
        return Err(Error::Transaction(
            "unknown or missing transaction JSON fields",
        ));
    }
    Ok(typed)
}

/// Own a transaction lock and release it before closing its file descriptor.
/// A concurrent spawn can briefly inherit a duplicate descriptor; closing only
/// the parent descriptor can leave a completed transaction's flock active.
pub(crate) struct TransactionLock(File);

impl Drop for TransactionLock {
    /// End the transaction's lock even while a duplicate descriptor remains open.
    fn drop(&mut self) {
        // Close is NOT a fallback while a child holds a duplicate descriptor; retry EINTR.
        while let Err(error) = self.0.unlock() {
            if error.kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

/// Acquire the persistent kernel lock shared by Armorer transaction versions.
pub(crate) fn lock(root: &Path) -> Result<TransactionLock> {
    #[cfg(unix)]
    let file = handles::lock_file(root)?;
    #[cfg(not(unix))]
    let file = {
        let directory = crate::safe_path(root, ".armorer")?;
        match std::fs::create_dir(&directory) {
            Ok(()) => sync_directory(root)?,
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists && directory.is_dir() => {}
            Err(error) => return Err(error.into()),
        }
        let path = crate::safe_path(root, ".armorer/apply.lock")?;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?
    };
    // Validate the opened handle; a path re-stat would race a symlink swap.
    if !file.metadata()?.is_file() {
        return Err(Error::Transaction("apply lock must be a regular file"));
    }
    match file.try_lock() {
        Ok(()) => Ok(TransactionLock(file)),
        Err(TryLockError::WouldBlock) => {
            Err(Error::Transaction("another Armorer transaction is active"))
        }
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Sync parent metadata so completed file replacements have a durable directory entry.
///
/// Only the non-Unix path walk reaches this by path; on Unix every managed
/// directory (and the repository root) is synced through a held handle.
/// It always fails, and its callers have already created, replaced or removed the entry by then.
#[cfg(not(unix))]
fn sync_directory(path: &Path) -> Result<()> {
    // Initial mutation support is Unix, matching the supported host platforms.
    let _ = path;
    Err(Error::Transaction(
        "durable transactions require a supported Unix host",
    ))
}

/// Write and sync a temporary regular file, then atomically replace the approved destination.
pub(crate) fn replace(root: &Path, relative: &str, bytes: &[u8], absent: bool) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = handles::open_parent(root, relative)?
            .ok_or_else(|| Error::Io(rustix::io::Errno::NOENT.into()))?;
        handles::replace_at(
            &parent.directory,
            &parent.leaf,
            bytes,
            absent,
            new_file_mode(relative),
        )
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let destination = crate::safe_path(root, relative)?;
        let parent = destination
            .parent()
            .ok_or(Error::Transaction("invalid destination"))?;
        let mut staging = tempfile::NamedTempFile::new_in(parent)?;
        staging.write_all(bytes)?;
        if !absent {
            staging
                .as_file()
                .set_permissions(std::fs::metadata(&destination)?.permissions())?;
        }
        staging.as_file().sync_all()?;
        if absent {
            staging
                .persist_noclobber(&destination)
                .map_err(|error| error.error)?;
        } else {
            staging.persist(&destination).map_err(|error| error.error)?;
        }
        sync_directory(parent)
    }
}

/// Whether `relative` names a transaction journal under `.armorer/`. A journal embeds
/// the full approved plan and is transient, so unlike committed managed files it stays private.
#[cfg(unix)]
fn is_journal(relative: &str) -> bool {
    relative.strip_prefix(".armorer/").is_some_and(|name| {
        !name.contains('/')
            && (name == "journal.json"
                || name.ends_with("-journal-v1.json")
                || name.ends_with("-journal-v2.json"))
    })
}

/// Mode requested for a newly created managed file: private for journals, shareable otherwise.
#[cfg(unix)]
fn new_file_mode(relative: &str) -> rustix::fs::RawMode {
    if is_journal(relative) {
        handles::PRIVATE_NEW_FILE_MODE
    } else {
        handles::NEW_FILE_MODE
    }
}

/// Directory-handle primitives behind every managed read and write on Unix.
#[cfg(unix)]
mod handles {
    use crate::{
        Error, INPUT_CHANGED, REGULAR_INPUT, Result, SYMLINK_COMPONENT, plain_components,
        read_limited,
    };
    use rustix::{
        fs::{AtFlags, FileType, Mode, OFlags, RawMode, Stat},
        io::Errno,
    };
    use std::{
        ffi::{OsStr, OsString},
        fs::File,
        io::Write,
        os::fd::{AsFd, BorrowedFd, OwnedFd},
        path::Path,
    };

    /// Mode requested for the staging file of an update; the destination's mode is applied before rename.
    const STAGING_MODE: RawMode = 0o600;
    /// Mode requested for a newly created managed file, subject to the process umask.
    /// Managed files (workflow YAML, lock, policy) are meant to be committed and shared.
    pub(super) const NEW_FILE_MODE: RawMode = 0o644;
    /// Mode requested for a newly created transaction journal, subject to the process umask.
    pub(super) const PRIVATE_NEW_FILE_MODE: RawMode = 0o600;
    /// Prefix of staging entries created next to a destination.
    pub(super) const STAGING_PREFIX: &str = ".armorer-tmp-";
    /// Bounded retries when a random staging name is already taken.
    const STAGING_ATTEMPTS: usize = 64;

    /// The held directory that directly contains a managed leaf.
    pub(crate) struct Parent {
        pub(crate) directory: File,
        pub(crate) leaf: OsString,
    }

    /// Convert a system error into the crate's I/O category.
    fn os(error: Errno) -> Error {
        Error::Io(error.into())
    }

    /// Classify an entry's file type from its non-following stat.
    fn kind(stat: &Stat) -> FileType {
        FileType::from_raw_mode(stat.st_mode)
    }

    /// Inspect one entry of a held directory without following it; a symlink is refused.
    fn entry(directory: BorrowedFd<'_>, name: &OsStr) -> Result<Option<Stat>> {
        match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if kind(&stat) == FileType::Symlink => {
                Err(Error::Path(SYMLINK_COMPONENT.into()))
            }
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(os(error)),
        }
    }

    /// Report a failed relative open, preferring the symlink refusal when the entry is now a symlink.
    fn refused(directory: BorrowedFd<'_>, name: &OsStr, error: Errno) -> Error {
        match entry(directory, name) {
            Err(symlink @ Error::Path(_)) => symlink,
            _ => os(error),
        }
    }

    /// Open a repository root as a directory. The root itself may be reached
    /// through a symlink, matching `safe_path`, which never inspects the root.
    fn root_directory(root: &Path) -> Result<Option<OwnedFd>> {
        match rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(fd)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(os(error)),
        }
    }

    /// Open a child directory relative to a held handle without following a symlink.
    fn child_directory(parent: BorrowedFd<'_>, name: &OsStr) -> Result<Option<OwnedFd>> {
        match entry(parent, name)? {
            None => return Ok(None),
            Some(stat) if kind(&stat) != FileType::Directory => return Err(os(Errno::NOTDIR)),
            Some(_) => {}
        }
        match rustix::fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(fd)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(refused(parent, name, error)),
        }
    }

    /// Walk every intermediate component of `relative` through held directory handles.
    ///
    /// Lexical validation is shared with `safe_path`. Returns `None` when the
    /// root or an intermediate directory is missing; the leaf is not inspected.
    pub(crate) fn open_parent(root: &Path, relative: &str) -> Result<Option<Parent>> {
        let components = plain_components(relative)?;
        let Some((leaf, intermediate)) = components.split_last() else {
            return Err(Error::Path("expected a plain relative path".into()));
        };
        let Some(mut directory) = root_directory(root)? else {
            return Ok(None);
        };
        for name in intermediate {
            match child_directory(directory.as_fd(), name)? {
                Some(child) => directory = child,
                None => return Ok(None),
            }
        }
        Ok(Some(Parent {
            directory: File::from(directory),
            leaf: leaf.to_os_string(),
        }))
    }

    /// Read a bounded regular leaf relative to a held directory, preserving absence.
    ///
    /// Keeps `read_small`'s guarantees: special files are refused before any
    /// open, the open is non-blocking and non-following, and the opened inode
    /// must be the one inspected in the same held directory.
    pub(crate) fn read_at(directory: &File, leaf: &OsStr) -> Result<Option<Vec<u8>>> {
        let directory = directory.as_fd();
        let Some(before) = entry(directory, leaf)? else {
            return Ok(None);
        };
        if kind(&before) != FileType::RegularFile {
            return Err(Error::Path(REGULAR_INPUT.into()));
        }
        let fd = rustix::fs::openat(
            directory,
            leaf,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| refused(directory, leaf, error))?;
        let opened = rustix::fs::fstat(&fd).map_err(os)?;
        if kind(&opened) != FileType::RegularFile {
            return Err(Error::Path(REGULAR_INPUT.into()));
        }
        if before.st_dev != opened.st_dev || before.st_ino != opened.st_ino {
            return Err(Error::Path(INPUT_CHANGED.into()));
        }
        read_limited(File::from(fd)).map(Some)
    }

    /// Report whether `leaf` exists in a held directory, refusing a symlinked leaf.
    pub(crate) fn probe_at(directory: &File, leaf: &OsStr) -> Result<bool> {
        Ok(entry(directory.as_fd(), leaf)?.is_some())
    }

    /// Unlink a regular `leaf` relative to an already held directory handle.
    ///
    /// The leaf is inspected with a non-following stat first: absence is an
    /// I/O not-found error, a symlink is refused with the shared symlink
    /// refusal and any other non-regular entry with the regular-file rule, so
    /// nothing unexpected is ever unlinked. `unlinkat` itself never follows
    /// the leaf, and the directory is not synced here; the caller syncs it.
    pub(crate) fn remove_at(directory: &File, leaf: &OsStr) -> Result<()> {
        let held = directory.as_fd();
        let stat = entry(held, leaf)?.ok_or_else(|| os(Errno::NOENT))?;
        if kind(&stat) != FileType::RegularFile {
            return Err(Error::Path(REGULAR_INPUT.into()));
        }
        rustix::fs::unlinkat(held, leaf, AtFlags::empty())
            .map_err(|error| refused(held, leaf, error))
    }

    /// Open the child directory `name` of a held directory, creating it first when missing.
    ///
    /// A new directory requests mode 0777 under the process umask, as
    /// `fs::create_dir` did, and the held parent is fsynced after a creation.
    /// A symlink is refused; an existing non-directory reports the creation
    /// conflict (`AlreadyExists`) a by-path `create_dir` reported.
    pub(crate) fn directory_at(parent: &File, name: &OsStr) -> Result<File> {
        let held = parent.as_fd();
        let created = match entry(held, name)? {
            Some(stat) if kind(&stat) == FileType::Directory => false,
            Some(_) => return Err(os(Errno::EXIST)),
            None => match rustix::fs::mkdirat(held, name, Mode::from_raw_mode(0o777)) {
                Ok(()) => {
                    parent.sync_all()?;
                    true
                }
                // Created concurrently: the open below decides whether it is usable.
                Err(Errno::EXIST) => false,
                Err(error) => return Err(os(error)),
            },
        };
        match rustix::fs::openat(
            held,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(File::from(fd)),
            Err(error) => Err(match refused(held, name, error) {
                Error::Io(_) if !created => os(Errno::EXIST),
                other => other,
            }),
        }
    }

    /// Create every missing intermediate directory of `relative` through held handles.
    ///
    /// Lexical validation is shared with `safe_path` and happens before any
    /// creation. The leaf itself is only inspected: a symlinked leaf is refused,
    /// matching the final `safe_path` check of the path-based walk.
    pub(crate) fn create_parents(root: &Path, relative: &str) -> Result<()> {
        let components = plain_components(relative)?;
        let Some((leaf, intermediate)) = components.split_last() else {
            return Err(Error::Path("expected a plain relative path".into()));
        };
        let Some(directory) = root_directory(root)? else {
            // A missing root only fails once a directory has to be created in it.
            return if intermediate.is_empty() {
                Ok(())
            } else {
                Err(os(Errno::NOENT))
            };
        };
        let mut directory = File::from(directory);
        for name in intermediate {
            directory = directory_at(&directory, name)?;
        }
        entry(directory.as_fd(), leaf)?;
        Ok(())
    }

    /// Choose an unpredictable staging name; `O_EXCL` turns a collision into a retry, never a reuse.
    fn staging_name() -> OsString {
        use std::{
            hash::{BuildHasher, Hasher},
            sync::atomic::{AtomicU64, Ordering},
        };
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let mut hasher = std::hash::RandomState::new().build_hasher();
        hasher.write_u64(SEQUENCE.fetch_add(1, Ordering::Relaxed));
        hasher.write_u32(std::process::id());
        OsString::from(format!("{STAGING_PREFIX}{:016x}", hasher.finish()))
    }

    /// A staging file inside a held directory, removed by name on every failure path.
    struct Staged<'a> {
        directory: BorrowedFd<'a>,
        name: OsString,
        file: File,
        armed: bool,
    }

    impl<'a> Staged<'a> {
        /// Create a fresh staging leaf with `O_CREAT | O_EXCL | O_NOFOLLOW`.
        fn create(directory: BorrowedFd<'a>, mode: RawMode) -> Result<Self> {
            for _ in 0..STAGING_ATTEMPTS {
                let name = staging_name();
                match rustix::fs::openat(
                    directory,
                    &name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(mode),
                ) {
                    Ok(fd) => {
                        return Ok(Self {
                            directory,
                            name,
                            file: File::from(fd),
                            armed: true,
                        });
                    }
                    Err(Errno::EXIST) => {}
                    Err(error) => return Err(os(error)),
                }
            }
            Err(os(Errno::EXIST))
        }

        /// Move the staging leaf onto `leaf` within the same held directory.
        fn persist(mut self, leaf: &OsStr, absent: bool) -> Result<()> {
            if !absent {
                rustix::fs::renameat(self.directory, &self.name, self.directory, leaf)
                    .map_err(os)?;
                self.armed = false;
                return Ok(());
            }
            #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
            match rustix::fs::renameat_with(
                self.directory,
                &self.name,
                self.directory,
                leaf,
                rustix::fs::RenameFlags::NOREPLACE,
            ) {
                Ok(()) => {
                    self.armed = false;
                    return Ok(());
                }
                // Kernel or filesystem without the no-replace rename: fall back to a hard link.
                Err(error)
                    if error == Errno::NOSYS
                        || error == Errno::INVAL
                        || error == Errno::NOTSUP
                        || error == Errno::OPNOTSUPP => {}
                Err(error) => return Err(os(error)),
            }
            // `linkat` never replaces an existing name; dropping `self` then unlinks the staging name.
            rustix::fs::linkat(
                self.directory,
                &self.name,
                self.directory,
                leaf,
                AtFlags::empty(),
            )
            .map_err(os)
        }
    }

    impl Drop for Staged<'_> {
        /// Remove the staging name from the held directory unless a rename consumed it.
        fn drop(&mut self) {
            if self.armed {
                let _ = rustix::fs::unlinkat(self.directory, &self.name, AtFlags::empty());
            }
        }
    }

    /// Replace `leaf` inside an already held directory handle.
    ///
    /// The staging file is created, written and fsynced in `directory`, renamed
    /// within `directory`, and `directory` is then fsynced. With `absent` the
    /// destination is never clobbered and a new file is requested with `new_mode`;
    /// otherwise its mode is preserved.
    pub(crate) fn replace_at(
        directory: &File,
        leaf: &OsStr,
        bytes: &[u8],
        absent: bool,
        new_mode: RawMode,
    ) -> Result<()> {
        let held = directory.as_fd();
        let current = entry(held, leaf)?;
        let preserved = if absent {
            None
        } else {
            Some(current.ok_or_else(|| os(Errno::NOENT))?.st_mode)
        };
        let staged = Staged::create(held, if absent { new_mode } else { STAGING_MODE })?;
        (&staged.file).write_all(bytes)?;
        if let Some(mode) = preserved {
            rustix::fs::fchmod(&staged.file, Mode::from_raw_mode(mode)).map_err(os)?;
        }
        staged.file.sync_all()?;
        staged.persist(leaf, absent)?;
        directory.sync_all()?;
        Ok(())
    }

    /// Open `.armorer/apply.lock` through held handles, creating only what is missing.
    pub(crate) fn lock_file(root: &Path) -> Result<File> {
        let root = File::from(root_directory(root)?.ok_or_else(|| os(Errno::NOENT))?);
        let control = OsStr::new(".armorer");
        entry(root.as_fd(), control)?;
        let created = match rustix::fs::mkdirat(&root, control, Mode::from_raw_mode(0o777)) {
            Ok(()) => {
                root.sync_all()?;
                true
            }
            Err(Errno::EXIST) => false,
            Err(error) => return Err(os(error)),
        };
        let directory = match rustix::fs::openat(
            &root,
            control,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(error) => {
                return Err(match refused(root.as_fd(), control, error) {
                    // An existing non-directory reports the creation conflict, as before.
                    Error::Io(_) if !created => os(Errno::EXIST),
                    other => other,
                });
            }
        };
        let leaf = OsStr::new("apply.lock");
        if let Some(stat) = entry(directory.as_fd(), leaf)? {
            // Refuse special files without opening them, keeping the error a by-path open reported.
            match kind(&stat) {
                FileType::RegularFile => {}
                FileType::Directory => return Err(os(Errno::ISDIR)),
                FileType::Socket => return Err(os(Errno::NXIO)),
                _ => return Err(Error::Transaction("apply lock must be a regular file")),
            }
        }
        let fd = rustix::fs::openat(
            &directory,
            leaf,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o666),
        )
        .map_err(|error| refused(directory.as_fd(), leaf, error))?;
        Ok(File::from(fd))
    }
}

/// Source guard: path-based removal, directory creation and managed reads stay in this module.
///
/// Every production line under `src/` outside `filesystem.rs` and `lib.rs` is
/// scanned for `remove_file`, `create_dir` (including `create_dir_all`) and
/// `read_small(&…safe_path(`. `#[cfg(test)]` items, test-only module files and
/// whole-line comments are skipped. The few remaining calls work on private
/// temporary directories Armorer itself created, never a repository root; each
/// is allowed by its exact line with the reason, so any edit to one forces a
/// fresh review here.
#[cfg(test)]
mod source_guard {
    use std::{
        collections::BTreeSet,
        fs,
        path::{Path, PathBuf},
    };

    /// Files that own the path-based fallbacks and the lexical gate.
    const OWNERS: [&str; 2] = ["src/filesystem.rs", "src/lib.rs"];

    /// Exact trimmed production lines allowed to keep a path-based call, with the reason.
    const ALLOWED: &[(&str, &str, &str)] = &[
        (
            "src/discovery.rs",
            "std::fs::create_dir_all(&output)?;",
            "mirrors manifest directories into the private discovery snapshot, not the repository",
        ),
        (
            "src/discovery.rs",
            "std::fs::create_dir(&snapshot_root)?;",
            "creates the snapshot root inside a fresh owner-only discovery tempdir",
        ),
        (
            "src/discovery.rs",
            "std::fs::create_dir(&cargo_home)?;",
            "creates an isolated CARGO_HOME inside the same private discovery tempdir",
        ),
        (
            "src/verification/publication/github.rs",
            "fs::create_dir(workspace.path().join(\"config\"))?;",
            "creates the verifier's config directory inside its private workspace tempdir",
        ),
        (
            "src/verification/sigstore.rs",
            "fs::create_dir(&home)?;",
            "creates a sterile HOME inside a private per-request verification slot",
        ),
        (
            "src/verification/cyclonedx.rs",
            "fs::create_dir(&bundle_directory)?;",
            "creates the validator bundle directory inside its private workspace tempdir",
        ),
        (
            "src/verification/cyclonedx.rs",
            "fs::create_dir(&home)?;",
            "creates a sterile HOME inside a private per-request tempdir",
        ),
    ];

    /// Every `.rs` file below `dir`, relative to the crate root with `/` separators.
    fn sources(crate_root: &Path, dir: &Path, files: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(crate_root, &path, files);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let relative = path.strip_prefix(crate_root).unwrap();
                files.push(relative.to_str().unwrap().replace('\\', "/"));
            }
        }
    }

    /// Whether a trimmed line opens a test-only item.
    fn test_attribute(trimmed: &str) -> bool {
        trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test")
    }

    /// Production lines of one file with their 1-based numbers, plus out-of-line test modules declared in it.
    ///
    /// A `#[cfg(test)]` item spans from its first line to the closing brace at
    /// the same indentation, which rustfmt guarantees; a `;`-terminated item is
    /// one line, and `mod name;` marks `name`'s file as test-only.
    fn production(source: &str) -> (Vec<(usize, &str)>, Vec<String>) {
        let mut lines = Vec::new();
        let mut test_modules = Vec::new();
        let mut pending = false;
        let mut closing: Option<String> = None;
        for (index, line) in source.lines().enumerate() {
            let trimmed = line.trim();
            if let Some(close) = &closing {
                if line == close {
                    closing = None;
                }
                continue;
            }
            if test_attribute(trimmed) {
                pending = true;
                continue;
            }
            if pending {
                if trimmed.starts_with("#[") || trimmed.starts_with("//") || trimmed.is_empty() {
                    continue;
                }
                pending = false;
                if let Some(name) = trimmed
                    .strip_prefix("mod ")
                    .or_else(|| trimmed.strip_prefix("pub(crate) mod "))
                    .and_then(|rest| rest.strip_suffix(';'))
                {
                    test_modules.push(name.to_owned());
                } else if trimmed.ends_with('{') {
                    let indent = &line[..line.len() - line.trim_start().len()];
                    closing = Some(format!("{indent}}}"));
                }
                continue;
            }
            if trimmed.starts_with("//") {
                continue;
            }
            lines.push((index + 1, line));
        }
        (lines, test_modules)
    }

    /// The file holding module `name` declared in `declaring` (`a/mod.rs` or `lib.rs` style, or `a/b.rs`).
    fn module_file(declaring: &str, name: &str) -> String {
        let path = Path::new(declaring);
        let directory = path.parent().unwrap();
        let stem = path.file_stem().unwrap().to_str().unwrap();
        let base: PathBuf = if matches!(stem, "mod" | "lib" | "main") {
            directory.to_path_buf()
        } else {
            directory.join(stem)
        };
        base.join(format!("{name}.rs"))
            .to_str()
            .unwrap()
            .replace('\\', "/")
    }

    /// Whether whitespace-free source reads a file through a path that `safe_path` returned.
    fn reads_validated_path(compact: &str) -> bool {
        compact.match_indices("read_small(&").any(|(index, _)| {
            let rest = &compact[index + "read_small(&".len()..];
            let callee: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                .collect();
            callee == "safe_path" || callee.ends_with("::safe_path")
        })
    }

    /// The stripping rules themselves: test items and comments vanish, production stays.
    #[test]
    fn production_lines_skip_test_items_and_comments() {
        let source = "fn keep() {}\n// fs::remove_file(x)\n#[cfg(test)]\n/// doc\nmod tests {\n    fn f() {\n        fs::remove_file(x);\n    }\n}\n#[cfg(all(test, unix))]\nmod tests_two;\n#[cfg(test)]\nuse std::fs;\n    fs::create_dir(y)?;\n";
        let (lines, modules) = production(source);
        assert_eq!(
            lines,
            [(1, "fn keep() {}"), (14, "    fs::create_dir(y)?;")]
        );
        assert_eq!(modules, ["tests_two"]);
        assert_eq!(
            module_file("src/verification/publication/mod.rs", "tests"),
            "src/verification/publication/tests.rs"
        );
        assert_eq!(module_file("src/a/b.rs", "c"), "src/a/b/c.rs");
        assert!(reads_validated_path(
            "letb=read_small(&safe_path(root,x)?)?;"
        ));
        assert!(reads_validated_path(
            "crate::read_small(&crate::safe_path(r,x)?)"
        ));
        assert!(!reads_validated_path("read_small(&path)?"));
    }

    /// No production code outside the owners removes, creates directories or reads managed files by path.
    #[test]
    fn path_based_mutation_stays_in_filesystem() {
        let crate_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        sources(crate_root, &crate_root.join("src"), &mut files);
        files.sort();
        let mut test_only = BTreeSet::new();
        for file in &files {
            let source = fs::read_to_string(crate_root.join(file)).unwrap();
            for name in production(&source).1 {
                test_only.insert(module_file(file, &name));
            }
        }
        let mut used = BTreeSet::new();
        let mut violations = Vec::new();
        for file in files
            .iter()
            .filter(|file| !OWNERS.contains(&file.as_str()) && !test_only.contains(*file))
        {
            let source = fs::read_to_string(crate_root.join(file)).unwrap();
            let (lines, _) = production(&source);
            for (number, line) in &lines {
                if !(line.contains("remove_file") || line.contains("create_dir")) {
                    continue;
                }
                match ALLOWED
                    .iter()
                    .position(|(allowed, text, _)| allowed == file && *text == line.trim())
                {
                    Some(index) => {
                        used.insert(index);
                    }
                    None => violations.push(format!("{file}:{number}: {}", line.trim())),
                }
            }
            let compact: String = lines
                .iter()
                .flat_map(|(_, line)| line.chars())
                .filter(|c| !c.is_whitespace())
                .collect();
            if reads_validated_path(&compact) {
                violations.push(format!(
                    "{file}: read_small(&safe_path(..)) on a managed path"
                ));
            }
        }
        assert!(
            violations.is_empty(),
            "path-based managed access outside src/filesystem.rs; use filesystem::remove, \
             ensure_parent, read_managed or optional_bytes instead:\n{}",
            violations.join("\n")
        );
        let stale: Vec<_> = ALLOWED
            .iter()
            .enumerate()
            .filter(|(index, _)| !used.contains(index))
            .map(|(_, (file, text, reason))| format!("{file}: {text} ({reason})"))
            .collect();
        assert!(stale.is_empty(), "stale allowances: {stale:?}");
    }
}
