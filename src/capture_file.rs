//! Capture files, which only their owner may access.
//!
//! Under sudo, the file the user named for one-shot mode is first opened as the
//! user who ran sudo, so that a file of root, such as /etc/ld.so.preload, is
//! never handed over to them. If that user may not open the path, it is opened
//! as root, which keeps saving to directories of root working: a file created
//! that way stays with root. Whoever writes the config can thus still have root
//! create or replace files, with captured frames as content, so whoever chooses
//! the config of a pktflow running as root must be trusted like root.

use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::OpenOptionsExt,
    panic::resume_unwind,
    path::Path,
    ptr, thread,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tracing::warn;

/// Creates a file only its owner can access; fails if the path exists.
pub fn create_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Opens the capture file the user named for one-shot mode.
pub fn open(path: &Path) -> Result<File> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    open_for(path, user_to_open_as(euid, |name| env::var_os(name)))
}

/// The user to open the capture file as, given our euid and the environment.
/// Variables of sudo that cannot be used give a warning and no user.
fn user_to_open_as(euid: u32, var: impl Fn(&str) -> Option<OsString>) -> Option<SudoUser> {
    // Not even read otherwise, so that they cannot cause a warning.
    if euid != 0 {
        return None;
    }
    let read = |name| utf8_var(name, var(name));
    let user = || -> Result<Option<SudoUser>> {
        let uid = read("SUDO_UID")?;
        let gid = read("SUDO_GID")?;
        sudo_user(euid, uid.as_deref(), gid.as_deref())
    };
    user().unwrap_or_else(|e| {
        warn!("Opening the capture file without switching user: {e:#}");
        None
    })
}

/// Opens `path` as `user`, if there is one.
fn open_for(path: &Path, user: Option<SudoUser>) -> Result<File> {
    as_sudo_user_if_possible(path, user, || open_with_current_ids(path))
}

/// Runs `open` as `user`, and as ourselves if `user` may not.
fn as_sudo_user_if_possible<T: Send>(
    path: &Path,
    user: Option<SudoUser>,
    mut open: impl FnMut() -> Result<T> + Send,
) -> Result<T> {
    let Some(user) = user else {
        return open();
    };
    let first = as_user(user, &mut open);
    or_as_self(path, first, open)
}

/// Settles the outcome of the attempt as the user, whose outer error is a
/// failed switch. `again` opens with our own identity.
fn or_as_self<T>(
    path: &Path,
    first: Result<Result<T>>,
    again: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let reason = match first {
        Ok(Ok(opened)) => return Ok(opened),
        Ok(Err(e)) if is_permission_denied(&e) => e,
        Ok(Err(e)) => return Err(e),
        Err(e) => e,
    };
    warn!(
        "Opening capture file {} as root instead of as the user who ran sudo: {reason:#}",
        path.display()
    );
    again()
}

fn is_permission_denied(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

/// Opens a capture file with the current identity, replacing a regular file.
fn open_with_current_ids(path: &Path) -> Result<File> {
    let context = || format!("failed to open capture file {}", path.display());
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_symlink() => bail!(
            "{}: symlinks are not followed; give the real path of the file",
            context()
        ),
        Ok(m) if m.is_file() => fs::remove_file(path)
            .and_then(|()| create_private(path))
            .with_context(context),
        Err(e) if e.kind() == io::ErrorKind::NotFound => create_private(path).with_context(context),
        Err(e) => Err(e).with_context(context),
        // A device, a FIFO, ...: not ours to replace.
        Ok(_) => open_as_is(path).with_context(context),
    }
}

/// Opens a path that is not a regular file, leaving its mode and owner alone.
fn open_as_is(path: &Path) -> io::Result<File> {
    // O_CREAT (`create`) is deliberate although the path exists: without it
    // fs.protected_fifos does not reject another user's FIFO in a sticky
    // directory.
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if file.metadata()?.is_file() {
        return Err(io::Error::other("the path changed while being opened"));
    }
    Ok(file)
}

/// The ids of a user, here the one who ran sudo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SudoUser {
    uid: u32,
    gid: u32,
}

/// Whom to open files as: the user who ran sudo, if we run as root.
fn sudo_user(
    euid: u32,
    sudo_uid: Option<&str>,
    sudo_gid: Option<&str>,
) -> Result<Option<SudoUser>> {
    if euid != 0 {
        return Ok(None);
    }
    let parse = |name: &str, value: &str| {
        value
            .parse::<u32>()
            .with_context(|| format!("{name} is not a user or group id: {value:?}"))
    };
    match (sudo_uid, sudo_gid) {
        (Some(uid), Some(gid)) => Ok(Some(SudoUser {
            uid: parse("SUDO_UID", uid)?,
            gid: parse("SUDO_GID", gid)?,
        })),
        (None, None) => Ok(None),
        (Some(_), None) => bail!("SUDO_UID is set but SUDO_GID is not set"),
        (None, Some(_)) => bail!("SUDO_GID is set but SUDO_UID is not set"),
    }
}

// The calls below change the identity of the calling thread only. Leaving
// fsuid 0 makes the kernel drop CAP_DAC_OVERRIDE and the like for file access.

/// Gives up all supplementary groups.
fn drop_groups() -> io::Result<()> {
    // The raw system call: glibc's setgroups() changes every thread of the
    // process.
    // SAFETY: with a length of 0 the list is not read.
    let status = unsafe { libc::syscall(libc::SYS_setgroups, 0usize, ptr::null::<libc::gid_t>()) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn group_count() -> i32 {
    // SAFETY: with a size of 0 nothing is written.
    unsafe { libc::getgroups(0, ptr::null_mut()) }
}

// Neither of these two reports failure; both return the previous id.

fn set_fsuid(uid: u32) -> u32 {
    // SAFETY: takes an integer and touches no memory.
    unsafe { libc::setfsuid(uid) as u32 }
}

fn set_fsgid(gid: u32) -> u32 {
    // SAFETY: takes an integer and touches no memory.
    unsafe { libc::setfsgid(gid) as u32 }
}

/// An invalid id (-1) changes nothing, so this only reads.
fn current_ids() -> SudoUser {
    SudoUser {
        uid: set_fsuid(u32::MAX),
        gid: set_fsgid(u32::MAX),
    }
}

/// Gives the calling thread the identity of `user` for file access, for good.
fn become_user(user: SudoUser) -> Result<()> {
    // No groups rather than those of the user: a directory the user may write
    // to only through a group is left to the fallback.
    drop_groups().context("failed to drop the supplementary groups")?;
    set_fsgid(user.gid);
    set_fsuid(user.uid);
    ensure!(
        group_count() == 0 && current_ids() == user,
        "the identity of the thread did not change"
    );
    Ok(())
}

/// Runs `f` with the identity of `user`, on a thread of its own that ends
/// afterwards, so that nothing has to be restored.
fn as_user<T: Send>(user: SudoUser, f: impl FnOnce() -> T + Send) -> Result<T> {
    let SudoUser { uid, gid } = user;
    thread::scope(|scope| {
        thread::Builder::new()
            .spawn_scoped(scope, move || become_user(user).map(|()| f()))
            .context("failed to start a thread")?
            .join()
            .unwrap_or_else(|panic| resume_unwind(panic))
    })
    .with_context(|| format!("cannot switch to user {uid}:{gid}"))
}

/// The value of an environment variable; unset is not the same as unreadable.
fn utf8_var(name: &str, value: Option<OsString>) -> Result<Option<String>> {
    value
        .map(|v| {
            v.into_string()
                .map_err(|v| anyhow!("{name} is not valid UTF-8: {v:?}"))
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::{CString, OsStr},
        io::{Read, Write},
        os::unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt, chown},
        },
        path::PathBuf,
    };

    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pktflow-test-{}-{name}", std::process::id()))
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn open_creates_a_missing_file_accessible_only_to_its_owner() {
        let path = temp_path("open-missing");

        let opened = open_for(&path, None);
        let mode = opened.is_ok().then(|| mode_of(&path));
        let _ = fs::remove_file(&path);

        opened.unwrap();
        assert_eq!(mode, Some(0o600));
    }

    #[test]
    fn open_replaces_an_existing_file_that_others_may_hold_open() {
        let path = temp_path("open-replace");
        fs::write(&path, b"old capture").unwrap();
        // Set explicitly so that the umask does not matter.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut held = File::open(&path).unwrap();

        let written = open_for(&path, None).and_then(|mut file| {
            let initial = fs::read(&path)?;
            file.write_all(b"new capture")?;
            Ok((initial, mode_of(&path), fs::read(&path)?))
        });
        let _ = fs::remove_file(&path);
        let mut held_content = String::new();
        held.read_to_string(&mut held_content).unwrap();

        let (initial, mode, content) = written.unwrap();
        assert_eq!(initial, b"");
        assert_eq!(mode, 0o600);
        assert_eq!(content, b"new capture");
        assert_eq!(held_content, "old capture");
    }

    #[test]
    fn a_private_file_is_not_created_over_an_existing_one() {
        let path = std::env::temp_dir().join(format!(
            "pktflow-test-{}-exclusive.pcapng",
            std::process::id()
        ));
        fs::write(&path, b"planted").unwrap();

        let result = create_private(&path);
        let content = fs::read(&path);
        let _ = fs::remove_file(&path);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(content.unwrap(), b"planted");
    }

    #[test]
    fn a_private_file_is_not_created_through_a_symlink() {
        let dir = std::env::temp_dir();
        let link = dir.join(format!("pktflow-test-{}-link.pcapng", std::process::id()));
        let missing = dir.join(format!("pktflow-test-{}-missing", std::process::id()));
        let existing = dir.join(format!("pktflow-test-{}-target", std::process::id()));
        fs::write(&existing, b"target").unwrap();

        std::os::unix::fs::symlink(&missing, &link).unwrap();
        let dangling = create_private(&link);
        let missing_created = missing.exists();
        fs::remove_file(&link).unwrap();

        std::os::unix::fs::symlink(&existing, &link).unwrap();
        let resolving = create_private(&link);
        let content = fs::read(&existing);

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&missing);
        let _ = fs::remove_file(&existing);

        assert_eq!(dangling.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(!missing_created);
        assert_eq!(resolving.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(content.unwrap(), b"target");
    }

    #[test]
    fn open_refuses_a_symlink_and_touches_nothing() {
        let link = temp_path("open-link");
        let missing = temp_path("open-link-missing");
        let existing = temp_path("open-link-target");
        fs::write(&existing, b"target").unwrap();

        std::os::unix::fs::symlink(&missing, &link).unwrap();
        let dangling = open_for(&link, None);
        let dangling_target = fs::read_link(&link);
        let missing_created = missing.exists();
        fs::remove_file(&link).unwrap();

        std::os::unix::fs::symlink(&existing, &link).unwrap();
        let resolving = open_for(&link, None);
        let resolving_target = fs::read_link(&link);
        let content = fs::read(&existing);

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&missing);
        let _ = fs::remove_file(&existing);

        for result in [dangling, resolving] {
            let msg = format!("{:#}", result.unwrap_err());
            assert!(msg.contains("symlinks are not followed"), "{msg}");
            assert!(msg.contains("real path"), "{msg}");
            assert!(msg.contains(&link.display().to_string()), "{msg}");
        }
        assert_eq!(dangling_target.unwrap(), missing);
        assert!(!missing_created);
        assert_eq!(resolving_target.unwrap(), existing);
        assert_eq!(content.unwrap(), b"target");
    }

    #[test]
    fn open_writes_into_a_fifo_without_replacing_it() {
        let path = temp_path("open-fifo");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a NUL terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        // Non-blocking, so that neither end can hang the test.
        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();

        let written = open_for(&path, None).and_then(|mut file| Ok(file.write_all(b"capture")?));
        let metadata = fs::symlink_metadata(&path);
        let _ = fs::remove_file(&path);

        written.unwrap();
        let mut received = Vec::new();
        // A child process spawned by another test holds the write end until it
        // execs, so the end of the data may show as WouldBlock. What was read
        // up to there is in `received`.
        if let Err(e) = reader.read_to_end(&mut received) {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
        }
        assert_eq!(received, b"capture");
        let metadata = metadata.unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
    }

    #[test]
    fn open_accepts_a_character_device() {
        open_for(Path::new("/dev/null"), None).unwrap();
    }

    #[test]
    fn open_reports_a_path_it_cannot_open() {
        let directory = temp_path("open-directory");
        fs::create_dir(&directory).unwrap();
        let orphan = temp_path("open-no-parent").join("rx.pcapng");

        let on_directory = open_for(&directory, None);
        let without_parent = open_for(&orphan, None);
        fs::remove_dir(&directory).unwrap();

        for (result, path) in [(on_directory, directory), (without_parent, orphan)] {
            let msg = format!("{:#}", result.unwrap_err());
            assert!(msg.contains(&path.display().to_string()), "{msg}");
        }
    }

    #[test]
    fn a_regular_file_found_where_another_kind_was_expected_is_rejected() {
        // As if the path had been swapped after it was inspected.
        let path = temp_path("open-swapped");
        fs::write(&path, b"planted").unwrap();

        let result = open_as_is(&path);
        let content = fs::read(&path);
        let _ = fs::remove_file(&path);

        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("changed while being opened"), "{msg}");
        assert_eq!(content.unwrap(), b"planted");
    }

    #[test]
    fn a_symlink_found_where_another_kind_was_expected_is_not_followed() {
        let link = temp_path("swapped-link");
        let missing = temp_path("swapped-link-missing");
        std::os::unix::fs::symlink(&missing, &link).unwrap();

        let result = open_as_is(&link);
        let missing_created = missing.exists();
        fs::remove_file(&link).unwrap();
        let _ = fs::remove_file(&missing);

        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ELOOP));
        assert!(!missing_created);
    }

    #[test]
    fn root_started_through_sudo_opens_as_the_user_who_ran_it() {
        let user = sudo_user(0, Some("1000"), Some("1000")).unwrap();
        assert_eq!(
            user,
            Some(SudoUser {
                uid: 1000,
                gid: 1000
            })
        );
        let user = sudo_user(0, Some("1001"), Some("2002")).unwrap();
        assert_eq!(
            user,
            Some(SudoUser {
                uid: 1001,
                gid: 2002
            })
        );
    }

    #[test]
    fn a_user_other_than_root_stays_itself() {
        let user = sudo_user(1000, Some("1001"), Some("1001")).unwrap();
        assert_eq!(user, None);
        // The variables are not even looked at.
        assert_eq!(sudo_user(1000, Some("x"), None).unwrap(), None);
    }

    /// An environment holding `vars` and nothing else.
    fn env_of<'a>(vars: &'a [(&str, &[u8])]) -> impl Fn(&str) -> Option<OsString> + 'a {
        |name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, value)| OsStr::from_bytes(value).to_owned())
        }
    }

    #[test]
    fn the_user_is_taken_from_the_variables_of_sudo() {
        let env = env_of(&[("SUDO_UID", b"1000"), ("SUDO_GID", b"1001")]);

        let user = user_to_open_as(0, env);

        assert_eq!(
            user,
            Some(SudoUser {
                uid: 1000,
                gid: 1001
            })
        );
    }

    #[test]
    fn a_user_other_than_root_does_not_read_the_variables_of_sudo() {
        let user = user_to_open_as(1000, |name| panic!("{name} was read"));

        assert_eq!(user, None);
    }

    #[test]
    fn root_with_an_unusable_variable_of_sudo_stays_root() {
        let good: &[u8] = b"1000";
        for bad in [None, Some(&b"alice"[..]), Some(&b"10\xff"[..])] {
            for (name, other) in [("SUDO_UID", "SUDO_GID"), ("SUDO_GID", "SUDO_UID")] {
                let mut vars = vec![(other, good)];
                vars.extend(bad.map(|value| (name, value)));

                let user = user_to_open_as(0, env_of(&vars));

                assert_eq!(user, None, "{name}={bad:?}");
            }
        }
    }

    #[test]
    fn root_without_sudo_stays_root() {
        assert_eq!(sudo_user(0, None, None).unwrap(), None);
    }

    #[test]
    fn a_sudo_id_without_the_other_is_an_error() {
        let no_gid = sudo_user(0, Some("1000"), None).unwrap_err();
        assert!(
            no_gid.to_string().contains("SUDO_GID is not set"),
            "{no_gid}"
        );
        let no_uid = sudo_user(0, None, Some("1000")).unwrap_err();
        assert!(
            no_uid.to_string().contains("SUDO_UID is not set"),
            "{no_uid}"
        );
    }

    #[test]
    fn a_sudo_id_that_is_not_a_number_is_an_error() {
        for (uid, gid, name) in [
            ("alice", "1000", "SUDO_UID"),
            ("1000", "-1", "SUDO_GID"),
            ("", "1000", "SUDO_UID"),
        ] {
            let msg = format!("{:#}", sudo_user(0, Some(uid), Some(gid)).unwrap_err());
            assert!(msg.contains(name), "{msg}");
        }
    }

    #[test]
    fn a_variable_that_is_not_utf8_is_an_error_rather_than_absent() {
        let value = OsStr::from_bytes(b"10\xff").to_owned();

        let err = utf8_var("SUDO_UID", Some(value)).unwrap_err();

        assert!(err.to_string().contains("SUDO_UID"), "{err}");
        assert_eq!(utf8_var("SUDO_UID", None).unwrap(), None);
        let value = utf8_var("SUDO_UID", Some("1000".into())).unwrap();
        assert_eq!(value.as_deref(), Some("1000"));
    }

    fn own_ids() -> SudoUser {
        // SAFETY: these calls have no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        SudoUser { uid, gid }
    }

    /// Settles `first` and returns the result along with the number of
    /// attempts it took, the first one included.
    fn settle(first: Result<Result<u32>>) -> (Result<u32>, usize) {
        let mut attempts = 1;
        let result = or_as_self(Path::new("x"), first, || {
            attempts += 1;
            Ok(2)
        });
        (result, attempts)
    }

    #[test]
    fn what_we_may_not_create_or_replace_is_reported_as_permission_denied() {
        if own_ids().uid == 0 {
            // Root may write anywhere.
            return;
        }
        let dir = temp_path("read-only-dir");
        fs::create_dir(&dir).unwrap();
        let missing = dir.join("missing");
        let existing = dir.join("existing");
        fs::write(&existing, b"old").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

        let results = [missing, existing].map(|path| open_with_current_ids(&path));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&dir).unwrap();

        for result in results {
            let error = result.unwrap_err();
            assert!(is_permission_denied(&error), "{error:#}");
        }
    }

    #[test]
    fn what_we_may_not_even_inspect_is_reported_as_permission_denied() {
        if own_ids().uid == 0 {
            // Root may search any directory.
            return;
        }
        let dir = temp_path("closed-dir");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();

        let result = open_with_current_ids(&dir.join("capture"));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&dir).unwrap();

        let error = result.unwrap_err();
        assert!(is_permission_denied(&error), "{error:#}");
    }

    #[test]
    fn only_eacces_and_eperm_count_as_permission_denied() {
        for errno in 1..=4095 {
            let error = anyhow::Error::new(io::Error::from_raw_os_error(errno)).context("wrapped");

            let denied = is_permission_denied(&error);

            let expected = errno == libc::EACCES || errno == libc::EPERM;
            assert_eq!(denied, expected, "errno {errno}");
        }
    }

    #[test]
    fn what_the_user_may_not_open_is_opened_again_as_ourselves() {
        for errno in [libc::EACCES, libc::EPERM] {
            let denied = anyhow::Error::new(io::Error::from_raw_os_error(errno)).context("wrapped");

            let (result, attempts) = settle(Ok(Err(denied)));

            assert_eq!((result.unwrap(), attempts), (2, 2), "errno {errno}");
        }
    }

    #[test]
    fn a_failed_switch_opens_as_ourselves() {
        let (result, attempts) = settle(Err(anyhow!("cannot switch")));
        assert_eq!((result.unwrap(), attempts), (2, 2));
    }

    #[test]
    fn any_other_outcome_is_not_tried_again() {
        let (result, attempts) = settle(Ok(Ok(1)));
        assert_eq!((result.unwrap(), attempts), (1, 1));

        let not_found = io::Error::from_raw_os_error(libc::ENOENT).into();
        for error in [not_found, anyhow!("symlink")] {
            let message = error.to_string();

            let (result, attempts) = settle(Ok(Err(error)));

            assert_eq!((result.unwrap_err().to_string(), attempts), (message, 1));
        }
    }

    #[test]
    fn without_a_sudo_user_there_is_one_attempt() {
        let mut count = 0;

        let result = as_sudo_user_if_possible(Path::new("x"), None, || -> Result<()> {
            count += 1;
            Err(io::Error::from_raw_os_error(libc::EACCES).into())
        });

        result.unwrap_err();
        assert_eq!(count, 1);
    }

    // The tests below need root; run them with `--include-ignored` in a
    // throwaway container.

    const USER: SudoUser = SudoUser {
        uid: 1000,
        gid: 1001,
    };
    const ROOT: SudoUser = SudoUser { uid: 0, gid: 0 };

    /// A new 0755 directory belonging to `owner`.
    fn dir_of(owner: SudoUser, name: &str) -> PathBuf {
        assert_eq!(own_ids().uid, 0, "this test needs root");
        let dir = temp_path(name);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        chown(&dir, Some(owner.uid), Some(owner.gid)).unwrap();
        dir
    }

    fn owner_and_mode(path: &Path) -> (SudoUser, u32) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let owner = SudoUser {
            uid: metadata.uid(),
            gid: metadata.gid(),
        };
        (owner, metadata.permissions().mode() & 0o777)
    }

    #[test]
    #[ignore = "needs root"]
    fn root_creates_a_file_as_the_user_and_becomes_root_again() {
        let dir = dir_of(USER, "root-new");
        let path = dir.join("rx.pcapng");

        let opened = open_for(&path, Some(USER));
        let captured = opened.map(|_| owner_and_mode(&path));
        let ids_after_success = current_ids();
        let failed = as_user(USER, || -> Result<()> { bail!("failing") });
        let ids_after_failure = current_ids();
        let next = dir.join("next");
        let created = create_private(&next).map(|_| owner_and_mode(&next));
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(captured.unwrap(), (USER, 0o600));
        assert_eq!(ids_after_success, ROOT);
        assert!(failed.unwrap().is_err());
        assert_eq!(ids_after_failure, ROOT);
        assert_eq!(created.unwrap(), (ROOT, 0o600));
    }

    #[test]
    #[ignore = "needs root"]
    fn root_replaces_its_file_in_a_directory_of_the_user_by_one_of_the_user() {
        let dir = dir_of(USER, "root-replace");
        let path = dir.join("rx.pcapng");
        fs::write(&path, b"old capture").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let before = owner_and_mode(&path);

        let opened = open_for(&path, Some(USER));
        let after = opened.map(|_| (owner_and_mode(&path), fs::read(&path).unwrap()));
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(before, (ROOT, 0o644));
        assert_eq!(after.unwrap(), ((USER, 0o600), Vec::new()));
    }

    #[test]
    #[ignore = "needs root"]
    fn a_file_the_user_may_not_create_stays_with_root() {
        let dir = dir_of(ROOT, "root-only");
        let missing = dir.join("missing");
        let existing = dir.join("existing");
        fs::write(&existing, b"old").unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).unwrap();

        let results = [missing, existing].map(|path| {
            open_for(&path, Some(USER)).map(|_| (owner_and_mode(&path), fs::read(&path).unwrap()))
        });
        let ids = current_ids();
        fs::remove_dir_all(&dir).unwrap();

        for result in results {
            assert_eq!(result.unwrap(), ((ROOT, 0o600), Vec::new()));
        }
        assert_eq!(ids, ROOT);
    }

    #[test]
    #[ignore = "needs root"]
    fn root_refuses_a_symlink_of_the_user_without_trying_again() {
        let dir = dir_of(USER, "root-link");
        let target_dir = dir_of(ROOT, "root-link-target");
        let target = target_dir.join("target");
        fs::write(&target, b"target").unwrap();
        let link = dir.join("rx.pcapng");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let mut tried_as = Vec::new();
        let observed = as_sudo_user_if_possible(&link, Some(USER), || {
            tried_as.push(current_ids());
            open_with_current_ids(&link)
        });
        let result = open_for(&link, Some(USER));
        let link_target = fs::read_link(&link);
        let content = fs::read(&target);
        let target_owner = owner_and_mode(&target).0;
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&target_dir).unwrap();

        for result in [observed, result] {
            let msg = format!("{:#}", result.unwrap_err());
            assert!(msg.contains("symlinks are not followed"), "{msg}");
        }
        assert_eq!(tried_as, [USER]);
        assert_eq!(link_target.unwrap(), target);
        assert_eq!(content.unwrap(), b"target");
        assert_eq!(target_owner, ROOT);
    }

    #[test]
    fn a_user_without_root_cannot_switch_and_opens_as_itself() {
        let own = own_ids();
        if own.uid == 0 {
            // Root may switch to anyone.
            return;
        }
        let path = temp_path("no-switch");
        let mut ran = false;

        let switched = as_user(own, || ran = true);
        let opened = open_for(&path, Some(own));
        let created = opened.map(|_| mode_of(&path));
        let _ = fs::remove_file(&path);

        let reason = format!("{:?}", switched.unwrap_err());
        assert!(reason.contains("supplementary groups"), "{reason}");
        assert!(!ran);
        assert_eq!(created.unwrap(), 0o600);
    }

    /// The supplementary groups of the calling thread.
    fn thread_groups() -> Vec<u32> {
        let mut groups = [0; 64];
        // SAFETY: the buffer holds as many entries as the call is told.
        let count = unsafe { libc::getgroups(64, groups.as_mut_ptr()) };
        groups[..usize::try_from(count).unwrap()].to_vec()
    }

    /// Without it, dropping the groups would change nothing that a test sees.
    fn assert_in_group_of_root() {
        let groups = thread_groups();
        assert!(
            groups.contains(&0),
            "this test needs supplementary group 0, but the groups are {groups:?}"
        );
    }

    #[test]
    #[ignore = "needs root"]
    fn the_groups_of_root_do_not_help_to_create_a_file_of_the_user() {
        let dir = dir_of(ROOT, "root-group");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert_in_group_of_root();
        let missing = dir.join("missing");
        let existing = dir.join("existing");
        fs::write(&existing, b"old").unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o644)).unwrap();

        let results = [missing, existing].map(|path| {
            open_for(&path, Some(USER)).map(|_| (owner_and_mode(&path), fs::read(&path).unwrap()))
        });
        fs::remove_dir_all(&dir).unwrap();

        for result in results {
            assert_eq!(result.unwrap(), ((ROOT, 0o600), Vec::new()));
        }
    }

    #[test]
    #[ignore = "needs root"]
    fn only_the_closure_runs_with_the_ids_of_the_user_and_no_groups() {
        assert_eq!(own_ids().uid, 0, "this test needs root");
        assert_in_group_of_root();
        let before = (current_ids(), thread_groups());

        let inside = as_user(USER, || (current_ids(), thread_groups()));
        let after_success = (current_ids(), thread_groups());
        let failed = as_user(USER, || -> Result<()> { bail!("failing") });
        let after_failure = (current_ids(), thread_groups());
        let panicked = std::panic::catch_unwind(|| as_user(USER, || panic!("boom")));
        let after_panic = (current_ids(), thread_groups());

        assert_eq!(inside.unwrap(), (USER, Vec::new()));
        assert_eq!(after_success, before);
        assert!(failed.unwrap().is_err());
        assert_eq!(after_failure, before);
        let payload = panicked
            .map(|_: std::result::Result<(), _>| ())
            .unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"boom"));
        assert_eq!(after_panic, before);
    }

    #[test]
    #[ignore = "needs root"]
    fn ids_that_do_not_take_effect_are_a_failed_switch() {
        assert_eq!(own_ids().uid, 0, "this test needs root");
        // -1 leaves an id as it was.
        let no_uid = SudoUser {
            uid: u32::MAX,
            ..USER
        };
        let no_gid = SudoUser {
            gid: u32::MAX,
            ..USER
        };

        for user in [no_uid, no_gid] {
            let mut ran = false;
            let result = as_user(user, || ran = true);
            let reason = format!("{:#}", result.unwrap_err());
            assert!(reason.contains("did not change"), "{reason}");
            assert!(!ran, "{user:?}");
        }
    }

    #[test]
    #[ignore = "needs root"]
    fn root_does_not_write_into_a_fifo_of_another_user_in_a_sticky_directory() {
        let setting = fs::read_to_string("/proc/sys/fs/protected_fifos").unwrap();
        assert_ne!(
            setting.trim(),
            "0",
            "this test needs the sysctl fs.protected_fifos to be 1 or 2"
        );
        let dir = dir_of(ROOT, "root-sticky");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o1777)).unwrap();
        let path = dir.join("rx.pcapng");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a NUL terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        chown(&path, Some(USER.uid), Some(USER.gid)).unwrap();
        // Non-blocking, so that neither end can hang the test.
        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();

        let written = open_as_is(&path).and_then(|mut file| file.write_all(b"capture"));
        let mut received = Vec::new();
        let read = reader.read_to_end(&mut received);
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(
            written.map_err(|e| e.kind()),
            Err(io::ErrorKind::PermissionDenied)
        );
        read.unwrap();
        assert_eq!(received, b"");
    }

    #[test]
    #[ignore = "needs root"]
    fn open_takes_the_user_from_the_variables_of_sudo() {
        // This test runs itself again as a child process, because setting the
        // variables here would affect the tests on other threads.
        const CHILD_PATH: &str = "PKTFLOW_TEST_SUDO_CAPTURE";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            open(Path::new(&path)).unwrap();
            return;
        }
        let dir = dir_of(USER, "root-env");
        let path = dir.join("rx.pcapng");
        let (_, module) = module_path!().split_once("::").unwrap();

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(format!(
                "{module}::open_takes_the_user_from_the_variables_of_sudo"
            ))
            .args(["--exact", "--include-ignored"])
            .env(CHILD_PATH, &path)
            .env("SUDO_UID", USER.uid.to_string())
            .env("SUDO_GID", USER.gid.to_string())
            .output();
        // Missing if the child ran no test.
        let created = path.exists().then(|| owner_and_mode(&path));
        fs::remove_dir_all(&dir).unwrap();

        let output = output.unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(created, Some((USER, 0o600)));
    }
}
