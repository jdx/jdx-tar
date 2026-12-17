//! The path rules extraction applies to an entry, as pure functions.
//!
//! They need no filesystem and no `unpack` feature, so a caller that only
//! lists an archive can tell which entries extraction would write, where, and
//! which it would reject. The unpacker calls these same functions.
//!
//! Paths are split into components the way the platform the code runs on
//! splits them: `\` separates components only on Windows, and elsewhere is
//! part of a name. A caller on Unix or WebAssembly therefore agrees with
//! extraction on Unix, but can disagree with extraction on Windows about an
//! entry whose name holds a `\`, for example on what `strip_components`
//! removes. Two exceptions: `is_windows_reserved_path` splits on both `/`
//! and `\` everywhere, and `check_directory_suffixes` looks only at `/`
//! everywhere, so on Windows a name ending in `\.` passes it.
//!
//! On targets other than Unix, `Entry::path` and `Header::link_name` decode
//! names as UTF-8, replacing invalid bytes, so two names that differ only in
//! invalid bytes become the same path there, while Unix extraction keeps
//! them apart. A listing there cannot tell such names apart.
//!
//! [`checked_relative_path`] returns an error for one entry that Windows
//! extraction skips instead; its documentation says which.

use super::format::path_requires_directory;
use super::{EntryType, Result, invalid};
use std::borrow::Cow;
use std::ffi::OsString;
use std::path::{Component, MAIN_SEPARATOR_STR, Path, PathBuf};

/// Rejects an entry that is not a directory but whose path only a directory
/// may have, and a hard link whose target only a directory may have.
///
/// A path needs a directory when it ends in `/`, or when its last component
/// is `.` or `..`. Symbolic-link targets are not checked.
///
/// Unlike the other checks, this one splits paths on `/` alone, on every
/// platform, for entry paths and hard-link targets alike: on Windows,
/// `dir\.` and `dir\` pass it. [`checked_relative_path`] still drops or
/// rejects such a trailing `.` or `..` there.
///
/// Extraction applies this first, before [`checked_relative_path`].
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidData`](std::io::ErrorKind::InvalidData) when
/// either rule is broken.
///
/// # Examples
///
/// ```
/// use jdx_tar::{EntryType, check_directory_suffixes};
/// use std::path::Path;
///
/// assert!(check_directory_suffixes(Path::new("bin/"), EntryType::Directory, None).is_ok());
/// assert!(check_directory_suffixes(Path::new("bin/"), EntryType::File, None).is_err());
/// assert!(
///     check_directory_suffixes(Path::new("a"), EntryType::Hardlink, Some(Path::new("b/.."))).is_err()
/// );
/// ```
pub fn check_directory_suffixes(
    path: &Path,
    entry_type: EntryType,
    link_name: Option<&Path>,
) -> Result<()> {
    if entry_type != EntryType::Directory && path_requires_directory(&path_bytes(path)) {
        return Err(invalid(
            "only a directory may have a directory-required path suffix",
        ));
    }
    if entry_type == EntryType::Hardlink
        && link_name.is_some_and(|target| path_requires_directory(&path_bytes(target)))
    {
        return Err(invalid("hardlink target requires a directory"));
    }
    Ok(())
}

/// Returns the path, relative to the destination, that extraction writes an
/// entry to, after removing `strip_components` leading components.
///
/// `.` components are dropped. Returns `Ok(None)` when stripping removes the
/// whole path; extraction then skips the entry as
/// `SkipReason::Stripped`.
///
/// Components are split as on the platform the code runs on: `\` separates
/// them only on Windows, and elsewhere is part of a name. A caller on Unix or
/// WebAssembly therefore agrees with extraction on Unix, but can disagree
/// with extraction on Windows about an entry whose name holds a `\`, for
/// example on what `strip_components` removes. The same holds for
/// [`checked_hardlink_target`]. [`check_directory_suffixes`] is the exception:
/// it splits entry paths and hard-link targets on `/` alone, everywhere.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidData`](std::io::ErrorKind::InvalidData) for an
/// absolute path, a path with a `..`, root, or drive-prefix component, or one
/// whose first component after stripping would name a drive (on Windows,
/// `prefix/C:foo` stripped of one component). A drive-like component further
/// in, as in `prefix/C:foo` unstripped, stays an ordinary component of the
/// returned path; extraction on Windows skips such an entry as
/// `SkipReason::ReservedName` because of its colon.
///
/// This error does not always match what extraction does with the entry. On
/// Windows, extraction checks [`is_windows_reserved_path`] on the stripped
/// path before it rejects a drive prefix, so it skips `prefix/C:foo`
/// stripped of one component as `SkipReason::ReservedName` and goes on with
/// the next entry, where this function returns an error. Elsewhere `C:foo`
/// is an ordinary name and both accept it.
///
/// # Examples
///
/// ```
/// use jdx_tar::checked_relative_path;
/// use std::path::{Path, PathBuf};
///
/// assert_eq!(
///     checked_relative_path(Path::new("./tool-1.0/bin/tool"), 1)?,
///     Some(PathBuf::from("bin/tool"))
/// );
/// assert_eq!(checked_relative_path(Path::new("tool-1.0/"), 1)?, None);
/// assert!(checked_relative_path(Path::new("../etc/passwd"), 0).is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn checked_relative_path(path: &Path, strip_components: usize) -> Result<Option<PathBuf>> {
    stripped_relative_path(path, strip_components)?
        .map(reject_drive_prefix)
        .transpose()
}

/// [`checked_relative_path`] without its last step, so that extraction can
/// skip a reserved name before rejecting a drive prefix.
pub(crate) fn stripped_relative_path(
    path: &Path,
    strip_components: usize,
) -> Result<Option<PathBuf>> {
    if path.is_absolute() {
        return Err(invalid("absolute archive path rejected"));
    }
    let mut clean = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => clean.push(value),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(invalid("archive path traversal rejected"));
            }
        }
    }
    if strip_components >= clean.len() {
        return Ok(None);
    }
    // Join by hand: collecting into a `PathBuf` pushes each component as a
    // path, and on Windows pushing `C:foo` replaces everything before it.
    let mut relative = OsString::new();
    for (index, component) in clean.into_iter().skip(strip_components).enumerate() {
        if index != 0 {
            relative.push(MAIN_SEPARATOR_STR);
        }
        relative.push(component);
    }
    Ok(Some(PathBuf::from(relative)))
}

/// Rejects a stripped path whose first component would name a drive: on
/// Windows `C:foo` is ordinary inside `prefix/C:foo`, but drive-relative
/// once stripping brings it to the front.
pub(crate) fn reject_drive_prefix(relative: PathBuf) -> Result<PathBuf> {
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(invalid("archive path traversal rejected"));
    }
    Ok(relative)
}

/// Returns the path, relative to the destination, of the file a hard link
/// entry links to, after removing `strip_components` leading components.
///
/// The target follows the same rules as an entry path
/// ([`checked_relative_path`]), and may not be stripped away entirely.
/// Extraction also requires the target to be an existing regular file
/// beneath the destination, reached without symlinks; that part needs the
/// filesystem and is not checked here.
///
/// On Windows the target also may not be reserved
/// ([`is_windows_reserved_path`]): extraction there skips any entry with
/// such a path, so it cannot have written the target. Unlike a reserved
/// entry path, which extraction skips, a reserved target is an error.
///
/// Extraction also refuses a link whose target is its own output path. Where
/// that is a matter of the names alone, compare this function's result with
/// [`checked_relative_path`]'s for the entry; aliases only the filesystem
/// knows of (case or Unicode forms) are caught by extraction.
///
/// Symbolic-link targets are not restricted: a symlink may point anywhere,
/// and extraction never writes through one.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidData`](std::io::ErrorKind::InvalidData) for an
/// absolute or traversing target, one that stripping removes, or on Windows
/// a reserved one.
///
/// # Examples
///
/// ```
/// use jdx_tar::checked_hardlink_target;
/// use std::path::{Path, PathBuf};
///
/// assert_eq!(
///     checked_hardlink_target(Path::new("tool-1.0/bin/tool"), 1)?,
///     PathBuf::from("bin/tool")
/// );
/// assert!(checked_hardlink_target(Path::new("../outside"), 0).is_err());
/// assert!(checked_hardlink_target(Path::new("tool-1.0"), 1).is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn checked_hardlink_target(target: &Path, strip_components: usize) -> Result<PathBuf> {
    let relative = checked_relative_path(target, strip_components)?
        .ok_or_else(|| invalid("hardlink target was stripped away"))?;
    if cfg!(windows) && is_windows_reserved_path(&relative) {
        return Err(invalid("hardlink target is a reserved Windows name"));
    }
    Ok(relative)
}

/// Whether Windows reserves a component of `path`, so that extraction on
/// Windows skips the entry as `SkipReason::ReservedName`.
///
/// A component is reserved when it contains `:` (an NTFS alternate data
/// stream), or when its name before the first `.`, ignoring trailing spaces
/// and dots, is a device name such as `CON`, `NUL`, `COM1`, `LPT1`, or `COM¹`, in any
/// case. Both `/` and `\` separate components, as on Windows. Extraction on
/// other platforms reserves nothing and does not call this.
///
/// # Examples
///
/// ```
/// use jdx_tar::is_windows_reserved_path;
/// use std::path::Path;
///
/// assert!(is_windows_reserved_path(Path::new("docs/con.txt")));
/// assert!(is_windows_reserved_path(Path::new("file:stream")));
/// assert!(!is_windows_reserved_path(Path::new("console.txt")));
/// ```
#[must_use]
pub fn is_windows_reserved_path(path: &Path) -> bool {
    path.to_string_lossy()
        .split(['/', '\\'])
        .any(is_windows_reserved_component)
}

fn is_windows_reserved_component(value: &str) -> bool {
    // `name:stream` writes an NTFS alternate data stream, and
    // `dir::$INDEX_ALLOCATION` names the directory itself, so a colon
    // never belongs in a member name.
    if value.contains(':') {
        return true;
    }
    // Windows takes the name before the first `.` and ignores spaces at its
    // end, so `NUL.txt`, `NUL .txt` and `NUL . ` all name the device.
    let stem = value
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            // Windows reserves these superscript forms too.
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
    )
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt;
    Cow::Borrowed(path.as_os_str().as_bytes())
}
#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Cow<'_, [u8]> {
    match path.to_string_lossy() {
        Cow::Borrowed(text) => Cow::Borrowed(text.as_bytes()),
        Cow::Owned(text) => Cow::Owned(text.into_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suffixes(path: &str, kind: EntryType, link: Option<&str>) -> bool {
        check_directory_suffixes(Path::new(path), kind, link.map(Path::new)).is_ok()
    }

    #[test]
    fn only_directories_have_directory_suffixes() {
        for path in ["dir/", "dir/.", "dir/..", ".", "..", "dir//"] {
            assert!(suffixes(path, EntryType::Directory, None), "{path}");
            for kind in [
                EntryType::File,
                EntryType::Symlink,
                EntryType::Hardlink,
                EntryType::Fifo,
                EntryType::Other(b'Z'),
            ] {
                assert!(!suffixes(path, kind, Some("target")), "{path} {kind:?}");
            }
        }
        for path in ["file", "dir/file", "dir/.hidden", "dir/..x", "dir/x."] {
            assert!(suffixes(path, EntryType::File, None), "{path}");
        }
    }

    #[test]
    fn hardlink_targets_may_not_require_a_directory() {
        for target in ["dir/", "dir/.", "dir/.."] {
            assert!(!suffixes("link", EntryType::Hardlink, Some(target)));
            // Symlink targets are not restricted.
            assert!(suffixes("link", EntryType::Symlink, Some(target)));
        }
        assert!(suffixes("link", EntryType::Hardlink, Some("dir/file")));
        assert!(suffixes("link", EntryType::Hardlink, None));
    }

    #[test]
    fn relative_paths_drop_current_dir_components() {
        assert_eq!(
            checked_relative_path(Path::new("./one/./two/file"), 0).unwrap(),
            Some(PathBuf::from("one/two/file"))
        );
        assert_eq!(
            checked_relative_path(Path::new("dir/"), 0).unwrap(),
            Some(PathBuf::from("dir"))
        );
    }

    #[test]
    fn relative_paths_strip_leading_components() {
        assert_eq!(
            checked_relative_path(Path::new("./one/two/file"), 2).unwrap(),
            Some(PathBuf::from("file"))
        );
        assert_eq!(checked_relative_path(Path::new("one"), 1).unwrap(), None);
        assert_eq!(
            checked_relative_path(Path::new("one/two"), 5).unwrap(),
            None
        );
        // Nothing but `.` is stripped away even with no stripping.
        assert_eq!(checked_relative_path(Path::new("."), 0).unwrap(), None);
        assert_eq!(checked_relative_path(Path::new("./"), 0).unwrap(), None);
    }

    #[test]
    fn relative_paths_reject_absolute_paths() {
        assert!(checked_relative_path(Path::new("/file"), 0).is_err());
        assert!(checked_relative_path(Path::new("/file"), 1).is_err());
        #[cfg(windows)]
        assert!(checked_relative_path(Path::new(r"C:\file"), 0).is_err());
    }

    #[test]
    fn stripping_cannot_expose_a_drive_prefix() {
        // On Windows `C:foo` is an ordinary component inside the path, but a
        // drive-relative path once it comes first.
        let stripped = checked_relative_path(Path::new("prefix/C:foo"), 1);
        let hardlink = checked_hardlink_target(Path::new("prefix/C:foo"), 1);
        if cfg!(windows) {
            assert!(stripped.is_err());
            assert!(hardlink.is_err());
            assert!(checked_relative_path(Path::new("a/C:/b"), 1).is_err());
            // Further in, it stays one ordinary component and does not
            // replace the components before it; extraction skips it as a
            // reserved name, as it did before these checks were public.
            let inner = checked_relative_path(Path::new("prefix/C:foo"), 0)
                .unwrap()
                .unwrap();
            assert_eq!(inner, PathBuf::from(r"prefix\C:foo"));
            assert_eq!(inner.components().count(), 2);
            assert!(is_windows_reserved_path(&inner));
            // A reserved target is an error: extraction skips the entry with
            // that path, so it can never have written the target.
            assert!(checked_hardlink_target(Path::new("x/C:foo"), 0).is_err());
            assert!(checked_hardlink_target(Path::new("dir/con.txt"), 0).is_err());
        } else {
            assert_eq!(stripped.unwrap(), Some(PathBuf::from("C:foo")));
            assert_eq!(hardlink.unwrap(), PathBuf::from("C:foo"));
            // Elsewhere nothing is reserved.
            assert_eq!(
                checked_hardlink_target(Path::new("dir/con.txt"), 0).unwrap(),
                PathBuf::from("dir/con.txt")
            );
        }
        assert_eq!(
            checked_relative_path(Path::new("prefix/dir/file"), 1).unwrap(),
            Some(PathBuf::from("dir/file"))
        );
    }

    #[test]
    fn relative_paths_reject_parent_components_anywhere() {
        for path in ["..", "../file", "dir/../file", "dir/..", "a/b/../../c"] {
            assert!(checked_relative_path(Path::new(path), 0).is_err(), "{path}");
            // Stripping does not excuse traversal in the stripped part.
            assert!(checked_relative_path(Path::new(path), 9).is_err(), "{path}");
        }
    }

    #[test]
    fn hardlink_targets_follow_entry_path_rules() {
        assert_eq!(
            checked_hardlink_target(Path::new("./pkg/bin/tool"), 1).unwrap(),
            PathBuf::from("bin/tool")
        );
        assert!(checked_hardlink_target(Path::new("../outside"), 0).is_err());
        assert!(checked_hardlink_target(Path::new("pkg/../../outside"), 0).is_err());
        assert!(checked_hardlink_target(Path::new("/etc/passwd"), 0).is_err());
    }

    #[test]
    fn hardlink_targets_may_not_be_stripped_away() {
        assert!(checked_hardlink_target(Path::new("pkg"), 1).is_err());
        assert!(checked_hardlink_target(Path::new("."), 0).is_err());
    }

    #[test]
    fn windows_reserves_device_names_in_any_component() {
        for path in [
            "CON",
            "con",
            "CON.txt",
            "con.tar.gz",
            "dir/NUL",
            "dir/aux.c",
            "COM1",
            "lpt9.log",
            "PRN ",
            "NUL.",
            "NUL . ",
            "NUL .txt",
            "con  .tar.gz",
            r"dir\CON",
            "COM¹",
            "com².txt",
            "dir/COM³",
            "LPT¹.log",
            "lpt²",
            "LPT³ .txt",
        ] {
            assert!(is_windows_reserved_path(Path::new(path)), "{path}");
        }
        for path in [
            "CONSOLE",
            "console.txt",
            "COM0",
            "COM10",
            "COM⁴",
            "LPT¹0",
            "LPT",
            "xNUL",
            "dir/ordinary.txt",
            ".CON",
        ] {
            assert!(!is_windows_reserved_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn windows_reserves_colons() {
        assert!(is_windows_reserved_path(Path::new("dir/file:stream")));
        assert!(is_windows_reserved_path(Path::new(
            "dir::$INDEX_ALLOCATION"
        )));
        assert!(is_windows_reserved_path(Path::new("a:/b")));
    }
}
