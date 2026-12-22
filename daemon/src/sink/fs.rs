//! Filesystem guard anchored on directory descriptors.
//!
//! Every path is walked one component at a time from an open root, never
//! following a symlink. Checks run on the opened descriptor, and that same
//! descriptor is then used, so nothing can be swapped in between.

use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, File, Metadata, OpenOptions};
use serde::Deserialize;

use crate::error::{Error, Result};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootPolicy {
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub write: bool,
    /// Privileged override of the control-file denylist.
    #[serde(default)]
    pub allow_control_files: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    Write,
}

/// Files that make tools execute code or that hold credentials. Compared at any
/// depth, after case folding.
const CONTROL_NAMES: &[&str] = &[
    ".git",
    ".cursor",
    ".claude",
    ".vscode",
    ".airlock",
    ".husky",
    ".gitmodules",
    ".mcp.json",
    ".env",
    "airlock.toml",
];

pub struct FsRoot {
    policy: RootPolicy,
    canonical: PathBuf,
    dir: Dir,
}

fn denied(message: impl Into<String>) -> Error {
    Error::new("PATH_DENIED", message)
}

impl FsRoot {
    pub fn open(policy: &RootPolicy) -> Result<Self> {
        if !policy.path.is_absolute() {
            crate::fail!("INVALID_POLICY", "root '{}' must be absolute", policy.name);
        }
        let canonical = policy
            .path
            .canonicalize()
            .map_err(|error| Error::io(&format!("root '{}'", policy.name), error))?;
        if canonical.parent().is_none() {
            crate::fail!("INVALID_POLICY", "root '{}' may not be /", policy.name);
        }
        let dir = Dir::open_ambient_dir(&canonical, ambient_authority())
            .map_err(|error| Error::io(&format!("root '{}'", policy.name), error))?;
        Ok(Self {
            policy: policy.clone(),
            canonical,
            dir,
        })
    }

    pub fn canonical(&self) -> &Path {
        &self.canonical
    }

    /// Splits into plain names. Absolute paths are accepted only under this root.
    fn components<'a>(&self, path: &'a str) -> Result<Vec<&'a str>> {
        let relative = if path.starts_with('/') {
            [self.policy.path.as_path(), &self.canonical]
                .iter()
                .find_map(|root| path.strip_prefix(root.to_str()?)?.strip_prefix('/'))
                .ok_or_else(|| denied(format!("path is outside root '{}'", self.policy.name)))?
        } else {
            path
        };
        if relative.len() > 4096 || relative.contains(['\0', '\\']) {
            return Err(denied("path contains forbidden characters or is too long"));
        }
        let parts: Vec<&str> = relative.split('/').collect();
        if parts.iter().any(|part| matches!(*part, "" | "." | "..")) {
            return Err(denied(
                "path must not contain empty, '.' or '..' components",
            ));
        }
        if !self.policy.allow_control_files {
            for (index, part) in parts.iter().enumerate() {
                let workflows = index > 0
                    && fold(parts[index - 1]).contains(&".github".to_string())
                    && fold(part).contains(&"workflows".to_string());
                if is_control_name(part) || workflows {
                    return Err(denied(format!("'{part}' is a protected control file")));
                }
            }
        }
        Ok(parts)
    }

    /// Opens the parent directory of the last component.
    fn walk(&self, parts: &[&str]) -> Result<Dir> {
        let mut dir = self
            .dir
            .try_clone()
            .map_err(|error| Error::io("root", error))?;
        let mut in_github = false;
        for part in &parts[..parts.len() - 1] {
            let next = dir
                .open_dir_nofollow(part)
                .map_err(|error| denied(format!("cannot enter '{part}': {error}")))?;
            let meta = next
                .dir_metadata()
                .map_err(|error| Error::io("directory", error))?;
            self.refuse_aliases(&dir, &meta, in_github)?;
            in_github = same_as(&dir, ".github", &meta);
            dir = next;
        }
        Ok(dir)
    }

    /// Refuses an entry that *is* a control file under any name the filesystem
    /// treats as equal, whatever spelling was used to reach it.
    fn refuse_aliases(&self, parent: &Dir, meta: &Metadata, in_github: bool) -> Result<()> {
        if self.policy.allow_control_files {
            return Ok(());
        }
        let control = CONTROL_NAMES.iter().any(|name| same_as(parent, name, meta));
        if control || (in_github && same_as(parent, "workflows", meta)) {
            return Err(denied("path resolves to a protected control file"));
        }
        Ok(())
    }

    fn check_writable(&self, access: Access) -> Result<()> {
        if access == Access::Write && !self.policy.write {
            return Err(denied(format!("root '{}' is read-only", self.policy.name)));
        }
        Ok(())
    }

    /// Checks a directory target as strictly as a parent directory. Returns false
    /// if the target is something else.
    fn enter(&self, parts: &[&str], access: Access) -> Result<bool> {
        self.check_writable(access)?;
        let parent = self.walk(parts)?;
        let found = parent.symlink_metadata(parts[parts.len() - 1]);
        if !found.is_ok_and(|meta| meta.is_dir()) {
            return Ok(false);
        }
        // `walk` stops before the last component, so give it one more.
        let mut inside = parts.to_vec();
        inside.push("");
        self.walk(&inside)?;
        Ok(true)
    }

    /// Opens the target without following links, or returns `None` if absent.
    fn open_target(&self, parts: &[&str], access: Access) -> Result<(Dir, Option<File>)> {
        self.check_writable(access)?;
        let dir = self.walk(parts)?;
        let name = parts[parts.len() - 1];
        let mut options = OpenOptions::new();
        // Non-blocking: opening a FIFO would otherwise hang before its type is known.
        options.follow(FollowSymlinks::No).nonblock(true);
        match access {
            Access::Read => options.read(true),
            Access::Write => options.write(true),
        };
        let file = match dir.open_with(name, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // A dangling symlink is NotFound on some systems, not a free name.
                if dir.symlink_metadata(name).is_ok() {
                    return Err(denied("path is a symlink"));
                }
                return Ok((dir, None));
            }
            Err(error) => return Err(denied(format!("cannot open '{name}': {error}"))),
        };
        let meta = file.metadata().map_err(|error| Error::io("file", error))?;
        if !meta.is_file() {
            return Err(denied("path is not a regular file"));
        }
        // A second link may be a name for a file outside this root.
        if meta.nlink() != 1 {
            return Err(denied("file has more than one hard link"));
        }
        self.refuse_aliases(&dir, &meta, false)?;
        Ok((dir, Some(file)))
    }

    pub fn read(&self, path: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let parts = self.components(path)?;
        let (_, Some(file)) = self.open_target(&parts, Access::Read)? else {
            return Err(Error::new("NOT_FOUND", "file does not exist"));
        };
        let mut out = Vec::new();
        file.take(max_bytes + 1)
            .read_to_end(&mut out)
            .map_err(|error| Error::io("read", error))?;
        if out.len() as u64 > max_bytes {
            return Err(Error::new("BODY_TOO_LARGE", "file exceeds the size limit"));
        }
        Ok(out)
    }

    pub fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let parts = self.components(path)?;
        let (dir, existing) = self.open_target(&parts, Access::Write)?;
        let mut file = match existing {
            // Truncated only now, after the descriptor passed every check.
            Some(file) => {
                file.set_len(0).map_err(|error| Error::io("write", error))?;
                file
            }
            None => {
                let mut options = OpenOptions::new();
                options
                    .write(true)
                    .create_new(true)
                    .follow(FollowSymlinks::No);
                dir.open_with(parts[parts.len() - 1], &options)
                    .map_err(|error| denied(format!("cannot create file: {error}")))?
            }
        };
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| Error::io("write", error))
    }

    /// Inspects a path that *another program* will open, and returns the absolute
    /// form to send. That program's own open is a race this cannot close.
    pub fn inspect(&self, path: &str, access: Access, directory: bool) -> Result<String> {
        let path = match path.strip_suffix('/') {
            Some(shorter) if directory => shorter,
            _ => path,
        };
        let named = Path::new(path);
        let is_root = path == "." || named == self.policy.path || named == self.canonical;
        let full = if directory && is_root {
            self.check_writable(access)?;
            self.canonical.clone()
        } else {
            let parts = self.components(path)?;
            if !(directory && self.enter(&parts, access)?) {
                self.open_target(&parts, access)?;
            }
            self.canonical.join(parts.join("/"))
        };
        full.into_os_string()
            .into_string()
            .map_err(|_| denied("root path is not UTF-8"))
    }
}

fn same_as(parent: &Dir, name: &str, meta: &Metadata) -> bool {
    parent
        .symlink_metadata(name)
        .is_ok_and(|other| other.dev() == meta.dev() && other.ino() == meta.ino())
}

/// The spellings a case-insensitive or normalising filesystem could equate.
fn fold(name: &str) -> [String; 2] {
    // Upper-then-lower also folds characters such as U+017F to `s`.
    let folded = name.to_uppercase().to_lowercase();
    let ascii = folded.chars().filter(char::is_ascii).collect();
    [folded, ascii]
}

fn is_control_name(name: &str) -> bool {
    fold(name)
        .iter()
        .any(|name| CONTROL_NAMES.contains(&name.as_str()) || name.starts_with(".env"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn root(dir: &Path) -> FsRoot {
        FsRoot::open(&RootPolicy {
            name: "w".into(),
            path: dir.into(),
            write: true,
            allow_control_files: false,
        })
        .unwrap()
    }

    #[test]
    fn ordinary_files_work_by_relative_and_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        let root = root(dir.path());
        root.write("src/a.txt", b"hello world").unwrap();
        root.write("src/a.txt", b"hi").unwrap();
        assert_eq!(root.read("src/a.txt", 10).unwrap(), b"hi");
        let absolute = dir.path().join("src/a.txt");
        assert_eq!(root.read(absolute.to_str().unwrap(), 10).unwrap(), b"hi");
        assert_eq!(
            root.read("src/a.txt", 1).unwrap_err().code,
            "BODY_TOO_LARGE"
        );
        // `.github` itself is not protected, only its workflows.
        std::fs::create_dir(dir.path().join(".github")).unwrap();
        root.write(".github/CODEOWNERS", b"x").unwrap();
    }

    #[test]
    fn traversal_links_and_special_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "s").unwrap();
        symlink(&secret, dir.path().join("link")).unwrap();
        symlink(outside.path(), dir.path().join("dirlink")).unwrap();
        symlink(outside.path().join("absent"), dir.path().join("dangling")).unwrap();
        std::fs::hard_link(&secret, dir.path().join("hard")).unwrap();
        let fifo = dir.path().join("fifo");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(status.unwrap().success());
        let root = root(dir.path());
        for path in [
            "link",
            "dirlink/secret",
            "dangling",
            "hard",
            "fifo",
            "../secret",
            "a/../../x",
            "",
            "/",
            "/etc/passwd",
            "a//b",
            "./a",
            "a\0b",
            "a\\b",
        ] {
            assert!(root.read(path, 100).is_err(), "read {path:?}");
            assert!(root.write(path, b"x").is_err(), "write {path:?}");
            for directory in [false, true] {
                let found = root.inspect(path, Access::Write, directory);
                assert!(found.is_err(), "{path:?} {directory}");
            }
        }
        assert_eq!(std::fs::read(&secret).unwrap(), b"s");
        assert!(!outside.path().join("absent").exists());
    }

    #[test]
    fn control_files_are_refused_in_every_spelling() {
        let dir = tempfile::tempdir().unwrap();
        for name in [".git/hooks", ".cursor", ".github/workflows"] {
            std::fs::create_dir_all(dir.path().join(name)).unwrap();
        }
        let root = root(dir.path());
        for path in [
            ".git/hooks/pre-commit",
            ".GIT/hooks/pre-commit",
            ".cursor/mcp.json",
            ".github/workflows/ci.yml",
            ".GitHub/Workflows/ci.yml",
            ".env",
            ".env.local",
            ".ENV",
            "nested/.git/config",
            ".g\u{200c}it/config",
            ".github/wor\u{212a}flows/x",
            ".v\u{17f}code/tasks.json",
            "airlock.toml",
            ".mcp.json",
            ".claude/settings.json",
        ] {
            assert_eq!(
                root.write(path, b"x").unwrap_err().code,
                "PATH_DENIED",
                "{path}"
            );
        }
        assert!(!dir.path().join(".git/hooks/pre-commit").exists());
    }

    #[test]
    fn a_link_inside_the_root_cannot_reach_a_control_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git/hooks")).unwrap();
        std::fs::write(dir.path().join(".git/config"), "original").unwrap();
        // Neither link leaves the root, so confinement alone would allow both.
        symlink(".git/config", dir.path().join("notes.txt")).unwrap();
        symlink(".git/hooks", dir.path().join("docs")).unwrap();
        let root = root(dir.path());
        for path in ["notes.txt", "docs/pre-commit"] {
            assert!(root.write(path, b"pwned").is_err(), "{path}");
            for directory in [false, true] {
                let found = root.inspect(path, Access::Write, directory);
                assert!(found.is_err(), "{path} {directory}");
            }
        }
        assert!(root.read("notes.txt", 100).is_err());
        assert!(!dir.path().join(".git/hooks/pre-commit").exists());
        assert_eq!(
            std::fs::read(dir.path().join(".git/config")).unwrap(),
            b"original"
        );
    }

    #[test]
    fn directories_are_accepted_only_on_request_and_never_through_links() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        for name in ["src/deep", ".git/hooks", ".github/workflows"] {
            std::fs::create_dir_all(dir.path().join(name)).unwrap();
        }
        std::fs::write(dir.path().join("src/a.txt"), "a").unwrap();
        symlink(outside.path(), dir.path().join("out")).unwrap();
        symlink("src", dir.path().join("alias")).unwrap();
        let root = root(dir.path());
        let real = dir.path().canonicalize().unwrap();
        let given = dir.path().display().to_string();
        let sent = |name: &str| real.join(name).display().to_string();
        for (path, expected) in [
            (".".to_string(), real.display().to_string()),
            (given.clone(), real.display().to_string()),
            (format!("{given}/"), real.display().to_string()),
            ("src".into(), sent("src")),
            ("src/deep/".into(), sent("src/deep")),
            (format!("{given}/src"), sent("src")),
            ("src/a.txt".into(), sent("src/a.txt")),
            ("src/new".into(), sent("src/new")),
        ] {
            let found = root.inspect(&path, Access::Read, true);
            assert_eq!(found.unwrap(), expected, "{path}");
        }
        for path in [".", given.as_str(), "src", "src/deep/"] {
            assert!(root.inspect(path, Access::Read, false).is_err(), "{path}");
        }
        for path in [
            "out",
            "out/",
            "alias",
            "alias/deep",
            ".git",
            ".GIT/",
            ".git/hooks",
            ".github/workflows",
            "..",
            "../",
            "src/..",
            "/",
            "//",
            "",
            "/etc",
            "./src",
            "src//",
        ] {
            assert!(root.inspect(path, Access::Read, true).is_err(), "{path:?}");
        }
        let read_only = FsRoot::open(&RootPolicy {
            write: false,
            ..root.policy.clone()
        });
        let read_only = read_only.unwrap();
        for path in [".", "src"] {
            assert!(read_only.inspect(path, Access::Read, true).is_ok());
            assert!(read_only.inspect(path, Access::Write, true).is_err());
        }
    }

    #[test]
    fn a_renamed_control_directory_is_caught_by_inode() {
        // Simulates a filesystem alias the name folding does not know.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let root = root(dir.path());
        let alias = root.dir.open_dir_nofollow(".git").unwrap();
        let meta = alias.dir_metadata().unwrap();
        assert!(root.refuse_aliases(&root.dir, &meta, false).is_err());
    }
}
