//! The privileged state directory: signing key, atomic files, single-owner lock.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rustix::fs::{FlockOperation, OFlags};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::canonical::wire_bytes;
use crate::error::{Error, Result};

pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|error| Error::new("NO_ENTROPY", error.to_string()))?;
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_utc();
    // Python's datetime.isoformat() form, which `airlock receipts` already prints.
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}+00:00",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.microsecond()
    )
}

pub fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Flushes to stable storage. On macOS `fsync` stops at the drive's own cache, which
/// a power cut empties, so `F_FULLFSYNC` is used there.
pub fn fsync(file: &File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use rustix::io::Errno;
        match rustix::fs::fcntl_fullfsync(file) {
            // Some network file systems lack it. `fsync` is the most they offer.
            Err(Errno::NOTSUP | Errno::NOTTY | Errno::INVAL) => {}
            other => return other.map_err(Into::into),
        }
    }
    rustix::fs::fsync(file).map_err(Into::into)
}

/// Opens an existing file that must be a regular file, private, and ours.
pub fn open_private(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|error| Error::io(&path.display().to_string(), error))?;
    let meta = file
        .metadata()
        .map_err(|error| Error::io("metadata", error))?;
    let owner_ok = meta.uid() == effective_uid() || meta.uid() == 0;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || !owner_ok {
        return Err(Error::new(
            "UNSAFE_FILE",
            format!(
                "{} must be a regular file owned by this user with mode 0600",
                path.display()
            ),
        ));
    }
    Ok(file)
}

pub fn read_private(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    open_private(path)?
        .take(max + 1)
        .read_to_end(&mut out)
        .map_err(|error| Error::io(&path.display().to_string(), error))?;
    if out.len() as u64 > max {
        return Err(Error::new(
            "UNSAFE_FILE",
            format!("{} is too large", path.display()),
        ));
    }
    Ok(out)
}

/// Write-to-temporary, fsync, rename, fsync-directory.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32, durable: bool) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::new("IO_ERROR", "path has no parent directory"))?;
    let tmp = path.with_extension(format!("{}.tmp", hex(&random_bytes::<8>()?)));
    let write = || -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(bytes)?;
        if durable {
            fsync(&file)?;
        }
        fs::rename(&tmp, path)?;
        if durable {
            fsync(&File::open(dir)?)?;
        }
        Ok(())
    };
    write().map_err(|error| {
        let _ = fs::remove_file(&tmp);
        Error::io(&format!("cannot write {}", path.display()), error)
    })
}

/// Creates (0700) or validates the state directory.
pub fn prepare_dir(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|error| Error::io(&format!("cannot create {}", path.display()), error))?;
        // `recursive` applies the umask-reduced mode; make the leaf exact.
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| Error::io("cannot restrict state directory", error))?;
    }
    let meta = fs::symlink_metadata(path).map_err(|error| Error::io("state directory", error))?;
    if !meta.is_dir() || meta.uid() != effective_uid() || meta.mode() & 0o077 != 0 {
        return Err(Error::new(
            "UNSAFE_STATE_DIR",
            format!(
                "{} must be a real directory owned by this user with mode 0700",
                path.display()
            ),
        ));
    }
    path.canonicalize()
        .map_err(|error| Error::io("state directory", error))
}

/// Exclusive ownership of a state directory, released when dropped or on exit.
#[derive(Debug)]
pub struct OwnerLock {
    _file: File,
}

impl OwnerLock {
    pub fn acquire(state_dir: &Path) -> Result<Self> {
        let file = lock_file(&state_dir.join("daemon.lock"))?;
        rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| {
            Error::new(
                "ALREADY_RUNNING",
                format!(
                    "another airlockd owns {}; connect to it, or use a different --state-dir",
                    state_dir.display()
                ),
            )
        })?;
        Ok(Self { _file: file })
    }
}

pub fn lock_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|error| Error::io(&path.display().to_string(), error))
}

/// The ledger's Ed25519 key, in the file formats the Python package uses.
pub struct Keys {
    pub signing: SigningKey,
    pub key_id: String,
}

impl Keys {
    pub fn load_or_create(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join("key.json");
        if !path.exists() {
            let seed = Zeroizing::new(random_bytes::<32>()?);
            let signing = SigningKey::from_bytes(&seed);
            let key_id = format!("ed25519-{}", hex(&random_bytes::<6>()?));
            let private = Zeroizing::new(URL_SAFE_NO_PAD.encode(*seed));
            let document = Zeroizing::new(wire_bytes(&json!({
                "algorithm": "EdDSA",
                "key_id": key_id,
                "private_key": private.as_str(),
                "public_key": URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes()),
                "tenant_id": null,
            })));
            atomic_write(&path, &document, 0o600, true)?;
        }
        let keys = Self::load(&path)?;
        let public_path = state_dir.join("public-key.json");
        let public = keys.public_document();
        if public_path.exists() {
            if load_public_key(&public_path)? != keys.signing.verifying_key() {
                return Err(Error::new(
                    "KEY_MISMATCH",
                    "public-key.json does not match the signing key",
                ));
            }
        } else {
            atomic_write(&public_path, &public, 0o644, true)?;
        }
        Ok(keys)
    }

    fn load(path: &Path) -> Result<Self> {
        let raw = read_private(path, 16 * 1024)?;
        let bad = || Error::new("INVALID_KEY", "key.json is not a valid Ed25519 key file");
        let document: Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
        let text = |name: &str| document.get(name).and_then(Value::as_str);
        if text("algorithm") != Some("EdDSA") {
            return Err(bad());
        }
        let seed: Zeroizing<Vec<u8>> = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(text("private_key").unwrap_or_default())
                .map_err(|_| bad())?,
        );
        let seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(seed.as_slice().try_into().map_err(|_| bad())?);
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
            key_id: text("key_id")
                .filter(|id| !id.is_empty())
                .ok_or_else(bad)?
                .to_string(),
        })
    }

    fn public_document(&self) -> Vec<u8> {
        let key = STANDARD.encode(self.signing.verifying_key().as_bytes());
        let mut out = wire_bytes(&json!({ "key": key }));
        out.push(b'\n');
        out
    }
}

/// Reads `{"key": "<base64>"}` (Airlock) or an OKP/Ed25519 JWK.
pub fn load_public_key(path: &Path) -> Result<VerifyingKey> {
    let raw = fs::read(path).map_err(|error| Error::io(&path.display().to_string(), error))?;
    let bad = || Error::new("INVALID_KEY", "not an Airlock or JWK Ed25519 public key");
    let document: Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
    let bytes = if let Some(key) = document.get("key").and_then(Value::as_str) {
        STANDARD.decode(key).map_err(|_| bad())?
    } else if document.get("crv").and_then(Value::as_str) == Some("Ed25519") {
        let x = document.get("x").and_then(Value::as_str).unwrap_or("");
        URL_SAFE_NO_PAD.decode(x).map_err(|_| bad())?
    } else {
        return Err(bad());
    };
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| bad())?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| bad())
}
