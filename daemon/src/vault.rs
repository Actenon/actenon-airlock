//! Upstream secrets. They exist only here and in requests to bound routes.

use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::policy::VaultSource;
use crate::strict_json;

const MAX_VAULT_BYTES: usize = 1024 * 1024;

#[derive(Default)]
pub struct Vault(BTreeMap<String, Zeroizing<String>>);

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Vault({} secrets)", self.0.len())
    }
}

impl Vault {
    pub fn load(source: Option<&VaultSource>) -> Result<Self> {
        let Some(source) = source else {
            return Ok(Self::default());
        };
        let bytes = match (&source.file, source.fd) {
            (Some(path), _) => crate::state::read_private(path, MAX_VAULT_BYTES as u64)?,
            (None, Some(fd)) => {
                let path = PathBuf::from(format!("/dev/fd/{fd}"));
                // Child processes inherit this descriptor. A pipe is empty once read;
                // a file could be rewound and read again by any of them.
                let pipe = std::fs::metadata(&path).is_ok_and(|m| m.file_type().is_fifo());
                if !pipe {
                    crate::fail!("INVALID_VAULT", "vault.fd must be the read end of a pipe");
                }
                Zeroizing::new(
                    std::fs::read(path).map_err(|error| Error::io("vault descriptor", error))?,
                )
            }
            (None, None) => return Ok(Self::default()),
        };
        let bad = || Error::new("INVALID_VAULT", "vault must be a JSON object of strings");
        // The parse error could quote vault content, so it is not shown.
        let Value::Object(map) = strict_json::parse(&bytes, MAX_VAULT_BYTES).map_err(|_| bad())?
        else {
            return Err(bad());
        };
        let mut out = BTreeMap::new();
        for (name, value) in map {
            let Value::String(secret) = value else {
                return Err(bad());
            };
            out.insert(name, Zeroizing::new(secret));
        }
        Ok(Self(out))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|(name, secret)| (name.as_str(), secret.as_str()))
    }

    pub fn get(&self, name: &str) -> Result<&str> {
        self.0
            .get(name)
            .map(|secret| secret.as_str())
            .ok_or_else(|| Error::new("NO_SUCH_SECRET", format!("vault has no secret '{name}'")))
    }
}
