//! `airlock.toml`: everything not written here is denied.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::budget::Limits;
use crate::canonical::sha256_hex;
use crate::error::{Error, Result};
use crate::sink::fs::{Access, RootPolicy};
use crate::sink::shell::ExecPolicy;
use crate::sink::sql::{validate_verbs, SqlDialect};

const DEFAULT_BYTES: usize = 4 * 1024 * 1024;
const MAX_BYTES: usize = 64 * 1024 * 1024;

fn default_bytes() -> usize {
    DEFAULT_BYTES
}

fn default_timeout_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default)]
    pub boundary: Boundary,
    #[serde(default)]
    pub listen: Listen,
    pub vault: Option<VaultSource>,
    #[serde(default)]
    pub brake: BrakePolicy,
    #[serde(default, rename = "budget")]
    pub budgets: Vec<Limits>,
    #[serde(default, rename = "root")]
    pub roots: Vec<RootPolicy>,
    #[serde(default, rename = "exec")]
    pub execs: Vec<ExecPolicy>,
    #[serde(default, rename = "http")]
    pub routes: Vec<Route>,
    #[serde(default, rename = "mcp")]
    pub servers: Vec<Server>,
    /// PEM file of additional certificate authorities for upstream TLS.
    pub extra_ca_file: Option<PathBuf>,
    /// SHA-256 of the policy text, signed into every receipt.
    #[serde(skip)]
    pub digest: String,
    /// `--allow-shared-uid-unsafe`. A policy file cannot set it.
    #[serde(skip)]
    pub allow_shared_uid_unsafe: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Boundary {
    /// Tier 2. Requires `agent_uid`, and refuses to serve any other peer.
    #[serde(default)]
    pub require_separate_uid: bool,
    pub agent_uid: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// Loopback only. Port 0 picks a free port.
    pub http: Option<SocketAddr>,
    /// Newline-delimited MCP for `airlockd connect`.
    pub mcp_socket: Option<PathBuf>,
    /// The HTTP interface over a Unix socket.
    pub http_socket: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSource {
    /// JSON object of name to secret, mode 0600.
    pub file: Option<PathBuf>,
    /// An inherited descriptor holding the same document.
    pub fd: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrakePolicy {
    /// Pull the brake after this many denials in a row. 0 disables it.
    #[serde(default = "default_tripwire")]
    pub max_consecutive_denials: u32,
    #[serde(default)]
    pub on_credential_reflection: bool,
}

fn default_tripwire() -> u32 {
    25
}

impl Default for BrakePolicy {
    fn default() -> Self {
        Self {
            max_consecutive_denials: default_tripwire(),
            on_credential_reflection: false,
        }
    }
}

/// How a call is charged.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Charge {
    pub budget: Option<String>,
    /// Fixed cost in minor units, for example cents.
    #[serde(default)]
    pub cost: u64,
    /// Top-level argument holding the cost, added to `cost`.
    pub cost_field: Option<String>,
}

/// A credential and where to put it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub secret: String,
    #[serde(default = "default_header")]
    pub header: String,
    #[serde(default = "default_prefix")]
    pub prefix: String,
}

fn default_header() -> String {
    "authorization".into()
}

fn default_prefix() -> String {
    "Bearer ".into()
}

/// One method on one host and path. A credential is bound to exactly this.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub name: String,
    pub method: String,
    pub host: String,
    pub port: Option<u16>,
    /// `{name}` matches one path segment.
    pub path: String,
    #[serde(default)]
    pub query: Vec<String>,
    /// Agent headers passed upstream, besides content negotiation.
    #[serde(default)]
    pub headers: Vec<String>,
    pub credential: Option<Credential>,
    /// Plain HTTP. Never combined with a credential.
    #[serde(default)]
    pub plaintext: bool,
    #[serde(default)]
    pub charge: Charge,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_bytes")]
    pub max_request_bytes: usize,
    #[serde(default = "default_bytes")]
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum Protocol {
    /// Try the `initialize` handshake, then `server/discover`.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "2025-11-25")]
    Session,
    #[serde(rename = "2026-07-28")]
    Stateless,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub name: String,
    /// Stdio upstream: an absolute program path and its arguments.
    #[serde(default)]
    pub command: Vec<String>,
    /// Streamable HTTP upstream.
    pub url: Option<String>,
    /// Serve airlockd's own `fs_read`, `fs_write` and `exec` tools.
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub protocol: Protocol,
    /// Literal values, or `vault:<name>` to pass a secret to a stdio upstream.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub env_passthrough: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub credential: Option<Credential>,
    /// Permits `http://` to a literal loopback address, and nothing else.
    #[serde(default)]
    pub allow_loopback: bool,
    /// Server-to-client methods, for example `sampling/createMessage`.
    #[serde(default)]
    pub allow_server_requests: Vec<String>,
    /// Read-only methods passed through, for example `resources/read`.
    #[serde(default)]
    pub allow_methods: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_bytes")]
    pub max_response_bytes: usize,
    #[serde(default, rename = "tool")]
    pub tools: Vec<Tool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    /// Pin over `(name, description, inputSchema)`. Optional only for built-ins.
    pub sha256: Option<String>,
    #[serde(default)]
    pub charge: Charge,
    /// Accept fields the schema does not declare.
    #[serde(default)]
    pub allow_unknown_fields: bool,
    #[serde(default, rename = "guard")]
    pub guards: Vec<Guard>,
}

/// Inspects one top-level argument.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "lowercase")]
pub enum Guard {
    Sql {
        param: String,
        dialect: SqlDialect,
        /// Write verbs permitted besides `SELECT`. Empty means read-only.
        #[serde(default)]
        write_verbs: Vec<String>,
        /// Functions permitted besides the built-in side-effect-free set.
        #[serde(default)]
        allow_functions: Vec<String>,
    },
    Path {
        param: String,
        root: String,
        access: Access,
        /// Also accept a directory. The tool can then reach everything inside it,
        /// which airlockd does not see.
        #[serde(default)]
        directory: bool,
    },
    Argv {
        param: String,
        exec: String,
    },
    /// The argument must be one of these exact strings.
    OneOf {
        param: String,
        values: Vec<String>,
    },
}

/// Server-to-client requests that a policy may allow.
pub const SERVER_REQUESTS: [&str; 3] =
    ["sampling/createMessage", "elicitation/create", "roots/list"];
/// Client methods, besides tools, that a policy may pass through.
pub const PASSTHROUGH: [&str; 6] = [
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "completion/complete",
];

impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Error::io(&path.display().to_string(), error))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut policy: Policy = toml::from_str(text)
            .map_err(|error| Error::new("INVALID_POLICY", error.to_string()))?;
        policy.digest = sha256_hex(text.as_bytes());
        policy.validate()?;
        Ok(policy)
    }

    /// Everything this policy starts as a user that can read the vault: airlockd's
    /// own, or root. Empty if there is no vault.
    pub fn vault_readers(&self, own: u32) -> Vec<String> {
        if self.vault.is_none() {
            return Vec::new();
        }
        let reads = |uid: Option<u32>| uid.is_none_or(|uid| uid == own || uid == 0);
        let servers = self.servers.iter().filter(|s| !s.command.is_empty());
        let servers = servers.filter(|s| reads(s.uid)).map(|s| ("mcp", &s.name));
        let execs = self.execs.iter().filter(|e| reads(e.uid));
        servers
            .chain(execs.map(|e| ("exec", &e.name)))
            .map(|(kind, name)| format!("{kind} '{name}'"))
            .collect()
    }

    /// Whether anything in this policy starts a process.
    pub fn starts_children(&self) -> bool {
        !self.execs.is_empty() || self.servers.iter().any(|s| !s.command.is_empty())
    }

    fn validate(&self) -> Result<()> {
        if self.version != 1 {
            crate::fail!(
                "INVALID_POLICY",
                "unsupported policy version {}",
                self.version
            );
        }
        if self.boundary.require_separate_uid && self.boundary.agent_uid.is_none() {
            crate::fail!("INVALID_POLICY", "require_separate_uid needs agent_uid");
        }
        if self
            .listen
            .http
            .is_some_and(|address| !address.ip().is_loopback())
        {
            crate::fail!("INVALID_POLICY", "listen.http must be a loopback address");
        }
        if let Some(vault) = &self.vault {
            if vault.file.is_some() == vault.fd.is_some() {
                crate::fail!("INVALID_POLICY", "vault needs exactly one of file or fd");
            }
        }
        unique("budget", self.budgets.iter().map(|item| &item.name))?;
        unique("root", self.roots.iter().map(|item| &item.name))?;
        unique("exec", self.execs.iter().map(|item| &item.name))?;
        unique("http", self.routes.iter().map(|item| &item.name))?;
        unique("mcp", self.servers.iter().map(|item| &item.name))?;
        for limits in &self.budgets {
            limits.validate()?;
        }
        for exec in &self.execs {
            exec.validate()?;
            if let Some(root) = &exec.cwd_root {
                self.known_root(root)?;
            }
        }
        for route in &self.routes {
            self.validate_route(route)?;
        }
        for server in &self.servers {
            self.validate_server(server)?;
        }
        Ok(())
    }

    fn known_root(&self, name: &str) -> Result<()> {
        if !self.roots.iter().any(|root| root.name == name) {
            crate::fail!("INVALID_POLICY", "unknown root '{name}'");
        }
        Ok(())
    }

    fn validate_charge(&self, charge: &Charge, owner: &str) -> Result<()> {
        match &charge.budget {
            Some(name) if self.budget(name).is_none() => {
                crate::fail!("INVALID_POLICY", "'{owner}' uses unknown budget '{name}'")
            }
            None if charge.cost > 0 || charge.cost_field.is_some() => {
                crate::fail!("INVALID_POLICY", "'{owner}' has a cost but no budget")
            }
            _ => Ok(()),
        }
    }

    pub fn budget(&self, name: &str) -> Option<&Limits> {
        self.budgets.iter().find(|limits| limits.name == name)
    }

    fn validate_route(&self, route: &Route) -> Result<()> {
        let name = &route.name;
        let bad = |what: &str| {
            Err(Error::new(
                "INVALID_POLICY",
                format!("http '{name}': {what}"),
            ))
        };
        if !route.method.bytes().all(|byte| byte.is_ascii_uppercase()) || route.method.is_empty() {
            return bad("method must be upper case");
        }
        if matches!(route.method.as_str(), "CONNECT" | "TRACE") {
            return bad("method is not supported");
        }
        if !is_dns_name(&route.host) {
            return bad("host must be an exact lower-case DNS name, not a wildcard or IP address");
        }
        let literal = route.path.replace(['{', '}'], "");
        if !route.path.starts_with('/') || crate::egress::check_path(&literal).is_err() {
            return bad("path is not normalised");
        }
        for part in route.path.split('/') {
            let placeholder = part.starts_with('{') && part.ends_with('}') && part.len() > 2;
            if part.contains(['{', '}']) && !placeholder {
                return bad("a placeholder must be a whole path segment");
            }
        }
        if route.plaintext && route.credential.is_some() {
            return bad("a credential may not be sent over plaintext");
        }
        if route.max_request_bytes > MAX_BYTES || route.max_response_bytes > MAX_BYTES {
            return bad("byte limits may not exceed 64 MiB");
        }
        validate_credential(&route.credential, name)?;
        self.validate_charge(&route.charge, name)
    }

    fn validate_server(&self, server: &Server) -> Result<()> {
        let name = &server.name;
        let bad = |what: String| {
            Err(Error::new(
                "INVALID_POLICY",
                format!("mcp '{name}': {what}"),
            ))
        };
        let safe = |ch: char| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_';
        if name.is_empty() || !name.chars().all(safe) {
            return bad("name may only contain letters, digits, '-' and '_'".into());
        }
        let kinds = [
            !server.command.is_empty(),
            server.url.is_some(),
            server.builtin,
        ];
        if kinds.iter().filter(|kind| **kind).count() != 1 {
            return bad("needs exactly one of command, url or builtin".into());
        }
        if server
            .command
            .first()
            .is_some_and(|path| !path.starts_with('/'))
        {
            return bad("command must start with an absolute path".into());
        }
        if server.command.is_empty()
            && !(server.env.is_empty() && server.env_passthrough.is_empty())
        {
            return bad("env applies only to a stdio command".into());
        }
        if let Some(url) = &server.url {
            crate::mcp::http::parse_url(url, server.allow_loopback)?;
        }
        if server.max_response_bytes > MAX_BYTES {
            return bad("max_response_bytes may not exceed 64 MiB".into());
        }
        for method in &server.allow_server_requests {
            if !SERVER_REQUESTS.contains(&method.as_str()) {
                return bad(format!("'{method}' is not a server request"));
            }
        }
        for method in &server.allow_methods {
            if !PASSTHROUGH.contains(&method.as_str()) {
                return bad(format!("'{method}' cannot be passed through"));
            }
        }
        validate_credential(&server.credential, name)?;
        unique("tool", server.tools.iter().map(|tool| &tool.name))?;
        for tool in &server.tools {
            let pinned = tool
                .sha256
                .as_ref()
                .is_some_and(|pin| pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()));
            if !pinned && !(server.builtin && tool.sha256.is_none()) {
                return bad(format!("tool '{}' needs a sha256 pin", tool.name));
            }
            self.validate_charge(&tool.charge, &tool.name)?;
            for guard in &tool.guards {
                match guard {
                    Guard::Sql { write_verbs, .. } => validate_verbs(write_verbs)?,
                    Guard::Path { root, .. } => self.known_root(root)?,
                    Guard::Argv { exec, .. } if !self.execs.iter().any(|e| &e.name == exec) => {
                        return bad(format!("unknown exec '{exec}'"));
                    }
                    Guard::Argv { .. } | Guard::OneOf { .. } => {}
                }
            }
        }
        Ok(())
    }
}

fn validate_credential(credential: &Option<Credential>, owner: &str) -> Result<()> {
    if let Some(credential) = credential {
        let header = http::HeaderName::from_bytes(credential.header.as_bytes());
        let prefix = http::HeaderValue::from_str(&credential.prefix);
        if header.is_err() || prefix.is_err() {
            crate::fail!(
                "INVALID_POLICY",
                "'{owner}' has an invalid credential header"
            );
        }
    }
    Ok(())
}

fn unique<'a>(kind: &str, names: impl Iterator<Item = &'a String>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name) {
            crate::fail!("INVALID_POLICY", "duplicate {kind} '{name}'");
        }
    }
    Ok(())
}

pub fn is_dns_name(host: &str) -> bool {
    let label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    let last = host.rsplit('.').next().unwrap_or_default();
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(label)
        // An all-digit final label would be read as an IPv4 address.
        && !last.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_policy_loads() {
        Policy::parse(include_str!("../examples/airlock.toml")).unwrap();
    }

    #[test]
    fn unsafe_policies_are_refused() {
        let route = |extra: &str| {
            format!(
                "version = 1\n[[http]]\nname = \"r\"\nmethod = \"GET\"\nhost = \"a.example.com\"\n\
                 path = \"/x\"\n{extra}"
            )
        };
        Policy::parse(&route("")).unwrap();
        for bad in [
            "version = 2".to_string(),
            "version = 1\nunknown = 1".into(),
            "version = 1\n[listen]\nhttp = \"0.0.0.0:1\"".into(),
            "version = 1\n[boundary]\nrequire_separate_uid = true".into(),
            "version = 1\n[[mcp]]\nname = \"m\"\ncommand = [\"npx\"]".into(),
            "version = 1\n[[mcp]]\nname = \"m\"\ncommand = [\"/x\"]\n[[mcp.tool]]\nname = \"t\""
                .into(),
            route("plaintext = true\ncredential = { secret = \"s\" }"),
            route("charge = { cost = 5 }"),
            route("charge = { budget = \"missing\" }"),
            route("").replace("a.example.com", "*.example.com"),
            route("").replace("a.example.com", "10.0.0.1"),
            route("").replace("/x", "/a/../x"),
        ] {
            assert!(Policy::parse(&bad).is_err(), "{bad}");
        }
    }
}
