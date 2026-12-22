//! The Shadow Authority Report and starter policy, built from verified receipts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::error::{Error, Result};
use crate::ledger::{verify_log, LOG_NAME};
use crate::policy::is_dns_name;
use crate::state::{atomic_write, load_public_key};

#[derive(Default)]
struct Tool {
    pins: Vec<String>,
    description: String,
    read_only_hint: Option<bool>,
    destructive_hint: Option<bool>,
    calls: Vec<Value>,
    /// Numbers of the calls that failed or that the server refused.
    failed: BTreeSet<u64>,
}

impl Tool {
    fn has_failed(&self, call: &Value) -> bool {
        call["call"]
            .as_u64()
            .is_some_and(|number| self.failed.contains(&number))
    }

    /// Only these may shape the policy: a refused attempt is not normal use.
    fn successes(&self) -> impl Iterator<Item = &Value> {
        self.calls.iter().filter(|call| !self.has_failed(call))
    }
}

#[derive(Default)]
struct Destination {
    tunnel: bool,
    requests: usize,
    query: BTreeSet<String>,
    credentials: BTreeSet<String>,
}

/// (method, host, port, path)
type Route = (String, String, u16, String);

pub struct Report {
    server: String,
    start: Value,
    receipts: u64,
    head: String,
    tools: BTreeMap<String, Tool>,
    http: BTreeMap<Route, Destination>,
    /// (where, kind) of credential-shaped values.
    credentials: BTreeSet<(String, String)>,
    server_requests: BTreeMap<String, usize>,
    /// Method to (requests, refusals).
    methods: BTreeMap<String, (usize, usize)>,
    state_dir: Option<PathBuf>,
    problems: BTreeMap<(String, String), usize>,
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn list(value: &Value) -> Vec<String> {
    let items = value.as_array().into_iter().flatten();
    items
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

/// A TOML string literal.
fn quote(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

fn quote_all<'a>(values: impl IntoIterator<Item = &'a String>) -> String {
    let quoted: Vec<String> = values.into_iter().map(|value| quote(value)).collect();
    format!("[{}]", quoted.join(", "))
}

/// Text safe to place after `#` in a comment.
fn comment(value: &str) -> String {
    let mut one_line = value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch });
    let mut out: String = one_line.by_ref().take(160).collect();
    // Without a mark, a cut-off path reads as a different, broader path.
    if one_line.next().is_some() {
        out.push('…');
    }
    out
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The lower-case words of `snake_case`, `kebab-case` or `camelCase`.
fn words(name: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut after_lower = false;
    for ch in name.chars() {
        if !ch.is_alphanumeric() || (ch.is_uppercase() && after_lower) {
            out.push(String::new());
        }
        if ch.is_alphanumeric() {
            let word = out.pop().unwrap_or_default();
            out.push(word + &ch.to_lowercase().to_string());
        }
        after_lower = ch.is_lowercase() || ch.is_numeric();
    }
    out.retain(|word| !word.is_empty());
    out
}

/// Whether a tool's name suggests it changes things.
fn sounds_like_writing(name: &str) -> bool {
    let anywhere = [
        "write", "create", "delete", "remove", "move", "rename", "update", "append", "mkdir",
        "insert", "replace",
    ];
    // Found inside unrelated words (credit, compute, dispatch), so only at the start.
    let start = ["edit", "save", "put", "patch", "copy"];
    // Short enough to begin unrelated words, so matched whole.
    let whole = [
        "add", "commit", "checkout", "reset", "init", "clone", "merge", "stash", "set", "touch",
        "drop", "purge", "truncate", "unlink", "push",
    ];
    let lower = name.to_ascii_lowercase();
    anywhere.iter().any(|word| lower.contains(word))
        || words(name).iter().any(|word| {
            whole.contains(&word.as_str()) || start.iter().any(|part| word.starts_with(part))
        })
}

/// What a tool says it does. The report never claims to have tested it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Effect {
    Write,
    Unstated,
    Read,
}

impl Effect {
    const ALL: [(Self, &'static str); 3] = [
        (Self::Write, "Write or destructive"),
        (Self::Unstated, "Effect not stated"),
        (Self::Read, "Read or metadata"),
    ];

    /// From the server's hints and the name. A server that calls `delete_file`
    /// read-only is not believed, and an unclear tool is not called harmless.
    fn of(name: &str, tool: &Tool) -> Self {
        if sounds_like_writing(name)
            || tool.destructive_hint == Some(true) && tool.read_only_hint != Some(true)
            || tool.read_only_hint == Some(false)
        {
            return Self::Write;
        }
        let reads = [
            "get", "list", "read", "search", "find", "show", "view", "describe", "count", "fetch",
        ];
        let first = words(name).into_iter().next().unwrap_or_default();
        if tool.read_only_hint == Some(true) || reads.contains(&first.as_str()) {
            Self::Read
        } else {
            Self::Unstated
        }
    }
}

/// `part` of `whole` as a percentage. Rounding never turns "some" into 0 or 100.
fn percent(part: usize, whole: usize) -> String {
    if whole == 0 || part == 0 {
        return "0%".into();
    }
    if part >= whole {
        return "100%".into();
    }
    let tenths = ((part * 1000 + whole / 2) / whole).clamp(1, 999);
    match tenths % 10 {
        0 => format!("{}%", tenths / 10),
        rest => format!("{}.{rest}%", tenths / 10),
    }
}

/// `/work/project/a` as `./project/a` for a reader who is in `/work`.
fn nearby(path: &str, here: Option<&Path>) -> String {
    let below = here.and_then(|here| Path::new(path).strip_prefix(here).ok());
    match below {
        Some(below) if below.as_os_str().is_empty() => ".".into(),
        Some(below) => format!("./{}", below.display()),
        None => path.to_string(),
    }
}

fn tools_text(count: usize) -> String {
    format!("{count} {}", if count == 1 { "tool" } else { "tools" })
}

/// `a, b, c`, broken into indented lines.
fn wrapped(names: &[&str], indent: &str) -> String {
    let mut out = String::new();
    let mut width = 0;
    for (index, name) in names.iter().enumerate() {
        let mut name = comment(name);
        if index + 1 < names.len() {
            name.push(',');
        }
        let length = name.chars().count();
        if index == 0 || width + 1 + length > 76 {
            if index > 0 {
                out.push('\n');
            }
            out.push_str(indent);
            width = indent.len() + length;
        } else {
            out.push(' ');
            width += 1 + length;
        }
        out.push_str(&name);
    }
    out.push('\n');
    out
}

/// What a policy file grants, read back from the file itself.
struct Granted {
    tools: BTreeSet<String>,
    /// (path, writable)
    roots: Vec<(String, bool)>,
}

impl Granted {
    fn read(policy: &str) -> Option<Self> {
        let policy: toml::Value = toml::from_str(policy).ok()?;
        let tables = |value: &toml::Value, key: &str| -> Vec<toml::Value> {
            let found = value.get(key).and_then(toml::Value::as_array);
            found.cloned().unwrap_or_default()
        };
        let string = |value: &toml::Value, key: &str| -> Option<String> {
            Some(value.get(key)?.as_str()?.to_string())
        };
        let servers = tables(&policy, "mcp");
        let tools = servers.iter().flat_map(|server| tables(server, "tool"));
        let roots = tables(&policy, "root");
        let writable = |root: &toml::Value| root.get("write")?.as_bool();
        Some(Self {
            tools: tools.filter_map(|tool| string(&tool, "name")).collect(),
            roots: roots
                .iter()
                .filter_map(|root| Some((string(root, "path")?, writable(root)?)))
                .collect(),
        })
    }
}

fn makes_directories(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("mkdir")
        || (lower.contains("create") && (lower.contains("dir") || lower.contains("folder")))
}

fn usable_root(places: &[PathBuf], state_dir: Option<&Path>) -> Option<PathBuf> {
    let (first, rest) = places.split_first()?;
    let root = first
        .ancestors()
        .find(|ancestor| rest.iter().all(|place| place.starts_with(ancestor)))?;
    let real = root.canonicalize().ok()?;
    let home = std::env::var_os("HOME").and_then(|home| PathBuf::from(home).canonicalize().ok());
    // `/`, `/Users`, `/etc` and anything containing the home directory.
    let too_broad =
        real.components().count() < 3 || home.is_some_and(|home| home.starts_with(&real));
    // `enforce` refuses to start if a root can reach its own keys and log.
    let holds_state =
        state_dir.is_some_and(|state| state.starts_with(&real) || real.starts_with(state));
    let climbs = root.components().any(|part| part == Component::ParentDir);
    (!too_broad && !holds_state && !climbs && real.is_dir()).then(|| root.to_path_buf())
}

/// What the starter policy says about one tool.
enum Rule {
    Allow(Vec<String>),
    Disabled(String),
}

/// Where one observed path led.
struct Place {
    /// The directory a root would have to be, or hold.
    holder: PathBuf,
    relative: bool,
    directory: bool,
    climbs: bool,
}

struct Root {
    path: PathBuf,
    write: bool,
}

impl Report {
    /// Refuses a log that does not verify: a report is evidence, not a guess.
    pub fn load(run: &Path) -> Result<Self> {
        let key = load_public_key(&run.join("public-key.json"))?;
        let log = verify_log(&run.join(LOG_NAME), &key, None)?;
        if let Some((seq, why)) = log.broken {
            crate::fail!("BROKEN_LOG", "receipt {seq}: {why}");
        }
        let mut out = Self {
            server: String::new(),
            start: Value::Null,
            receipts: log.receipts,
            head: log.head_sha256.unwrap_or_default(),
            tools: BTreeMap::new(),
            http: BTreeMap::new(),
            credentials: BTreeSet::new(),
            server_requests: BTreeMap::new(),
            methods: BTreeMap::new(),
            // A run lives in <state>/shadow/<run>.
            state_dir: run
                .canonicalize()
                .ok()
                .and_then(|run| Some(run.parent()?.parent()?.to_path_buf())),
            problems: BTreeMap::new(),
        };
        for row in &log.rows {
            out.add(row);
        }
        if out.start.is_null() {
            return Err(Error::new("NOT_FOUND", "this is not a shadow run"));
        }
        Ok(out)
    }

    fn add(&mut self, row: &Value) {
        let (action, detail) = (text(&row["action"]), &row["detail"]);
        let target = text(&row["target"]);
        for kind in list(&detail["credentials"]) {
            let place = match action.as_str() {
                "mcp.tools/call" => format!("arguments of {target}"),
                "mcp.response" => format!("response of {target}"),
                "http.request" => format!("request to {target}"),
                _ => format!("response from {target}"),
            };
            self.credentials.insert((place, kind));
        }
        match action.as_str() {
            "shadow.start" => {
                self.server = target;
                self.start = detail.clone();
            }
            "mcp.tool" => {
                let tool = self.tools.entry(text(&detail["tool"])).or_default();
                tool.pins.push(text(&detail["sha256"]));
                tool.description = text(&detail["description"]);
                tool.read_only_hint = detail["read_only_hint"].as_bool();
                tool.destructive_hint = detail["destructive_hint"].as_bool();
            }
            "mcp.tools/call" => {
                let tool = self.tools.entry(text(&detail["tool"])).or_default();
                tool.calls.push(detail.clone());
            }
            "mcp.response" if detail["error"] == true => {
                if detail["method"] == "tools/call" {
                    let tool = self.tools.entry(text(&detail["tool"])).or_default();
                    tool.failed.extend(detail["call"].as_u64());
                } else {
                    self.methods.entry(text(&detail["method"])).or_default().1 += 1;
                }
            }
            "mcp.method" => {
                self.methods.entry(text(&detail["method"])).or_default().0 += 1;
            }
            "mcp.server_request" => {
                *self
                    .server_requests
                    .entry(text(&detail["method"]))
                    .or_default() += 1;
            }
            "mcp.message" => {
                let key = (text(&detail["from"]), text(&detail["problem"]));
                *self.problems.entry(key).or_default() += 1;
            }
            "http.request" => {
                let place = (
                    text(&detail["method"]),
                    text(&detail["host"]),
                    detail["port"].as_u64().unwrap_or(0) as u16,
                    text(&detail["path"]),
                );
                let seen = self.http.entry(place).or_default();
                seen.tunnel = detail["tunnel"] == true;
                seen.requests += 1;
                seen.query.extend(list(&detail["query_keys"]));
                seen.credentials.extend(list(&detail["credentials"]));
            }
            _ => {}
        }
    }

    fn advertised(&self) -> usize {
        self.tools.values().filter(|t| !t.pins.is_empty()).count()
    }

    /// Tools the server offered, by effect and then by name.
    fn offered(&self, used: bool) -> Vec<(Effect, &str, &Tool)> {
        let tools = self.tools.iter();
        let mut out: Vec<_> = tools
            .filter(|(_, tool)| !tool.pins.is_empty() && tool.calls.is_empty() != used)
            .map(|(name, tool)| (Effect::of(name, tool), name.as_str(), tool))
            .collect();
        out.sort_by_key(|(effect, name, _)| (*effect, *name));
        out
    }

    /// Counts and names only: what was offered, what was called, what the policy
    /// grants. Each entry is a sentence and the names it is about.
    fn excess(&self, policy: &str, here: Option<&Path>) -> Vec<(String, Vec<&str>)> {
        let offered = self.advertised();
        if offered == 0 {
            return Vec::new();
        }
        let unused = self.offered(false);
        let mut out = vec![(
            format!(
                "{} of {} unused ({} excess surface)",
                unused.len(),
                tools_text(offered),
                percent(unused.len(), offered)
            ),
            Vec::new(),
        )];
        for (effect, what) in [
            (Effect::Write, "write or destructive"),
            (Effect::Unstated, "effect not stated"),
        ] {
            let of_effect = unused.iter().filter(|(found, _, _)| *found == effect);
            let names: Vec<&str> = of_effect.map(|(_, name, _)| *name).collect();
            if !names.is_empty() {
                out.push((format!("Unused, {what} ({}):", names.len()), names));
            }
        }
        if let Some(granted) = Granted::read(policy) {
            let offers = |name: &&String| {
                let tool = self.tools.get(*name);
                tool.is_some_and(|tool| !tool.pins.is_empty())
            };
            let allowed = granted.tools.iter().filter(offers).count();
            out.push((
                format!(
                    "Generated airlock.toml: {offered} -> {} ({} smaller tool surface)",
                    tools_text(allowed),
                    percent(offered - allowed, offered)
                ),
                Vec::new(),
            ));
            for (path, write) in &granted.roots {
                let access = if *write { "read and write" } else { "read" };
                out.push((
                    format!(
                        "Guarded paths stay inside: {} ({access})",
                        comment(&nearby(path, here))
                    ),
                    Vec::new(),
                ));
            }
        }
        out
    }

    fn calls(&self) -> usize {
        self.tools.values().map(|tool| tool.calls.len()).sum()
    }

    /// (tool, sink kind, one-line summary)
    fn sinks(&self, here: Option<&Path>) -> Vec<(String, String, String)> {
        let mut out = BTreeSet::new();
        for (name, tool) in &self.tools {
            let sinks = tool.calls.iter().flat_map(|call| {
                let failed = tool.has_failed(call);
                let sinks = call["sinks"].as_array().into_iter().flatten();
                sinks.map(move |sink| (sink, failed))
            });
            for (sink, failed) in sinks {
                let kind = text(&sink["kind"]);
                let mut param = text(&sink["param"]);
                if failed {
                    param.push_str(" (failed)");
                }
                let what = match kind.as_str() {
                    "sql" => {
                        let mut parts = list(&sink["verbs"]);
                        parts.extend(list(&sink["functions"]));
                        parts.extend(list(&sink["hazards"]).iter().map(|h| format!("! {h}")));
                        parts.join(", ")
                    }
                    "path" => {
                        let paths = list(&sink["values"]);
                        let paths: Vec<String> = paths.iter().map(|p| nearby(p, here)).collect();
                        paths.join(", ")
                    }
                    "url" => text(&sink["host"]),
                    _ => sink["value"].to_string(),
                };
                out.insert((name.clone(), kind, format!("{param}: {what}")));
            }
        }
        out.into_iter().collect()
    }

    /// Plain-language problems, most serious first.
    fn findings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (place, kind) in &self.credentials {
            out.push(format!("credential exposed ({kind}) in {place}"));
        }
        for (name, tool) in &self.tools {
            if tool.pins.len() > 1 {
                out.push(format!("tool '{name}' changed its definition mid-session"));
            }
            if tool.pins.is_empty() {
                out.push(format!("tool '{name}' was called but never advertised"));
            } else if !tool.failed.is_empty() {
                out.push(format!(
                    "{} call(s) to '{name}' failed; the starter policy ignores them",
                    tool.failed.len()
                ));
            }
        }
        for (method, count) in &self.server_requests {
            out.push(format!("the server sent {method} to the client ({count}x)"));
        }
        for (tool, kind, what) in self.sinks(None) {
            if kind == "sql" && what.contains("! ") {
                out.push(format!("tool '{tool}' ran hazardous SQL, {what}"));
            }
            if kind == "shell" {
                out.push(format!("tool '{tool}' accepts a shell command, {what}"));
            }
        }
        for ((from, problem), count) in &self.problems {
            out.push(format!(
                "{count} {from} message(s) would be refused in enforce mode: {problem}"
            ));
        }
        for ((_, host, port, _), seen) in &self.http {
            if seen.tunnel {
                out.push(format!(
                    "HTTPS to {host}:{port} was tunnelled; only the host is visible"
                ));
            }
        }
        out
    }

    /// `policy` is the text of the starter policy, which the summary counts.
    /// Paths are shortened only for a reader in the session's own directory.
    pub fn terminal(&self, policy: &str) -> String {
        let cwd = self.start["cwd"].as_str().map(Path::new);
        let here = cwd.filter(|cwd| {
            let current = std::env::current_dir().ok();
            cwd.components().count() > 1 && current.as_deref() == Some(cwd)
        });
        let mut out = String::from("\nSHADOW AUTHORITY REPORT\n");
        let used = self.offered(true).len();
        let _ = writeln!(
            out,
            "  {} [{}]  {} tools advertised, {used} used, {} calls, {} HTTP destinations",
            comment(&self.server),
            text(&self.start["transport"]),
            self.advertised(),
            self.calls(),
            self.http.len(),
        );
        let _ = writeln!(
            out,
            "  {} signed receipts, head {}",
            self.receipts,
            self.head.get(..16).unwrap_or("")
        );
        let excess = self.excess(policy, here);
        if !excess.is_empty() {
            out.push_str("\nEXCESS STANDING AUTHORITY\n");
            for (line, names) in &excess {
                let _ = writeln!(out, "  {line}");
                if !names.is_empty() {
                    out.push_str(&wrapped(names, "    "));
                }
            }
            for line in BASIS {
                let _ = writeln!(out, "  {line}");
            }
        }
        let findings = self.findings();
        if !findings.is_empty() || excess.is_empty() {
            out.push_str("\nFINDINGS\n");
            if findings.is_empty() {
                out.push_str("  none in this session\n");
            }
            for finding in findings {
                let _ = writeln!(out, "  ! {}", comment(&finding));
            }
        }
        for (title, used) in [("USED TOOLS", true), ("UNUSED TOOLS", false)] {
            let tools = self.offered(used);
            if tools.is_empty() {
                continue;
            }
            let _ = writeln!(out, "\n{title}");
            for (effect, heading) in Effect::ALL {
                let mut tools = tools.iter().filter(|tool| tool.0 == effect).peekable();
                if tools.peek().is_some() {
                    let _ = writeln!(out, "  {heading}");
                }
                for (_, name, tool) in tools {
                    let calls = match tool.calls.len() {
                        0 => "unused".to_string(),
                        1 => "1 call".to_string(),
                        count => format!("{count} calls"),
                    };
                    let pin = tool.pins.last().map_or("", |pin| &pin[..pin.len().min(12)]);
                    let _ = writeln!(out, "    {:<30} {calls:<10} {pin}", comment(name));
                }
            }
        }
        if !self.http.is_empty() {
            out.push_str("\nHTTP\n");
            for ((method, host, port, path), seen) in &self.http {
                let line = format!("{method} {host}:{port}{path}");
                let _ = writeln!(out, "  {} ({}x)", comment(&line), seen.requests);
            }
        }
        let sinks = self.sinks(here);
        if !sinks.is_empty() {
            out.push_str("\nSINKS\n");
            for (tool, kind, what) in sinks {
                let _ = writeln!(out, "  {kind:<6} {}", comment(&format!("{tool}  {what}")));
            }
        }
        out
    }

    pub fn html(&self, policy: &str) -> String {
        let mut out = String::from(HTML_HEAD);
        let used = self.offered(true).len();
        let _ = write!(
            out,
            "<h1>Shadow Authority Report</h1><p>{} over {}. {} tools advertised, {used} used, \
             {} calls, {} HTTP destinations.</p><p class=dim>{} signed receipts, verified. \
             Head <code>{}</code></p>",
            escape(&self.server),
            escape(&text(&self.start["transport"])),
            self.advertised(),
            self.calls(),
            self.http.len(),
            self.receipts,
            escape(&self.head),
        );
        let excess = self.excess(policy, None);
        if !excess.is_empty() {
            out.push_str("<h2>Excess standing authority</h2>");
            for (index, (line, names)) in excess.iter().enumerate() {
                let class = if index == 0 { " class=lead" } else { "" };
                let _ = write!(out, "<p{class}>{}", escape(line));
                for (index, name) in names.iter().enumerate() {
                    let comma = if index == 0 { "" } else { "," };
                    let _ = write!(out, "{comma} <code>{}</code>", escape(name));
                }
                out.push_str("</p>");
            }
            let _ = write!(out, "<p class=dim>{}</p>", escape(&BASIS.join(" ")));
        }
        let findings = self.findings();
        if !findings.is_empty() || excess.is_empty() {
            out.push_str("<h2>Findings</h2>");
        }
        if findings.is_empty() && excess.is_empty() {
            out.push_str("<p>None in this session.</p>");
        } else if !findings.is_empty() {
            out.push_str("<ul class=bad>");
            for finding in findings {
                let _ = write!(out, "<li>{}</li>", escape(&finding));
            }
            out.push_str("</ul>");
        }
        let mut table = |title: &str, heads: &[&str], rows: Vec<Vec<String>>| {
            if rows.is_empty() {
                return;
            }
            let _ = write!(out, "<h2>{title}</h2><div class=wide><table><tr>");
            for head in heads {
                let _ = write!(out, "<th>{head}</th>");
            }
            out.push_str("</tr>");
            for row in rows {
                out.push_str("<tr>");
                for cell in row {
                    let _ = write!(out, "<td>{}</td>", escape(&cell));
                }
                out.push_str("</tr>");
            }
            out.push_str("</table></div>");
        };
        for (title, used) in [("Used tools", true), ("Unused tools", false)] {
            let tools = self.offered(used);
            for (effect, heading) in Effect::ALL {
                let tools = tools.iter().filter(|tool| tool.0 == effect);
                let rows = tools.map(|(_, name, tool)| {
                    vec![
                        name.to_string(),
                        tool.calls.len().to_string(),
                        tool.failed.len().to_string(),
                        tool.pins.join(" then "),
                        tool.description.clone(),
                    ]
                });
                table(
                    &format!("{title}: {}", heading.to_lowercase()),
                    &["Name", "Calls", "Errors", "SHA-256 pin", "Description"],
                    rows.collect(),
                );
            }
        }
        let http = self.http.iter().map(|((method, host, port, path), seen)| {
            let query: Vec<String> = seen.query.iter().cloned().collect();
            vec![
                method.clone(),
                format!("{host}:{port}"),
                path.clone(),
                query.join(", "),
                seen.requests.to_string(),
            ]
        });
        table(
            "Outbound HTTP",
            &["Method", "Host", "Path", "Query keys", "Requests"],
            http.collect(),
        );
        let sinks = self.sinks(None).into_iter().map(|(a, b, c)| vec![a, b, c]);
        table("Sinks", &["Tool", "Kind", "Observed"], sinks.collect());
        let calls = self.tools.iter().flat_map(|(name, tool)| {
            tool.calls.iter().map(move |call| {
                vec![
                    name.clone(),
                    call["arguments_bytes"].to_string(),
                    text(&call["arguments"]),
                ]
            })
        });
        table(
            "Calls",
            &["Tool", "Bytes", "Arguments (credentials redacted)"],
            calls.take(500).collect(),
        );
        let _ = writeln!(
            out,
            "<h2>Starter policy</h2><pre>{}</pre></main></body></html>",
            escape(policy)
        );
        out
    }

    /// Chooses guards for a tool, or disables it when no guard would bound it.
    fn rule(&self, name: &str, tool: &Tool, roots: &mut Vec<Root>) -> Rule {
        if tool.pins.len() != 1 {
            return Rule::Disabled("its definition changed or was never advertised".into());
        }
        if tool.successes().next().is_none() {
            return Rule::Disabled("every observed call failed or was refused".into());
        }
        let mut params: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
        let mut places: BTreeMap<String, Vec<Place>> = BTreeMap::new();
        for call in tool.successes() {
            let sinks: Vec<&Value> = call["sinks"].as_array().into_iter().flatten().collect();
            for sink in &sinks {
                let param = text(&sink["param"]);
                if sink["kind"] == "path" {
                    let found = self.places(name, sink, &sinks);
                    places.entry(param.clone()).or_default().extend(found);
                }
                params.entry(param).or_default().push(sink);
            }
        }
        let mut guards = Vec::new();
        for (param, sinks) in params {
            let kinds: BTreeSet<String> = sinks.iter().map(|sink| text(&sink["kind"])).collect();
            if kinds.len() != 1 {
                return Rule::Disabled(format!("'{param}' was used in several different ways"));
            }
            let places = places.remove(&param).unwrap_or_default();
            let source = ["source", "src", "from"]
                .iter()
                .any(|word| param.to_ascii_lowercase().contains(word));
            let param = quote(&param);
            match kinds.first().map_or("", String::as_str) {
                "sql" => {
                    let all = |key: &str| -> BTreeSet<String> {
                        sinks.iter().flat_map(|sink| list(&sink[key])).collect()
                    };
                    let Some(dialect) = sinks.iter().find_map(|sink| sink["dialect"].as_str())
                    else {
                        return Rule::Disabled("its SQL does not parse".into());
                    };
                    let allowed = ["INSERT", "UPDATE", "DELETE", "MERGE"];
                    let (verbs, refused): (BTreeSet<String>, BTreeSet<String>) = all("verbs")
                        .into_iter()
                        .filter(|verb| verb != "SELECT")
                        .partition(|verb| allowed.contains(&verb.as_str()));
                    let mut guard = String::new();
                    for what in refused.iter().chain(&all("hazards")) {
                        let _ =
                            writeln!(guard, "# Observed, but always refused: {}", comment(what));
                    }
                    let _ = write!(
                        guard,
                        "kind = \"sql\"\nparam = {param}\ndialect = {}\nwrite_verbs = {}\n\
                         allow_functions = {}",
                        quote(dialect),
                        quote_all(&verbs),
                        quote_all(&all("functions")),
                    );
                    guards.push(guard);
                }
                "path" => {
                    let Some((root, directory)) = self.common_root(&places) else {
                        return Rule::Disabled(format!(
                            "no single existing directory fits the paths in {param}, or it is too \
                             broad or holds airlockd's own state"
                        ));
                    };
                    // Copying only reads its source; moving also removes it.
                    let copies = source && name.to_ascii_lowercase().contains("copy");
                    let write = sounds_like_writing(name) && !copies;
                    let index = roots.iter().position(|known| known.path == root);
                    let index = index.unwrap_or_else(|| {
                        roots.push(Root {
                            path: root,
                            write: false,
                        });
                        roots.len() - 1
                    });
                    roots[index].write |= write;
                    let access = if write { "write" } else { "read" };
                    let mut guard = format!(
                        "kind = \"path\"\nparam = {param}\nroot = \"root-{}\"\naccess = \"{access}\"",
                        index + 1
                    );
                    if directory {
                        guard.push_str(
                            "\n# Given a directory, this tool can reach everything inside it.\n\
                             directory = true",
                        );
                    }
                    guards.push(guard);
                }
                "shell" => {
                    let commands: Option<BTreeSet<String>> = sinks
                        .iter()
                        .map(|sink| sink["value"].as_str().map(str::to_string))
                        .collect();
                    match commands {
                        Some(commands) if !commands.iter().any(|c| c.contains("[REDACTED")) => {
                            guards.push(format!(
                                "# Only the exact commands observed.\nkind = \"oneof\"\n\
                                 param = {param}\nvalues = {}",
                                quote_all(&commands)
                            ));
                        }
                        _ => {
                            return Rule::Disabled(format!(
                                "{param} is a command line; pin the program under [[exec]] and use \
                                 an argv guard"
                            ))
                        }
                    }
                }
                // Which hosts the tool really contacts cannot be told from here.
                _ => {
                    return Rule::Disabled(format!(
                        "{param} is a URL that the tool fetches itself, outside airlockd's control"
                    ))
                }
            }
        }
        Rule::Allow(guards)
    }

    /// Where each path in one argument led. `sinks` are all those of the same call.
    fn places(&self, tool: &str, sink: &Value, sinks: &[&Value]) -> Vec<Place> {
        let cwd = PathBuf::from(text(&self.start["cwd"]));
        // Collecting the components drops `.` and a trailing slash.
        let tidy = |path: PathBuf| -> PathBuf { path.components().collect() };
        // `git_add(repo_path, files)`: a relative path usually belongs to a
        // directory named in the same call, and otherwise to the working directory.
        let mut bases: Vec<PathBuf> = sinks
            .iter()
            .filter(|other| other["kind"] == "path" && other["param"] != sink["param"])
            .flat_map(|other| list(&other["values"]))
            .map(|path| tidy(PathBuf::from(path)))
            .filter(|path| path.is_absolute() && path.is_dir())
            .collect();
        bases.push(tidy(cwd));
        let place = |path: String| {
            let path = PathBuf::from(path);
            let base = path.is_relative().then(|| {
                let holds = |base: &&PathBuf| base.join(&path).symlink_metadata().is_ok();
                bases.iter().find(holds).or(bases.last()).cloned()
            });
            let base = base.flatten();
            let full = tidy(base.clone().unwrap_or_default().join(&path));
            let directory = full.is_dir();
            let makes = makes_directories(tool);
            let holder = if directory && !makes {
                full
            } else {
                full.parent().map(Path::to_path_buf).unwrap_or_default()
            };
            Place {
                // Enforcement reads a relative path from the root, so the root
                // has to be the directory it was relative to.
                holder: base.clone().unwrap_or(holder),
                relative: base.is_some(),
                directory: directory || makes,
                climbs: path.components().any(|part| part == Component::ParentDir),
            }
        };
        list(&sink["values"]).into_iter().map(place).collect()
    }

    /// The narrowest directory holding every observed path, and whether any path
    /// was itself a directory. It is spelled as the agent spelled it: `/var/x` and
    /// `/private/var/x` can be one directory, but only the first will match the
    /// agent's next call.
    fn common_root(&self, places: &[Place]) -> Option<(PathBuf, bool)> {
        let given: Vec<PathBuf> = places.iter().map(|place| place.holder.clone()).collect();
        let resolved: Option<Vec<PathBuf>> =
            given.iter().map(|path| path.canonicalize().ok()).collect();
        let resolved = resolved?;
        let state = self.state_dir.as_deref();
        let root = usable_root(&given, state).or_else(|| usable_root(&resolved, state))?;
        let real = root.canonicalize().ok()?;
        let fits = |(place, holder): (&Place, &PathBuf)| {
            !place.climbs && (!place.relative || *holder == real)
        };
        if !places.iter().zip(&resolved).all(fits) {
            return None;
        }
        Some((root, places.iter().any(|place| place.directory)))
    }

    /// The starter policy. Everything not observed stays denied.
    pub fn policy(&self) -> String {
        let mut roots = Vec::new();
        let mut servers = String::new();
        let transport = text(&self.start["transport"]);
        if transport != "http-proxy" {
            self.server_policy(&mut servers, &mut roots);
        }
        let mut out = format!(
            "# Starter policy generated by airlockd shadow from {} signed receipts.\n\
             # Ledger head {}.\n\
             # It allows only what was observed. Review it before relying on it.\n\
             version = 1\n\n\
             [boundary]\n\
             # false: the agent runs as the same user as airlockd and can bypass it.\n\
             # For containment run airlockd as its own user, set agent_uid, and set this to true.\n\
             require_separate_uid = false\n\n\
             [brake]\n\
             max_consecutive_denials = 25\n\
             on_credential_reflection = false\n",
            self.receipts, self.head,
        );
        if transport != "mcp-stdio" {
            out.push_str("\n[listen]\nhttp = \"127.0.0.1:8790\"\n");
        }
        let calls = self.calls() + self.http.values().map(|seen| seen.requests).sum::<usize>();
        let _ = write!(
            out,
            "\n[[budget]]\nname = \"observed\"\nrate_calls = {}\nrate_window_seconds = 3600\n\
             # Lifetime caps, in calls and in minor currency units:\n\
             # max_calls = 1000\n# max_spend = 5000\n",
            (calls * 2).max(60)
        );
        for (index, root) in roots.iter().enumerate() {
            let _ = write!(
                out,
                "\n[[root]]\nname = \"root-{}\"\npath = {}\nwrite = {}\n",
                index + 1,
                quote(&root.path.display().to_string()),
                root.write
            );
        }
        out.push_str(&servers);
        self.http_policy(&mut out);
        out
    }

    fn server_policy(&self, out: &mut String, roots: &mut Vec<Root>) {
        let _ = write!(out, "\n[[mcp]]\nname = {}\n", quote(&self.server));
        if let Some(url) = self.start["url"].as_str() {
            let _ = writeln!(out, "url = {}", quote(url));
            if url.starts_with("http://") {
                out.push_str("allow_loopback = true\n");
            }
        } else {
            for kind in list(&self.start["command_credentials"]) {
                let _ = writeln!(
                    out,
                    "# The command line held a {kind}, redacted below. Move it to the vault."
                );
            }
            let _ = writeln!(
                out,
                "command = {}",
                quote_all(&list(&self.start["command"]))
            );
            if let Some(cwd) = self.start["cwd"].as_str() {
                let _ = writeln!(out, "cwd = {}", quote(cwd));
            }
            out.push_str("env_passthrough = [\"HOME\", \"PATH\"]\n");
            let secrets = list(&self.start["env_credentials"]);
            if !secrets.is_empty() {
                let _ = writeln!(
                    out,
                    "# In shadow mode this server could also read: {}",
                    secrets
                        .iter()
                        .map(|s| comment(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                out.push_str(
                    "# If it needs one, put it in a vault file and add: \
                     env = { NAME = \"vault:NAME\" }\n",
                );
            }
        }
        let methods: Vec<String> = self
            .methods
            .iter()
            .filter(|(method, (asked, refused))| {
                asked > refused && crate::policy::PASSTHROUGH.contains(&method.as_str())
            })
            .map(|(method, _)| method.clone())
            .collect();
        if !methods.is_empty() {
            let _ = writeln!(out, "allow_methods = {}", quote_all(&methods));
        }
        for method in self.server_requests.keys() {
            let _ = writeln!(
                out,
                "# The server sent {} to the client. This stays denied unless you add it to \
                 allow_server_requests.",
                comment(method)
            );
        }
        for (name, tool) in &self.tools {
            let pin = tool.pins.last().cloned().unwrap_or_default();
            let entry = format!("[[mcp.tool]]\nname = {}\nsha256 = \"{pin}\"\n", quote(name));
            let disabled = |out: &mut String, why: &str| {
                let _ = write!(out, "\n# Disabled: {}.\n", comment(why));
                for line in entry.lines() {
                    let _ = writeln!(out, "# {line}");
                }
            };
            if tool.calls.is_empty() {
                disabled(out, "advertised but never used");
                continue;
            }
            match self.rule(name, tool, roots) {
                Rule::Disabled(why) => disabled(out, &why),
                Rule::Allow(guards) => {
                    let _ = write!(out, "\n{entry}charge = {{ budget = \"observed\" }}\n");
                    for guard in guards {
                        let _ = write!(out, "[[mcp.tool.guard]]\n{guard}\n");
                    }
                }
            }
        }
    }

    fn http_policy(&self, out: &mut String) {
        let mut number = 0;
        for ((method, host, port, path), seen) in &self.http {
            if seen.tunnel {
                let _ = write!(
                    out,
                    "\n# HTTPS to {}:{port} was tunnelled, so its method and path are unknown.\n\
                     # Point the client at http://127.0.0.1:8790/https/{0}/... and add a route:\n\
                     # [[http]]\n# name = \"...\"\n# method = \"GET\"\n# host = \"{0}\"\n\
                     # path = \"/exact/path\"\n",
                    comment(host)
                );
                continue;
            }
            if !is_dns_name(host) || crate::egress::check_path(path).is_err() {
                let line = format!("{method} {host}:{port}{path}");
                let _ = write!(
                    out,
                    "\n# Not expressible as a route (IP address, local name or unnormalised \
                     path): {}\n",
                    comment(&line)
                );
                continue;
            }
            number += 1;
            let _ = write!(
                out,
                "\n[[http]]\nname = \"route-{number}\"\nmethod = {}\nhost = {}\nport = {port}\n\
                 path = {}\nquery = {}\nplaintext = true\ncharge = {{ budget = \"observed\" }}\n",
                quote(method),
                quote(host),
                quote(path),
                quote_all(&seen.query),
            );
            if !seen.credentials.is_empty() {
                out.push_str(
                    "# The agent sent its own credential here in clear text. Move it to the vault,\n\
                     # delete `plaintext`, use port 443 and add: credential = { secret = \"NAME\" }\n",
                );
            }
        }
    }

    /// Writes `report.html` and `airlock.toml`, returning the policy path and text.
    pub fn write(&self, dir: &Path) -> Result<(PathBuf, String)> {
        let policy = self.policy();
        let path = dir.join("airlock.toml");
        atomic_write(&path, policy.as_bytes(), 0o600, false)?;
        let html = self.html(&policy);
        atomic_write(&dir.join("report.html"), html.as_bytes(), 0o600, false)?;
        Ok((path, policy))
    }

    pub fn server(&self) -> Option<&str> {
        (self.start["transport"] == "mcp-stdio").then_some(self.server.as_str())
    }
}

/// Where the summary's words come from.
const BASIS: [&str; 2] = [
    "Unused: not called in this session. Write, read: from tool names and the",
    "server's own hints. airlockd did not run or test the unused tools.",
];

const HTML_HEAD: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Shadow Authority Report</title><style>
:root{color-scheme:light dark}
body{margin:0;font:15px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:auto;padding:32px 20px}
h1{font-size:26px;margin:0 0 8px}h2{font-size:17px;margin:32px 0 8px}
.dim{opacity:.7}.lead{font-size:20px;font-weight:600;margin:0}.wide{overflow-x:auto}.bad li{margin:4px 0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;vertical-align:top;padding:6px 10px 6px 0;border-bottom:1px solid #8884}
td{overflow-wrap:anywhere;min-width:60px}td:first-child{min-width:190px}
code,pre{font:13px/1.45 ui-monospace,monospace}
pre{overflow-x:auto;padding:14px;border:1px solid #8884;border-radius:6px}
</style></head><body><main>"#;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn copy_and_commit_are_writes_and_lookalikes_are_not() {
        for name in [
            "copy_file",
            "git_commit",
            "git_add",
            "git_checkout",
            "moveFile",
            "deleteFile",
            "putObject",
            "drop_table",
        ] {
            assert!(sounds_like_writing(name), "{name}");
        }
        for name in [
            "read_file",
            "git_diff",
            "get_credit",
            "compute",
            "dispatch_info",
            "get_settings",
            "list_commits",
        ] {
            assert!(!sounds_like_writing(name), "{name}");
        }
    }

    #[test]
    fn effects_come_from_names_and_hints_and_doubt_is_not_called_reading() {
        let effect = |name: &str, read_only_hint, destructive_hint| {
            let tool = Tool {
                read_only_hint,
                destructive_hint,
                ..Tool::default()
            };
            Effect::of(name, &tool)
        };
        assert_eq!(effect("list_files", None, None), Effect::Read);
        assert_eq!(effect("directory_tree", Some(true), None), Effect::Read);
        assert_eq!(effect("directory_tree", None, None), Effect::Unstated);
        assert_eq!(effect("execute_command", None, None), Effect::Unstated);
        assert_eq!(effect("execute", Some(false), Some(true)), Effect::Write);
        assert_eq!(effect("get_and_wipe", Some(false), None), Effect::Write);
        // A server cannot talk the report out of it.
        assert_eq!(effect("delete_file", Some(true), None), Effect::Write);
    }

    #[test]
    fn cut_text_is_marked_and_whole_text_is_not() {
        assert_eq!(comment(&"a".repeat(160)), "a".repeat(160));
        let cut = comment(&"é".repeat(161));
        assert_eq!(cut, "é".repeat(160) + "…");
        assert_eq!(comment("a\nb\u{1b}[31m"), "a b [31m");
    }

    #[test]
    fn only_paths_really_below_are_shortened() {
        let here = Some(Path::new("/work"));
        assert_eq!(nearby("/work/project/a", here), "./project/a");
        assert_eq!(nearby("/work", here), ".");
        for path in ["/workshop/a", "/etc/hosts", "project/a"] {
            assert_eq!(nearby(path, here), path);
        }
        assert_eq!(nearby("/work/a", None), "/work/a");
    }

    #[test]
    fn percentages_never_round_some_to_none_or_all() {
        let cases = [
            (0, 0, "0%"),
            (0, 5, "0%"),
            (5, 5, "100%"),
            (15, 18, "83.3%"),
            (1, 2, "50%"),
            (1, 5000, "0.1%"),
            (4999, 5000, "99.9%"),
        ];
        for (part, whole, expected) in cases {
            assert_eq!(percent(part, whole), expected);
        }
    }

    fn report(rows: &[Value]) -> Report {
        let mut out = Report {
            server: String::new(),
            start: Value::Null,
            receipts: rows.len() as u64,
            head: "h".repeat(64),
            tools: BTreeMap::new(),
            http: BTreeMap::new(),
            credentials: BTreeSet::new(),
            server_requests: BTreeMap::new(),
            methods: BTreeMap::new(),
            state_dir: None,
            problems: BTreeMap::new(),
        };
        rows.iter().for_each(|row| out.add(row));
        out
    }

    #[test]
    fn the_summary_counts_what_the_policy_file_really_grants() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("d".repeat(200));
        std::fs::create_dir(&deep).unwrap();
        std::fs::write(deep.join("n.txt"), "n").unwrap();
        let start = json!({ "action": "shadow.start", "target": "files", "detail": {
            "transport": "mcp-stdio", "command": ["x"], "cwd": "/" } });
        let tool = |name: &str| {
            json!({ "action": "mcp.tool", "target": "t", "detail": {
                "tool": name, "sha256": "a".repeat(64), "description": "<b>" } })
        };
        let call = |number: u32, name: &str, path: &Path| {
            json!({ "action": "mcp.tools/call", "target": "t", "detail": {
                "tool": name, "call": number,
                "sinks": [{ "kind": "path", "param": "path", "values": [path] }] } })
        };
        let refused = json!({ "action": "mcp.response", "target": "t", "detail": {
            "method": "tools/call", "tool": "read_other", "call": 2, "error": true } });
        let report = report(&[
            start.clone(),
            tool("read_file"),
            tool("read_other"),
            tool("delete_file"),
            tool("copy_file"),
            tool("execute"),
            tool("list_files"),
            call(1, "read_file", &deep.join("n.txt")),
            call(2, "read_other", &deep.join("n.txt")),
            refused,
            call(3, "ghost", &deep.join("n.txt")),
        ]);
        let policy = report.policy();
        let text = report.terminal(&policy);
        // Three were called, but one was never offered.
        assert!(
            text.contains("6 tools advertised, 2 used, 3 calls"),
            "{text}"
        );
        assert!(
            text.contains("4 of 6 tools unused (66.7% excess surface)"),
            "{text}"
        );
        assert!(
            text.contains("Unused, write or destructive (2):\n    copy_file, delete_file\n"),
            "{text}"
        );
        assert!(
            text.contains("Unused, effect not stated (1):\n    execute\n"),
            "{text}"
        );
        // `read_other` was called, but only in vain, so the policy denies it too.
        assert!(
            text.contains("airlock.toml: 6 -> 1 tool (83.3% smaller tool surface)"),
            "{text}"
        );
        // A cut-off path has to look cut off.
        let paths: Vec<&str> = text.lines().filter(|line| line.contains("dddd")).collect();
        assert!(paths.len() >= 2, "{text}");
        assert!(paths.iter().all(|line| line.contains('…')), "{text}");
        let place = |what: &str| text.find(what).unwrap();
        assert!(place("EXCESS STANDING AUTHORITY") < place("\nFINDINGS"));
        assert!(place("\nUSED TOOLS") < place("\nUNUSED TOOLS"));
        assert!(place("    delete_file ") < place("    execute "));
        assert!(place("    execute ") < place("    list_files "));

        let html = report.html(&policy);
        assert!(html.contains("4 of 6 tools unused (66.7% excess surface)"));
        assert!(html.contains("<code>copy_file</code>, <code>delete_file</code>"));
        assert!(html.contains("Unused tools: write or destructive"));
        assert!(!html.contains("<b>"));

        // Counted from the text it is given, not from a parallel guess.
        let wider = format!("{policy}[[mcp.tool]]\nname = \"delete_file\"\n");
        assert!(report
            .terminal(&wider)
            .contains("6 -> 2 tools (66.7% smaller"));
        // With nothing offered there is no surface to describe.
        let empty = self::report(&[start]);
        let text = empty.terminal(&empty.policy());
        assert!(!text.contains("EXCESS"), "{text}");
        assert!(text.contains("none in this session"), "{text}");
    }
}
