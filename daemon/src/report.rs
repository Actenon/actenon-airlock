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
    calls: Vec<Value>,
    errors: usize,
}

#[derive(Default)]
struct Destination {
    tunnel: bool,
    requests: usize,
    query: BTreeSet<String>,
    credentials: BTreeSet<String>,
}

/// (method, host, port, path)
type Place = (String, String, u16, String);

pub struct Report {
    server: String,
    start: Value,
    receipts: u64,
    head: String,
    tools: BTreeMap<String, Tool>,
    http: BTreeMap<Place, Destination>,
    /// (where, kind) of credential-shaped values.
    credentials: BTreeSet<(String, String)>,
    server_requests: BTreeMap<String, usize>,
    methods: BTreeSet<String>,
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
    let one_line = value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch });
    one_line.take(160).collect()
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn usable_root(parents: &[PathBuf]) -> Option<PathBuf> {
    let (first, rest) = parents.split_first()?;
    let root = first
        .ancestors()
        .find(|ancestor| rest.iter().all(|parent| parent.starts_with(ancestor)))?;
    let real = root.canonicalize().ok()?;
    let home = std::env::var_os("HOME").and_then(|home| PathBuf::from(home).canonicalize().ok());
    // `/`, `/Users`, `/etc` and anything containing the home directory.
    let too_broad =
        real.components().count() < 3 || home.is_some_and(|home| home.starts_with(&real));
    let climbs = root.components().any(|part| part == Component::ParentDir);
    (!too_broad && !climbs && real.is_dir()).then(|| root.to_path_buf())
}

/// What the starter policy says about one tool.
enum Rule {
    Allow(Vec<String>),
    Disabled(String),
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
            methods: BTreeSet::new(),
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
            }
            "mcp.tools/call" => {
                let tool = self.tools.entry(text(&detail["tool"])).or_default();
                tool.calls.push(detail.clone());
            }
            "mcp.response" if detail["error"] == true => {
                self.tools.entry(text(&detail["tool"])).or_default().errors += 1;
            }
            "mcp.method" => {
                self.methods.insert(text(&detail["method"]));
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

    fn calls(&self) -> usize {
        self.tools.values().map(|tool| tool.calls.len()).sum()
    }

    /// (tool, sink kind, one-line summary)
    fn sinks(&self) -> Vec<(String, String, String)> {
        let mut out = BTreeSet::new();
        for (name, tool) in &self.tools {
            for sink in tool
                .calls
                .iter()
                .flat_map(|c| c["sinks"].as_array())
                .flatten()
            {
                let kind = text(&sink["kind"]);
                let param = text(&sink["param"]);
                let what = match kind.as_str() {
                    "sql" => {
                        let mut parts = list(&sink["verbs"]);
                        parts.extend(list(&sink["functions"]));
                        parts.extend(list(&sink["hazards"]).iter().map(|h| format!("! {h}")));
                        parts.join(", ")
                    }
                    "path" => list(&sink["values"]).join(", "),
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
            }
        }
        for (method, count) in &self.server_requests {
            out.push(format!("the server sent {method} to the client ({count}x)"));
        }
        for (tool, kind, what) in self.sinks() {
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

    pub fn terminal(&self) -> String {
        let mut out = String::from("\nSHADOW AUTHORITY REPORT\n");
        let used = self.tools.values().filter(|t| !t.calls.is_empty()).count();
        let _ = writeln!(
            out,
            "  {} [{}]  {} tools advertised, {used} used, {} calls, {} HTTP destinations",
            comment(&self.server),
            text(&self.start["transport"]),
            self.tools.len(),
            self.calls(),
            self.http.len(),
        );
        let _ = writeln!(
            out,
            "  {} signed receipts, head {}",
            self.receipts,
            self.head.get(..16).unwrap_or("")
        );
        if !self.tools.is_empty() {
            out.push_str("\nTOOLS\n");
            for (name, tool) in &self.tools {
                let calls = match tool.calls.len() {
                    0 => "unused".to_string(),
                    count => format!("{count} calls"),
                };
                let pin = tool.pins.last().map_or("", |pin| &pin[..pin.len().min(12)]);
                let _ = writeln!(out, "  {:<32} {calls:<10} {pin}", comment(name));
            }
        }
        if !self.http.is_empty() {
            out.push_str("\nHTTP\n");
            for ((method, host, port, path), seen) in &self.http {
                let line = format!("{method} {host}:{port}{path}");
                let _ = writeln!(out, "  {} ({}x)", comment(&line), seen.requests);
            }
        }
        let sinks = self.sinks();
        if !sinks.is_empty() {
            out.push_str("\nSINKS\n");
            for (tool, kind, what) in sinks {
                let _ = writeln!(out, "  {kind:<6} {}", comment(&format!("{tool}  {what}")));
            }
        }
        out.push_str("\nFINDINGS\n");
        let findings = self.findings();
        if findings.is_empty() {
            out.push_str("  none in this session\n");
        }
        for finding in findings {
            let _ = writeln!(out, "  ! {}", comment(&finding));
        }
        out
    }

    pub fn html(&self, policy: &str) -> String {
        let mut out = String::from(HTML_HEAD);
        let used = self.tools.values().filter(|t| !t.calls.is_empty()).count();
        let _ = write!(
            out,
            "<h1>Shadow Authority Report</h1><p>{} over {}. {} tools advertised, {used} used, \
             {} calls, {} HTTP destinations.</p><p class=dim>{} signed receipts, verified. \
             Head <code>{}</code></p>",
            escape(&self.server),
            escape(&text(&self.start["transport"])),
            self.tools.len(),
            self.calls(),
            self.http.len(),
            self.receipts,
            escape(&self.head),
        );
        out.push_str("<h2>Findings</h2>");
        let findings = self.findings();
        if findings.is_empty() {
            out.push_str("<p>None in this session.</p>");
        } else {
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
        let tools = self.tools.iter().map(|(name, tool)| {
            vec![
                name.clone(),
                tool.calls.len().to_string(),
                tool.errors.to_string(),
                tool.pins.join(" then "),
                tool.description.clone(),
            ]
        });
        table(
            "Tools",
            &["Name", "Calls", "Errors", "SHA-256 pin", "Description"],
            tools.collect(),
        );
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
        let sinks = self.sinks().into_iter().map(|(a, b, c)| vec![a, b, c]);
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
        let mut params: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
        for sink in tool
            .calls
            .iter()
            .flat_map(|c| c["sinks"].as_array())
            .flatten()
        {
            params.entry(text(&sink["param"])).or_default().push(sink);
        }
        let mut guards = Vec::new();
        for (param, sinks) in params {
            let kinds: BTreeSet<String> = sinks.iter().map(|sink| text(&sink["kind"])).collect();
            if kinds.len() != 1 {
                return Rule::Disabled(format!("'{param}' was used in several different ways"));
            }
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
                    let paths = sinks
                        .iter()
                        .flat_map(|sink| list(&sink["values"]))
                        .collect();
                    let Some(root) = self.common_root(paths) else {
                        return Rule::Disabled(format!(
                            "the paths in {param} share no existing directory narrow enough to be a root"
                        ));
                    };
                    let words = [
                        "write", "create", "edit", "delete", "remove", "move", "rename", "update",
                        "append", "save", "put", "mkdir", "patch",
                    ];
                    let lower = name.to_ascii_lowercase();
                    let write = words.iter().any(|word| lower.contains(word));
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
                    guards.push(format!(
                        "kind = \"path\"\nparam = {param}\nroot = \"root-{}\"\naccess = \"{access}\"",
                        index + 1
                    ));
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

    /// The narrowest directory holding every observed path, spelled as the agent
    /// spelled it: `/var/x` and `/private/var/x` can be one directory, but only
    /// the first will match the agent's next call.
    fn common_root(&self, paths: Vec<String>) -> Option<PathBuf> {
        let cwd = PathBuf::from(text(&self.start["cwd"]));
        let parents: Option<Vec<PathBuf>> = paths
            .iter()
            .map(|path| Some(cwd.join(path).parent()?.to_path_buf()))
            .collect();
        let parents = parents?;
        let resolved: Option<Vec<PathBuf>> = parents
            .iter()
            .map(|path| path.canonicalize().ok())
            .collect();
        usable_root(&parents).or_else(|| usable_root(&resolved?))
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
            .filter(|method| crate::policy::PASSTHROUGH.contains(&method.as_str()))
            .cloned()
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

    /// Writes `report.html` and `airlock.toml`, returning the policy path.
    pub fn write(&self, dir: &Path) -> Result<PathBuf> {
        let policy = self.policy();
        let path = dir.join("airlock.toml");
        atomic_write(&path, policy.as_bytes(), 0o600, false)?;
        let html = self.html(&policy);
        atomic_write(&dir.join("report.html"), html.as_bytes(), 0o600, false)?;
        Ok(path)
    }

    pub fn server(&self) -> Option<&str> {
        (self.start["transport"] == "mcp-stdio").then_some(self.server.as_str())
    }
}

const HTML_HEAD: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Shadow Authority Report</title><style>
:root{color-scheme:light dark}
body{margin:0;font:15px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:auto;padding:32px 20px}
h1{font-size:26px;margin:0 0 8px}h2{font-size:17px;margin:32px 0 8px}
.dim{opacity:.7}.wide{overflow-x:auto}.bad li{margin:4px 0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;vertical-align:top;padding:6px 10px 6px 0;border-bottom:1px solid #8884}
td{overflow-wrap:anywhere;min-width:60px}
code,pre{font:13px/1.45 ui-monospace,monospace}
pre{overflow-x:auto;padding:14px;border:1px solid #8884;border-radius:6px}
</style></head><body><main>"#;
