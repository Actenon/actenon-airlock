//! airlockd's own file and exec tools.
//!
//! Here the check and the use are the same descriptor, which a third-party MCP
//! server opening its own files cannot offer.

use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::core::{Core, Progress};
use crate::error::{Error, Result};

pub fn tools() -> Vec<Value> {
    let object = |properties: Value, required: Value| {
        json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        })
    };
    let text = json!({ "type": "string" });
    vec![
        json!({
            "name": "fs_read",
            "description": "Read a UTF-8 text file inside a named root.",
            "inputSchema": object(json!({ "root": text, "path": text }), json!(["root", "path"])),
        }),
        json!({
            "name": "fs_write",
            "description": "Create or replace a text file inside a named root.",
            "inputSchema": object(
                json!({ "root": text, "path": text, "content": text }),
                json!(["root", "path", "content"]),
            ),
        }),
        json!({
            "name": "exec",
            "description": "Run a pinned program. Positional arguments must follow '--'.",
            "inputSchema": object(
                json!({ "program": text, "args": { "type": "array", "items": text } }),
                json!(["program", "args"]),
            ),
        }),
    ]
}

fn text<'a>(arguments: &'a Value, name: &str) -> &'a str {
    // The schema has already required these strings.
    arguments.get(name).and_then(Value::as_str).unwrap_or("")
}

fn content(text: String, failed: bool) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert(
        "result".into(),
        json!({ "content": [{ "type": "text", "text": text }], "isError": failed }),
    );
    out
}

pub async fn call(
    core: Arc<Core>,
    tool: String,
    arguments: Value,
    max_bytes: usize,
    progress: Progress,
) -> Result<Map<String, Value>> {
    let root = || {
        core.roots
            .get(text(&arguments, "root"))
            .ok_or_else(|| Error::new("PATH_DENIED", "unknown root"))
    };
    let out = match tool.as_str() {
        "fs_read" => {
            let bytes = root()?.read(text(&arguments, "path"), max_bytes as u64)?;
            let text = String::from_utf8(bytes)
                .map_err(|_| Error::new("NOT_TEXT", "the file is not UTF-8 text"))?;
            content(text, false)
        }
        "fs_write" => {
            let body = text(&arguments, "content").as_bytes();
            root()?
                .write(text(&arguments, "path"), body)
                // Any other error is raised before the file is touched.
                .inspect_err(|error| {
                    if error.code == "IO_ERROR" {
                        progress.dispatched();
                    }
                })?;
            content(format!("wrote {} bytes", body.len()), false)
        }
        "exec" => {
            let name = text(&arguments, "program");
            let exec = core
                .policy
                .execs
                .iter()
                .find(|exec| exec.name == name)
                .ok_or_else(|| Error::new("EXEC_DENIED", "unknown program"))?;
            let args: Vec<String> = arguments
                .get("args")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|arg| arg.as_str().map(str::to_string))
                .collect();
            let cwd = exec
                .cwd_root
                .as_ref()
                .and_then(|root| core.roots.get(root))
                .map_or(std::path::Path::new("/"), |root| root.canonical());
            let output = exec
                .run(&args, cwd, &core.brake, || progress.dispatched())
                .await?;
            let lossy = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            let body = json!({
                "exit_code": output.code,
                "stdout": lossy(&output.stdout),
                "stderr": lossy(&output.stderr),
            });
            content(body.to_string(), output.code != Some(0))
        }
        _ => crate::fail!("TOOL_DENIED", "unknown built-in tool"),
    };
    progress.answered();
    Ok(out)
}
