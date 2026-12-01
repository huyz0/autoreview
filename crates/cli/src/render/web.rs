use std::io::Write;
use std::path::Path;

use anyhow::Context;
use serde_json::Value;

const SHELL: &str = include_str!("web/index.html");
const STYLE: &str = include_str!("web/style.css");
const SCRIPT: &str = include_str!("web/report.js");

pub(crate) fn html(data: &Value) -> anyhow::Result<String> {
    // Escape HTML delimiters inside the inert JSON script element.
    let payload = serde_json::to_string(data)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    Ok(SHELL
        .replace("<!-- stylesheet -->", STYLE)
        .replace("/* application */", SCRIPT)
        .replace("<!-- report data -->", &payload))
}

pub(crate) fn write(output: &Path, data: &Value) -> anyhow::Result<()> {
    anyhow::ensure!(
        output
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("html")),
        "the report output must end in .html"
    );
    let directory = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(html(data)?.as_bytes())?;
    file.persist(output)
        .with_context(|| format!("could not write HTML report to {}", output.display()))?;
    Ok(())
}
