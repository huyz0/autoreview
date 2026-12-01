use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use autoreview_schema::ReviewReport;

use super::{collect, Approvals};

pub(in crate::commands) fn serve_web(
    repo: &Path,
    report: Option<&ReviewReport>,
    catalog: Option<&Path>,
) -> anyhow::Result<()> {
    let repo = repo.canonicalize()?;
    let catalog = catalog.map(Path::canonicalize).transpose()?;
    collect(
        report,
        Some(&repo),
        catalog.as_deref(),
        &mut Some(Approvals::new()),
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    let location = format!("/{}/", uuid::Uuid::new_v4().simple());
    let approve = format!("{location}approve/");
    println!("Open {origin}{location}\nPress Ctrl+C to close the local review session.");
    std::io::stdout().flush()?;
    for socket in listener.incoming() {
        let mut socket = socket?;
        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = socket.set_write_timeout(Some(Duration::from_secs(2)));
        let result = match Request::read(&mut socket) {
            Ok(request) if request.headers.get("host") == Some(&host) => {
                match (request.method.as_str(), request.path.as_str()) {
                    ("GET", path) if path == location => {
                        let view = collect(
                            report,
                            Some(&repo),
                            catalog.as_deref(),
                            &mut Some(Approvals::new()),
                        )
                        .and_then(|data| crate::render::web::html(&data));
                        match view {
                            Ok(html) => {
                                send(&mut socket, "200 OK", "text/html; charset=utf-8", &html)
                            }
                            Err(error) => text(
                                &mut socket,
                                "500 Internal Server Error",
                                &format!("{error:#}"),
                            ),
                        }
                    }
                    ("POST", path) if path.starts_with(&approve) => {
                        if request.headers.get("origin") != Some(&origin) {
                            text(
                                &mut socket,
                                "403 Forbidden",
                                "Approval must come from the local review page.",
                            )
                        } else {
                            let action = &path[approve.len()..];
                            let mut approvals = Some(Approvals::new());
                            let applied = collect(report, Some(&repo), catalog.as_deref(), &mut approvals)
                                .and_then(|_| approvals.and_then(|mut approvals| approvals.remove(action)).context("This item changed or is no longer eligible. Refresh the page to review its current state."))
                                .and_then(|approval| approval.apply(&repo));
                            match applied {
                                Ok(()) => text(&mut socket, "200 OK", "Approval recorded."),
                                Err(error) => {
                                    text(&mut socket, "409 Conflict", &format!("{error:#}"))
                                }
                            }
                        }
                    }
                    _ => text(&mut socket, "404 Not Found", "Page unavailable."),
                }
            }
            Ok(_) => text(&mut socket, "403 Forbidden", "Invalid host."),
            Err(_) => text(&mut socket, "400 Bad Request", "Invalid request."),
        };
        // A browser may close the connection while a check is running.
        let _ = result;
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
}

impl Request {
    fn read(socket: &mut TcpStream) -> anyhow::Result<Self> {
        let mut stream = BufReader::new(socket.take(8192));
        let mut line = String::new();
        stream.read_line(&mut line)?;
        let mut fields = line
            .strip_suffix("\r\n")
            .context("incomplete request line")?
            .split(' ');
        let method = fields.next().context("missing method")?.to_owned();
        let path = fields.next().context("missing path")?.to_owned();
        anyhow::ensure!(
            path.starts_with('/') && fields.next() == Some("HTTP/1.1") && fields.next().is_none(),
            "invalid request line"
        );
        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            stream.read_line(&mut line)?;
            let header = line
                .strip_suffix("\r\n")
                .context("incomplete request headers")?;
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(':').context("invalid header")?;
            anyhow::ensure!(
                name.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
                "invalid header name"
            );
            let name = name.to_ascii_lowercase();
            if ["host", "origin", "content-length", "transfer-encoding"].contains(&name.as_str()) {
                anyhow::ensure!(
                    headers.insert(name, value.trim().to_owned()).is_none(),
                    "duplicate request header"
                );
            }
        }
        anyhow::ensure!(
            headers
                .get("content-length")
                .is_none_or(|value| value == "0")
                && !headers.contains_key("transfer-encoding"),
            "request bodies are unsupported"
        );
        Ok(Self {
            method,
            path,
            headers,
        })
    }
}

fn text(socket: &mut TcpStream, status: &str, body: &str) -> std::io::Result<()> {
    send(socket, status, "text/plain; charset=utf-8", body)
}

fn send(socket: &mut TcpStream, status: &str, mime: &str, body: &str) -> std::io::Result<()> {
    write!(socket, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: {mime}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n{body}", body.len())
}
