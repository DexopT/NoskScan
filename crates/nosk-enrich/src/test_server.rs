//! Minimal blocking HTTP test server used by the provider tests.
//!
//! Each accepted connection is handled on its own thread so slow or delayed
//! responses (timeout tests) do not block other requests. No test needs network
//! access: everything is bound to `127.0.0.1:0`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A request captured by [`TestServer`].
#[derive(Clone, Debug)]
pub(crate) struct RecordedRequest {
    /// HTTP method.
    pub(crate) method: String,
    /// Request path, without the query string when absent.
    pub(crate) path: String,
    /// Request body decoded as UTF-8.
    pub(crate) body: String,
    /// Arrival time, used by rate-limit assertions.
    pub(crate) at: Instant,
}

/// Canned response returned by a [`TestServer`] handler.
#[derive(Clone, Debug)]
pub(crate) struct TestResponse {
    /// HTTP status code.
    pub(crate) status: u16,
    /// Response body.
    pub(crate) body: String,
    /// Delay before the response is written.
    pub(crate) delay: Duration,
}

impl TestResponse {
    /// Build an immediate JSON response.
    pub(crate) fn json(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.to_string(),
            delay: Duration::ZERO,
        }
    }
}

/// A small HTTP server that records requests and replies from a handler.
pub(crate) struct TestServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl TestServer {
    /// Start a server. The accept loop runs for the lifetime of the process.
    pub(crate) fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> TestResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let handler = Arc::clone(&handler);
                let recorded = Arc::clone(&recorded);
                std::thread::spawn(move || serve(stream, &*handler, &recorded));
            }
        });
        Self { addr, requests }
    }

    /// Base URL including the ephemeral port.
    pub(crate) fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Snapshot of the captured requests.
    pub(crate) fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .map(|requests| requests.clone())
            .unwrap_or_default()
    }
}

fn serve<F>(mut stream: TcpStream, handler: &F, recorded: &Mutex<Vec<RecordedRequest>>)
where
    F: Fn(&RecordedRequest) -> TestResponse,
{
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Some((head, body)) = read_request(&mut stream) else {
        return;
    };

    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let recorded_request = RecordedRequest {
        method,
        path,
        body: String::from_utf8_lossy(&body).to_string(),
        at: Instant::now(),
    };
    if let Ok(mut requests) = recorded.lock() {
        requests.push(recorded_request.clone());
    }

    let response = handler(&recorded_request);
    if !response.delay.is_zero() {
        std::thread::sleep(response.delay);
    }
    let payload = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        response.status,
        reason(response.status),
        response.body.len(),
        response.body
    );
    let _ = stream.write_all(payload.as_bytes());
    let _ = stream.flush();
}

/// Read one complete request, returning the header text and body bytes.
fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        if let Some(header_end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
            let content_length = content_length(&head);
            let body_start = header_end + 4;
            while buffer.len() < body_start + content_length {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    Err(_) => break,
                }
            }
            let body_end = (body_start + content_length).min(buffer.len());
            return Some((head, buffer[body_start..body_end].to_vec()));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => return None,
        }
        if buffer.len() > 64 * 1024 {
            return None;
        }
    }
}

fn content_length(head: &str) -> usize {
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                return value.trim().parse().unwrap_or(0);
            }
        }
    }
    0
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}
