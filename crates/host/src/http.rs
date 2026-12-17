// SPDX-License-Identifier: Apache-2.0
//! Just enough HTTP/1.1 to speak the GameStream control endpoints: read one
//! GET request, parse the query string, write one XML response, close.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;

#[derive(Debug, Clone, Default)]
pub struct Query {
    map: BTreeMap<String, String>,
}

impl Query {
    pub fn parse(target: &str) -> (String, Self) {
        let (path, raw) = match target.split_once('?') {
            Some((p, q)) => (p.to_string(), q),
            None => (target.to_string(), ""),
        };
        let mut map = BTreeMap::new();
        for pair in raw.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            // SimpleWeb percent-decodes values only; field names stay literal.
            map.insert(k.to_string(), percent_decode(v));
        }
        (path, Self { map })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(String::as_str)
    }

    pub fn insert(&mut self, key: &str, value: &str) {
        self.map.insert(key.to_string(), value.to_string());
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Query,
    /// Peer address, when known; used for the CGNAT/IPv6 LocalIP rule.
    pub peer: Option<SocketAddr>,
    /// True when the request arrived over the TLS listener, where the client
    /// certificate was already verified. /serverinfo uses it for PairStatus,
    /// matching the C++ host.
    pub secure: bool,
}

pub fn read_request<R: Read>(reader: &mut R) -> io::Result<Option<Request>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut scan_from = 0usize;
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request too large",
            ));
        }
        // Only scan the bytes added by this read plus the 3-byte overlap needed
        // to catch a terminator split across reads.
        if buf[scan_from..].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        scan_from = buf.len().saturating_sub(3);
    }

    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method.is_empty() || !target.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let method = method.to_string();
    let (path, query) = Query::parse(target);
    Ok(Some(Request {
        method,
        path,
        query,
        peer: None,
        secure: false,
    }))
}

pub fn write_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    writer.write_all(response.as_bytes())?;
    writer.flush()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_decodes_percent_and_plus() {
        let (path, query) = Query::parse("/pair?salt=A%2BB+C&empty&flag=");
        assert_eq!(path, "/pair");
        assert_eq!(query.get("salt"), Some("A+B C"));
        assert_eq!(query.get("empty"), Some(""));
        assert_eq!(query.get("flag"), Some(""));
    }

    #[test]
    fn query_keys_stay_literal_like_simpleweb() {
        let (_, query) = Query::parse("/pair?%75niqueid=x&uniqueid=y");
        assert_eq!(query.get("%75niqueid"), Some("x"));
        assert_eq!(query.get("uniqueid"), Some("y"));
        assert_eq!(query.get("uniqu..."), None);
    }

    #[test]
    fn read_request_parses_and_rejects_malformed_lines() {
        let mut ok = io::Cursor::new(b"GET /serverinfo?x=1 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec());
        let request = read_request(&mut ok).unwrap().unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/serverinfo");
        assert_eq!(request.query.get("x"), Some("1"));

        let mut bad = io::Cursor::new(b"GARBAGE\r\n\r\n".to_vec());
        let error = read_request(&mut bad).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    struct ChunkReader {
        data: Vec<u8>,
        pos: usize,
        chunk: usize,
    }

    impl Read for ChunkReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = self.data.len() - self.pos;
            if remaining == 0 {
                return Ok(0);
            }
            let n = remaining.min(self.chunk).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn read_request_handles_header_split_across_reads() {
        let data = b"GET /pair?uniqueid=abc HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let mut reader = ChunkReader {
            data,
            pos: 0,
            chunk: 1,
        };
        let request = read_request(&mut reader).unwrap().unwrap();
        assert_eq!(request.path, "/pair");
        assert_eq!(request.query.get("uniqueid"), Some("abc"));
    }

    #[test]
    fn read_request_rejects_oversized_request() {
        let mut data = vec![b'A'; 64 * 1024 + 1];
        data.extend_from_slice(b"\r\n\r\n");
        let mut reader = io::Cursor::new(data);
        let error = read_request(&mut reader).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn write_response_sets_content_length() {
        let mut out = Vec::new();
        write_response(&mut out, 200, "OK", "text/xml", "<root/>").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 7\r\n"));
    }
}
