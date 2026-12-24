// SPDX-License-Identifier: Apache-2.0
//! Synthetic-only stdin/stdout driver for isolated upstream interoperability.
//! No sockets, configuration, password arguments or real key input are accepted.

use std::io::{self, BufRead, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use jz_ssr_obfs::{Server, MAX_INPUT_BYTES, METHOD};

const FIXTURE_KEY: [u8; 32] = [0x42; 32];
const MAX_LINE_BYTES: usize = MAX_INPUT_BYTES * 2 + 16;

fn now() -> io::Result<u32> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as u32)
        .map_err(|_| io::Error::other("fixture_clock_unavailable"))
}

fn decode_hex(input: &[u8]) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) || input.len() > MAX_INPUT_BYTES * 2 {
        return None;
    }
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    input
        .chunks_exact(2)
        .map(|pair| Some(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

fn emit_hex(output: &mut impl Write, label: &str, bytes: &[u8]) -> io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.write_all(label.as_bytes())?;
    output.write_all(b" ")?;
    let mut encoded = Vec::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)]);
        encoded.push(HEX[usize::from(byte & 15)]);
    }
    output.write_all(&encoded)?;
    output.write_all(b"\n")
}

fn main() -> io::Result<()> {
    let server = Server::new(METHOD, &FIXTURE_KEY, now()?)
        .map_err(|_| io::Error::other("fixture_initialization_failed"))?;
    let mut session = server.session();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = input
            .by_ref()
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            break;
        }
        if size > MAX_LINE_BYTES {
            writeln!(output, "ERR fixture_line_too_large")?;
            output.flush()?;
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line == b"QUIT" {
            writeln!(output, "OK")?;
            output.flush()?;
            break;
        }
        if line == b"NEW" {
            session = server.session();
            writeln!(output, "OK")?;
        } else if let Some(hex) = line.strip_prefix(b"FEED ") {
            if let Some(bytes) = decode_hex(hex) {
                match session.receive(&bytes, now()?) {
                    Ok(received) => {
                        emit_hex(&mut output, "SEND", &received.sendback)?;
                        emit_hex(&mut output, "DATA", &received.ciphertext)?;
                        if let Some(host) = received.server_name {
                            emit_hex(&mut output, "HOST", host.as_bytes())?;
                        }
                        writeln!(output, "OK")?;
                    }
                    Err(error) => writeln!(output, "ERR {error}")?,
                }
            } else {
                writeln!(output, "ERR fixture_hex_invalid")?;
            }
        } else if let Some(hex) = line.strip_prefix(b"ENCODE ") {
            if let Some(bytes) = decode_hex(hex) {
                match session.encode(&bytes, now()?) {
                    Ok(wire) => {
                        emit_hex(&mut output, "SEND", &wire)?;
                        writeln!(output, "OK")?;
                    }
                    Err(error) => writeln!(output, "ERR {error}")?,
                }
            } else {
                writeln!(output, "ERR fixture_hex_invalid")?;
            }
        } else {
            writeln!(output, "ERR fixture_command_invalid")?;
        }
        output.flush()?;
    }
    Ok(())
}
