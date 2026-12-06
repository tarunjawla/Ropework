//! Runs plugins that keep the key for a private key file elsewhere: a cloud key service,
//! a hardware token or the system keychain. See docs/plugins.md for the protocol.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::Result;

/// Ask `ropework-plugin-NAME` to `wrap` or `unwrap` some bytes.
///
/// The plugin gets the action and the argument on its command line, and one line of base64
/// on standard input. It answers with one line of base64 on standard output. Its standard
/// error goes to the person, so it can ask them to touch a key or sign in.
pub fn run(name: &str, action: &str, argument: &str, input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let program = format!("ropework-plugin-{name}");
    let mut child = Command::new(&program)
        .arg(action)
        .arg(argument)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                format!("the plugin {program} isn't installed, or isn't in a folder on your PATH")
            }
            _ => format!("couldn't start {program}: {e}"),
        })?;
    let mut line = Zeroizing::new(encode(input));
    line.push('\n');
    // A plugin that exits without reading is reported by its exit status below.
    let _ = child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(line.as_bytes());
    let mut answer = Zeroizing::new(String::new());
    child
        .stdout
        .take()
        .expect("stdout is piped")
        .read_to_string(&mut answer)?;
    let status = child.wait()?;
    if !status.success() {
        return Err(format!("{program} {action} failed ({status})").into());
    }
    let first = answer.lines().next().unwrap_or_default();
    decode(first.trim())
        .ok_or_else(|| format!("{program} {action} didn't answer with base64").into())
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, with padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Read standard base64. Padding is optional; anything else unexpected gives `None`.
pub fn decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = text.trim_end_matches('=');
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 3 / 4));
    let (mut n, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let value = ALPHABET.iter().position(|&a| a == c)? as u32;
        n = n << 6 | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero, and a single leftover character is impossible.
    (bits < 6 && n == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc_4648() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in cases {
            assert_eq!(encode(plain.as_bytes()), encoded);
            assert_eq!(decode(encoded).unwrap().as_slice(), plain.as_bytes());
            assert_eq!(
                decode(encoded.trim_end_matches('=')).unwrap().as_slice(),
                plain.as_bytes()
            );
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&all)).unwrap().as_slice(), all);
    }

    #[test]
    fn bad_base64_is_refused() {
        for text in ["Z", "Zh==", "Zm9v!", "Zm 9v", "Zg=x"] {
            assert!(decode(text).is_none(), "{text:?}");
        }
    }
}
