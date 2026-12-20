//! Port of `TextQuery.java`: `:` UTF-8 text, `;` UTF-16LE text, `h` hex bytes and `Q` mixed
//! hex/quoted text, as search patterns or replacement bytes.

use crate::java::{self, JavaError, java_hex_digit, java_is_whitespace};

fn checked(bytes: Vec<u8>) -> Result<Vec<u8>, JavaError> {
    if bytes.is_empty() || bytes.len() > 65536 {
        return Err(JavaError::illegal_argument(
            "Text/pattern must contain 1–65536 bytes.",
        ));
    }
    Ok(bytes)
}

/// `TextQuery.parse(query, replacement)`.
pub fn parse(query: &[u16], replacement: bool) -> Result<Vec<u8>, JavaError> {
    let Some((&prefix, content)) = query.split_first() else {
        return Err(JavaError::illegal_argument("Enter text or bytes."));
    };
    if prefix == u16::from(b':') {
        return checked(java::utf8_bytes(content));
    }
    if prefix == u16::from(b';') {
        return checked(java::utf16le_bytes(content));
    }
    let mixed = prefix == u16::from(b'Q');
    if prefix != u16::from(b'h') && !mixed {
        return Err(JavaError::illegal_argument("Use :, ;, h or Q prefix."));
    }
    let mut bytes = Vec::new();
    let mut half: Option<u32> = None;
    let mut i = 0;
    while i < content.len() {
        let c = content[i];
        if java_is_whitespace(c) {
            i += 1;
            continue;
        }
        if mixed && (c == u16::from(b'\'') || c == u16::from(b'"')) {
            if half.is_some() {
                return Err(JavaError::illegal_argument("Incomplete hex byte."));
            }
            let Some(length) = content[i + 1..].iter().position(|&u| u == c) else {
                return Err(JavaError::illegal_argument("Unclosed text literal."));
            };
            let end = i + 1 + length;
            let part = &content[i + 1..end];
            bytes.extend(if c == u16::from(b'\'') {
                java::utf8_bytes(part)
            } else {
                java::utf16le_bytes(part)
            });
            i = end + 1;
            continue;
        }
        let digit = if c == u16::from(b'?') {
            if replacement {
                return Err(JavaError::illegal_argument(
                    "Replacement bytes cannot contain wildcards.",
                ));
            }
            Some(0)
        } else {
            java_hex_digit(c)
        };
        let Some(digit) = digit else {
            return Err(JavaError::illegal_argument("Invalid hex/text character."));
        };
        match half.take() {
            None => half = Some(digit),
            Some(high) => bytes.push(((high << 4) | digit) as u8),
        }
        i += 1;
    }
    if half.is_some() {
        return Err(JavaError::illegal_argument(
            "Hex needs complete byte pairs.",
        ));
    }
    checked(bytes)
}
