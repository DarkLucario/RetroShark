//! Port of `SearchSyntax.java`: normalizes a search box entry before it is sent to the helper.

use crate::java::{self, JavaError};
use crate::numeric_fields;
use crate::text_query;

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn find(haystack: &[u16], needle: &[u16]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains(haystack: &[u16], unit: u8) -> bool {
    haystack.contains(&u16::from(unit))
}

/// `SearchSyntax.text(value)`.
pub fn text(value: &[u16]) -> bool {
    value
        .first()
        .is_some_and(|&u| b":;hQ".iter().any(|&c| u == u16::from(c)))
}

/// `SearchSyntax.normalize(value, type)`.
pub fn normalize(value: &[u16], kind: i32) -> Result<Vec<u16>, JavaError> {
    if text(value) {
        text_query::parse(value, false)?;
        return Ok(value.to_vec());
    }
    if kind == 9 || kind == 10 {
        let mut query = units(if kind == 9 { ":" } else { ";" });
        query.extend_from_slice(value);
        text_query::parse(&query, false)?;
        return Ok(query);
    }
    if kind == 8 {
        let bytes = if java::trim(value) == units("?").as_slice() {
            units("??")
        } else {
            let once = replace_all(value, &units("0x"), &[]);
            replace_all(&once, &units("0X"), &[])
        };
        let mut query = units("h ");
        query.extend(bytes);
        text_query::parse(&query, false)?;
        return Ok(query);
    }
    let q = java::trim(value);
    if contains(q, b';') {
        let (separator, length) = match find(q, &units("::")) {
            Some(at) => (Some(at), 2),
            None => (q.iter().position(|&u| u == u16::from(b':')), 1),
        };
        let body = separator.map_or(q, |at| &q[..at]);
        let size = separator.map(|at| java::trim(&q[at + length..]));
        let values: Vec<&[u16]> = body.split(|&u| u == u16::from(b';')).collect();
        if values.len() < 2 || values.len() > 64 {
            return Err(JavaError::illegal_argument("Groups require 2–64 values."));
        }
        let mut result: Vec<u16> = Vec::new();
        for part in values {
            if !result.is_empty() {
                result.push(u16::from(b';'));
            }
            result.extend(number(part)?);
        }
        if let Some(size) = size {
            result.extend(units(if length == 2 { "::" } else { ":" }));
            if !size.is_empty() {
                result.extend(units(&numeric_fields::evaluate(size)?));
            }
        }
        return Ok(result);
    }
    number(q)
}

fn replace_all(text: &[u16], from: &[u16], to: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

fn number(raw: &[u16]) -> Result<Vec<u16>, JavaError> {
    let mut value = java::trim(raw);
    let mut ending: &[u16] = &[];
    if numeric_fields::type_suffix(value) >= 0 {
        ending = &value[value.len() - 1..];
        value = java::trim(&value[..value.len() - 1]);
    }
    let x = value
        .iter()
        .rposition(|&u| u == u16::from(b'X') || u == u16::from(b'x'));
    if let Some(x) = x.filter(|&x| x > 0)
        && numeric_fields::hex_literal(value).is_none()
    {
        let mut out = number(&value[..x])?;
        out.push(u16::from(b'X'));
        out.extend(units(&numeric_fields::evaluate(&value[x + 1..])?));
        out.extend_from_slice(ending);
        return Ok(out);
    }
    let separator = if find(value, &units("~~")).is_some() {
        units("~~")
    } else {
        units("~")
    };
    if let Some(at) = find(value, &separator) {
        let mut out = scalar(&value[..at])?;
        out.extend_from_slice(&separator);
        out.extend(scalar(&value[at + separator.len()..])?);
        out.extend_from_slice(ending);
        return Ok(out);
    }
    let mut out = scalar(value)?;
    out.extend_from_slice(ending);
    Ok(out)
}

/// `[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?`
fn plain_number(text: &[u16]) -> bool {
    let digit = |u: &u16| (0x30..=0x39).contains(u);
    let mut i = usize::from(matches!(text.first(), Some(&0x2B | &0x2D)));
    let integer = text[i..].iter().take_while(|u| digit(u)).count();
    i += integer;
    let mut fraction = 0;
    if text.get(i) == Some(&0x2E) {
        i += 1;
        fraction = text[i..].iter().take_while(|u| digit(u)).count();
        i += fraction;
    }
    if integer == 0 && fraction == 0 {
        return false;
    }
    if matches!(text.get(i), Some(&0x65 | &0x45)) {
        i += 1;
        if matches!(text.get(i), Some(&0x2B | &0x2D)) {
            i += 1;
        }
        let exponent = text[i..].iter().take_while(|u| digit(u)).count();
        if exponent == 0 {
            return false;
        }
        i += exponent;
    }
    i == text.len()
}

fn scalar(value: &[u16]) -> Result<Vec<u16>, JavaError> {
    let literal = java::trim(value);
    if plain_number(literal) {
        return Ok(literal.to_vec());
    }
    Ok(units(&numeric_fields::evaluate(literal)?))
}
