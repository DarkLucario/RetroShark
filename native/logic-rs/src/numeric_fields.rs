//! Port of `NumericFields.java`: numeric expressions typed into value fields, the smallest
//! fitting kind, type suffixes, edit ranges and the value an edit writes.

use crate::decimal::Decimal;
use crate::java::{self, JavaError, java_is_digit, java_is_whitespace};
use crate::live_value;
use num_bigint::BigInt;

const TYPES: [&str; 13] = [
    "Auto",
    "Byte",
    "Word",
    "Dword",
    "Qword",
    "Float",
    "Double",
    "Xor",
    "Bytes (AoB)",
    "Text (UTF-8)",
    "Text (UTF-16)",
    "Pointer (32-bit)",
    "Pointer (64-bit)",
];

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn ascii_hex(unit: u16) -> bool {
    char::from_u32(u32::from(unit)).is_some_and(|c| c.is_ascii_hexdigit())
}

/// Matches `(?i)[+-]?0x[0-9a-f]+` and returns the digits.
pub(crate) fn hex_literal(text: &[u16]) -> Option<(bool, &[u16])> {
    let (negative, rest) = match text.first() {
        Some(&u) if u == u16::from(b'-') => (true, &text[1..]),
        Some(&u) if u == u16::from(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let digits = rest.strip_prefix(&[u16::from(b'0')])?;
    let digits = digits
        .strip_prefix(&[u16::from(b'x')])
        .or_else(|| digits.strip_prefix(&[u16::from(b'X')]))?;
    (!digits.is_empty() && digits.iter().all(|&u| ascii_hex(u))).then_some((negative, digits))
}

fn hex_value(digits: &[u16]) -> BigInt {
    let text = String::from_utf16_lossy(digits);
    BigInt::parse_bytes(text.as_bytes(), 16).unwrap_or_default()
}

/// `NumericFields.evaluate(text)`.
pub fn evaluate(text: &[u16]) -> Result<String, JavaError> {
    let value_text = java::trim(text);
    // (?i)[0-9a-f]{1,16}[hr]: hexadecimal, or byte-reversed hexadecimal.
    if let Some((&last, digits)) = value_text.split_last() {
        let suffix = matches!(last, 0x68 | 0x48 | 0x72 | 0x52);
        if suffix && (1..=16).contains(&digits.len()) && digits.iter().all(|&u| ascii_hex(u)) {
            let mut digits: Vec<u16> = digits.to_vec();
            if last == 0x72 || last == 0x52 {
                if !digits.len().is_multiple_of(2) {
                    digits.insert(0, u16::from(b'0'));
                }
                digits = digits.chunks(2).rev().flatten().copied().collect();
            }
            return Ok(hex_value(&digits).to_string());
        }
    }
    if let Some((negative, digits)) = hex_literal(value_text) {
        let value = hex_value(digits);
        return Ok(if negative { -value } else { value }.to_string());
    }
    // replaceFirst("^=\\s*", ""): \s is ASCII whitespace here.
    let mut expression = value_text;
    if expression.first() == Some(&u16::from(b'=')) {
        let rest = &expression[1..];
        let skip = rest
            .iter()
            .take_while(|&&u| matches!(u, 0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D))
            .count();
        expression = &rest[skip..];
    }
    let mut parser = Parser::new(expression)?;
    let value = parser.expression()?;
    parser.space();
    if parser.at != parser.text.len() {
        return Err(JavaError::illegal_argument("Invalid expression."));
    }
    Ok(value.strip_trailing_zeros().to_plain_string())
}

/// The recursive-descent parser inside `NumericFields`.
struct Parser<'a> {
    text: &'a [u16],
    at: usize,
    depth: u32,
}

impl<'a> Parser<'a> {
    fn new(text: &'a [u16]) -> Result<Self, JavaError> {
        if text.len() > 256 {
            return Err(JavaError::illegal_argument("Expression is too long."));
        }
        Ok(Self {
            text,
            at: 0,
            depth: 0,
        })
    }

    fn space(&mut self) {
        while self.at < self.text.len() && java_is_whitespace(self.text[self.at]) {
            self.at += 1;
        }
    }

    fn take(&mut self, c: u8) -> bool {
        self.space();
        if self.text.get(self.at) == Some(&u16::from(c)) {
            self.at += 1;
            return true;
        }
        false
    }

    fn expression(&mut self) -> Result<Decimal, JavaError> {
        let mut value = self.term()?;
        loop {
            if self.take(b'+') {
                value = value.add(&self.term()?);
            } else if self.take(b'-') {
                value = value.subtract(&self.term()?);
            } else {
                return Ok(value);
            }
        }
    }

    fn term(&mut self) -> Result<Decimal, JavaError> {
        let mut value = self.factor()?;
        loop {
            if self.take(b'*') {
                value = value.multiply(&self.factor()?);
            } else if self.take(b'/') {
                value = value.divide_decimal128(&self.factor()?)?;
            } else {
                return Ok(value);
            }
        }
    }

    fn factor(&mut self) -> Result<Decimal, JavaError> {
        self.depth += 1;
        if self.depth > 24 {
            return Err(JavaError::illegal_argument(
                "Expression nesting is too deep.",
            ));
        }
        let result = self.factor_body();
        self.depth -= 1;
        result
    }

    fn factor_body(&mut self) -> Result<Decimal, JavaError> {
        if self.take(b'+') {
            return self.factor();
        }
        if self.take(b'-') {
            return Ok(self.factor()?.negate());
        }
        if self.take(b'(') {
            let value = self.expression()?;
            if !self.take(b')') {
                return Err(JavaError::illegal_argument("Missing closing parenthesis."));
            }
            return Ok(value);
        }
        self.space();
        let start = self.at;
        let text = self.text;
        while self.at < text.len()
            && (java_is_digit(text[self.at]) || text[self.at] == u16::from(b'.'))
        {
            self.at += 1;
        }
        if self.at < text.len()
            && (text[self.at] == u16::from(b'e') || text[self.at] == u16::from(b'E'))
        {
            self.at += 1;
            if self.at < text.len()
                && (text[self.at] == u16::from(b'+') || text[self.at] == u16::from(b'-'))
            {
                self.at += 1;
            }
            while self.at < text.len() && java_is_digit(text[self.at]) {
                self.at += 1;
            }
        }
        if start == self.at {
            return Err(JavaError::illegal_argument("Enter a number."));
        }
        let value = Decimal::parse(&text[start..self.at])?;
        if value.scale.abs() > 400 {
            return Err(JavaError::illegal_argument("Value is out of range."));
        }
        Ok(value)
    }
}

/// `NumericFields.fittingKind(text)`; `None` is a `null` text.
pub fn fitting_kind(text: Option<&[u16]>) -> i32 {
    let trimmed = java::trim(text.unwrap_or(&[]));
    let v: String = String::from_utf16_lossy(trimmed).replace(',', "");
    let bytes = v.as_bytes();
    let unsigned = bytes.strip_prefix(b"-").unwrap_or(bytes);
    // -?[0-9]{1,20}
    if (1..=20).contains(&unsigned.len()) && unsigned.iter().all(u8::is_ascii_digit) {
        let n: BigInt = v.parse().unwrap_or_default();
        let limits: [(i64, i64); 3] = [
            (-128, 255),
            (-32768, 65535),
            (-2_147_483_648, 4_294_967_295),
        ];
        for (kind, (low, high)) in limits.iter().enumerate() {
            if n >= BigInt::from(*low) && n <= BigInt::from(*high) {
                return kind as i32;
            }
        }
        return if n >= BigInt::from(i64::MIN) && n <= BigInt::from(u64::MAX) {
            3
        } else {
            -1
        };
    }
    // -?([0-9]+[.][0-9]*|[.][0-9]+)([eE][-+]?[0-9]+)?
    if decimal_literal(unsigned) {
        let Ok(d) = v.parse::<f64>() else {
            return -1;
        };
        if d.is_infinite() {
            return -1;
        }
        let mantissa = v.split(['e', 'E']).next().unwrap_or("");
        let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
        let digits = digits.trim_start_matches('0').trim_end_matches('0');
        return if digits.len() <= 7 && d.abs() <= f64::from(f32::MAX) {
            4
        } else {
            5
        };
    }
    -1
}

/// `([0-9]+[.][0-9]*|[.][0-9]+)([eE][-+]?[0-9]+)?` on ASCII bytes.
fn decimal_literal(text: &[u8]) -> bool {
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let integer = digits(text);
    let mut i = integer;
    if text.get(i) != Some(&b'.') {
        return false;
    }
    i += 1;
    let fraction = digits(&text[i..]);
    if integer == 0 && fraction == 0 {
        return false;
    }
    i += fraction;
    if i == text.len() {
        return true;
    }
    if !matches!(text[i], b'e' | b'E') {
        return false;
    }
    i += 1;
    if matches!(text.get(i), Some(b'+' | b'-')) {
        i += 1;
    }
    let exponent = digits(&text[i..]);
    exponent > 0 && i + exponent == text.len()
}

/// `NumericFields.typeSuffix(text)`.
pub fn type_suffix(text: &[u16]) -> i32 {
    let s = java::trim(text);
    if s.len() < 2 {
        return -1;
    }
    match s[s.len() - 1] {
        0x41 | 0x61 => 0,
        0x42 | 0x62 => 1,
        0x57 | 0x77 => 2,
        0x44 | 0x64 => 3,
        0x51 | 0x71 => 4,
        0x46 | 0x66 => 5,
        0x45 | 0x65 => 6,
        0x58 | 0x78 => 7,
        _ => -1,
    }
}

/// `NumericFields.editRange(kind)`.
pub fn edit_range(kind: i32) -> Result<&'static str, JavaError> {
    Ok(match kind {
        0 => "-128 to 255",
        1 => "-32768 to 65535",
        2 | 6 => "-2147483648 to 4294967295",
        3 => "-9223372036854775808 to 18446744073709551615",
        4 => "finite 32-bit float",
        5 => "finite 64-bit float",
        _ => return Err(JavaError::illegal_argument("Invalid type.")),
    })
}

/// `NumericFields.edited(...)`: the bytes an edit writes. `key` `None` is a `null` key.
#[expect(clippy::too_many_arguments, reason = "mirrors the Java signature")]
pub fn edited(
    input: &[u16],
    add: bool,
    before: Option<&[u8]>,
    kind: i32,
    address: u64,
    signed: bool,
    byte_order: i32,
    key: Option<&[u16]>,
) -> Result<Vec<u8>, JavaError> {
    let mut input = input;
    let suffix = type_suffix(input);
    if suffix >= 0 {
        if suffix != kind.wrapping_add(1) {
            return Err(JavaError::illegal_argument(
                "Type suffix does not match this value.",
            ));
        }
        let trimmed = java::trim(input);
        input = &trimmed[..trimmed.len() - 1];
    }
    let mut value = Decimal::parse(&units(&evaluate(input)?))?;
    if add {
        let shown = live_value::display_keyed(
            before.ok_or_else(JavaError::null_pointer)?,
            kind,
            address,
            signed,
            byte_order,
            key,
        )?;
        value = value.add(&Decimal::parse(&units(&shown))?);
    }
    let text = if kind == 4 || kind == 5 {
        value.to_plain_string()
    } else {
        value.to_big_integer_exact_string()?
    };
    live_value::encode_keyed(&units(&text), kind, address, byte_order, key).map_err(|error| {
        if !error.is_illegal_argument() {
            return error;
        }
        // TYPES[kind+1] and editRange(kind) as Java builds the message.
        let name = usize::try_from(kind.wrapping_add(1))
            .ok()
            .and_then(|i| TYPES.get(i));
        match (name, edit_range(kind)) {
            (Some(name), Ok(range)) => JavaError::illegal_argument(&format!(
                "{name} accepts {range}; this value does not fit."
            )),
            (None, _) => JavaError::index_out_of_bounds(i64::from(kind) + 1, TYPES.len()),
            (_, Err(range_error)) => range_error,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(text: &str) -> Result<String, String> {
        evaluate(&units(text)).map_err(|e| e.to_string())
    }

    #[test]
    fn expressions() {
        assert_eq!(eval("1+2*3"), Ok("7".into()));
        assert_eq!(eval("ffh"), Ok("255".into()));
        assert_eq!(eval("1234r"), Ok("13330".into()));
        assert_eq!(eval("-0x10"), Ok("-16".into()));
        assert_eq!(eval("= 5"), Ok("5".into()));
        assert_eq!(
            eval("1/0"),
            Err("ArithmeticException: Division by zero".into())
        );
        assert_eq!(
            eval("abc"),
            Err("IllegalArgumentException: Enter a number.".into())
        );
        assert_eq!(
            eval("1)"),
            Err("IllegalArgumentException: Invalid expression.".into())
        );
    }

    #[test]
    fn kinds_and_suffixes() {
        assert_eq!(fitting_kind(Some(&units("255"))), 0);
        assert_eq!(fitting_kind(Some(&units("1.5"))), 4);
        assert_eq!(fitting_kind(Some(&units("1.2345678"))), 5);
        assert_eq!(fitting_kind(None), -1);
        assert_eq!(type_suffix(&units("1q")), 4);
        assert_eq!(
            edit_range(7).unwrap_err().to_string(),
            "IllegalArgumentException: Invalid type."
        );
    }
}
