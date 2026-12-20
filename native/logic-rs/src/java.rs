//! Java library behavior that ported classes rely on: exceptions, `new BigInteger(String)`,
//! `Float.parseFloat` / `Double.parseDouble` and `Float.toString` / `Double.toString`.
//! Messages and edge cases follow Android 13 as recorded on the Thor: mostly OpenJDK's code, with
//! the differences noted where they apply (`parseUnsignedLong`, UTF-16 decoding, `BigDecimal`).

use num_bigint::{BigInt, Sign};
use num_integer::Integer;
use std::fmt;

/// An exception the Java version throws: its simple class name and its message (`None` for a
/// `null` message). The message is UTF-16 so a lone surrogate survives the trip back to Java.
/// `android_message` is set where Android's runtime words the message differently from desktop
/// Java (bounds errors); `logic_jni` throws that one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaError {
    pub class: &'static str,
    pub message: Option<Vec<u16>>,
    pub android_message: Option<Vec<u16>>,
}

impl JavaError {
    pub fn new(class: &'static str, message: &str) -> Self {
        Self::with_units(class, Some(message.encode_utf16().collect()))
    }
    pub fn with_units(class: &'static str, message: Option<Vec<u16>>) -> Self {
        Self {
            class,
            message,
            android_message: None,
        }
    }
    /// An exception with a `null` message.
    pub fn null_message(class: &'static str) -> Self {
        Self::with_units(class, None)
    }
    pub fn number_format(message: &str) -> Self {
        Self::new("NumberFormatException", message)
    }
    /// `new NumberFormatException()`: a `null` message.
    pub fn number_format_null() -> Self {
        Self::null_message("NumberFormatException")
    }
    /// A `NullPointerException` (Android's own message is not reproduced).
    pub fn null_pointer() -> Self {
        Self::null_message("NullPointerException")
    }
    pub fn illegal_argument(message: &str) -> Self {
        Self::new("IllegalArgumentException", message)
    }
    pub fn arithmetic(message: &str) -> Self {
        Self::new("ArithmeticException", message)
    }
    /// `NumberFormatException.forInputString`: Android never adds the radix.
    pub fn for_input_string(input: &[u16]) -> Self {
        let mut message: Vec<u16> = "For input string: \"".encode_utf16().collect();
        message.extend_from_slice(input);
        message.push(u16::from(b'"'));
        Self::with_units("NumberFormatException", Some(message))
    }
    /// The runtime's message for a bad array index: desktop Java's wording for the recorded
    /// comparison, Android's for the app.
    pub fn index_out_of_bounds(index: i64, length: usize) -> Self {
        let mut error = Self::new(
            "ArrayIndexOutOfBoundsException",
            &format!("Index {index} out of bounds for length {length}"),
        );
        error.android_message = Some(
            format!("length={length}; index={index}")
                .encode_utf16()
                .collect(),
        );
        error
    }
    /// Whether Java's `catch (IllegalArgumentException e)` would catch this.
    pub fn is_illegal_argument(&self) -> bool {
        matches!(
            self.class,
            "IllegalArgumentException" | "NumberFormatException"
        )
    }
    /// The message `logic_jni` throws on Android.
    pub fn message_for_android(&self) -> Option<&[u16]> {
        self.android_message.as_deref().or(self.message.as_deref())
    }
    /// Fully qualified JNI class name, for `ThrowNew`.
    pub fn jni_class(&self) -> &'static str {
        match self.class {
            "NumberFormatException" => "java/lang/NumberFormatException",
            "ArrayIndexOutOfBoundsException" => "java/lang/ArrayIndexOutOfBoundsException",
            "IllegalArgumentException" => "java/lang/IllegalArgumentException",
            "ArithmeticException" => "java/lang/ArithmeticException",
            "IndexOutOfBoundsException" => "java/lang/IndexOutOfBoundsException",
            "NegativeArraySizeException" => "java/lang/NegativeArraySizeException",
            "NullPointerException" => "java/lang/NullPointerException",
            "OutOfMemoryError" => "java/lang/OutOfMemoryError",
            _ => "java/lang/RuntimeException",
        }
    }
}

impl fmt::Display for JavaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(message) => write!(f, "{}: {}", self.class, String::from_utf16_lossy(message)),
            None => f.write_str(self.class),
        }
    }
}

/// How Java spells an infinite value, in `Float.parseFloat` and `Float.toString`.
const INFINITY_TEXT: &str = "Infinity"; // recorded-literal: Java's spelling of infinity (FloatingDecimal)

/// The zero of every block of Unicode decimal digits in the BMP that Java 21's
/// `Character.digit(char, 10)` accepts (generated from the JDK).
#[rustfmt::skip]
const DIGIT_ZEROS: [char; 37] = [
    '0', '\u{660}', '\u{6F0}', '\u{7C0}', '\u{966}', '\u{9E6}', '\u{A66}', '\u{AE6}', '\u{B66}', '\u{BE6}',
    '\u{C66}', '\u{CE6}', '\u{D66}', '\u{DE6}', '\u{E50}', '\u{ED0}', '\u{F20}', '\u{1040}', '\u{1090}', '\u{17E0}',
    '\u{1810}', '\u{1946}', '\u{19D0}', '\u{1A80}', '\u{1A90}', '\u{1B50}', '\u{1BB0}', '\u{1C40}', '\u{1C50}', '\u{A620}',
    '\u{A8D0}', '\u{A900}', '\u{A9D0}', '\u{A9F0}', '\u{AA50}', '\u{ABF0}', '\u{FF10}',
];

/// `Character.digit(unit, 10)`, or `None` for -1.
pub fn java_digit(unit: u16) -> Option<u32> {
    let unit = u32::from(unit);
    let index = DIGIT_ZEROS.partition_point(|&zero| zero as u32 <= unit);
    let zero = *DIGIT_ZEROS.get(index.checked_sub(1)?)? as u32;
    let value = unit - zero;
    (value < 10).then_some(value)
}

/// A parsed `java.math.BigInteger`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaBigInteger {
    pub value: BigInt,
}

impl JavaBigInteger {
    /// `signum() < 0`.
    pub fn is_negative(&self) -> bool {
        self.value.sign() == Sign::Minus
    }
    /// `bitLength() > 64` for a value that is not negative.
    pub fn exceeds_u64(&self) -> bool {
        self.value > BigInt::from(u64::MAX)
    }
    /// `longValue()`: the low 64 bits of the two's complement.
    pub fn long_value(&self) -> u64 {
        low_bits(&self.value)
    }
    /// `-2^(bits-1) <= value < 2^bits`, for bits in 1..=64.
    pub fn fits_signed_or_unsigned(&self, bits: u32) -> bool {
        self.value >= -(BigInt::from(1u8) << (bits - 1)) && self.value < (BigInt::from(1u8) << bits)
    }
}

/// The low 64 bits of a value's two's complement (`BigInteger.longValue()`).
pub fn low_bits(value: &BigInt) -> u64 {
    let bytes = value.to_signed_bytes_le();
    let fill = if value.sign() == Sign::Minus { 0xFF } else { 0 };
    let mut low = [fill; 8];
    for (slot, byte) in low.iter_mut().zip(bytes) {
        *slot = byte;
    }
    u64::from_le_bytes(low)
}

/// `new BigInteger(text)` (radix 10), with OpenJDK's messages.
pub fn parse_big_integer(text: &[u16]) -> Result<JavaBigInteger, JavaError> {
    const MINUS: u16 = b'-' as u16;
    const PLUS: u16 = b'+' as u16;
    let len = text.len();
    if len == 0 {
        return Err(JavaError::number_format("Zero length BigInteger"));
    }
    let minus = text.iter().rposition(|&u| u == MINUS);
    let plus = text.iter().rposition(|&u| u == PLUS);
    let mut negative = false;
    let mut cursor = 0;
    if let Some(index) = minus {
        if index != 0 || plus.is_some() {
            return Err(JavaError::number_format("Illegal embedded sign character"));
        }
        negative = true;
        cursor = 1;
    } else if let Some(index) = plus {
        if index != 0 {
            return Err(JavaError::number_format("Illegal embedded sign character"));
        }
        cursor = 1;
    }
    if cursor == len {
        return Err(JavaError::number_format("Zero length BigInteger"));
    }
    while cursor < len && java_digit(text[cursor]) == Some(0) {
        cursor += 1;
    }
    // Digit groups of nine, the first one shorter, each read by Integer.parseInt.
    let digits = len - cursor;
    let first = match digits % 9 {
        0 => 9,
        n => n,
    };
    let mut end = cursor + first;
    let mut magnitude = BigInt::default();
    while cursor < len {
        let group = &text[cursor..end];
        let mut group_value: u32 = 0;
        for &unit in group {
            let digit = java_digit(unit).ok_or_else(|| JavaError::for_input_string(group))?;
            group_value = group_value * 10 + digit;
        }
        magnitude = magnitude * 1_000_000_000u32 + group_value;
        cursor = end;
        end = (end + 9).min(len);
    }
    Ok(JavaBigInteger {
        value: if negative { -magnitude } else { magnitude },
    })
}

/// `Character.digit(unit, 16)`: decimal digits of any script, plus Latin and full-width letters.
pub fn java_hex_digit(unit: u16) -> Option<u32> {
    if let Some(value) = java_digit(unit) {
        return Some(value);
    }
    let letter = match unit {
        0x41..=0x46 => unit - 0x41,
        0x61..=0x66 => unit - 0x61,
        0xFF21..=0xFF26 => unit - 0xFF21,
        0xFF41..=0xFF46 => unit - 0xFF41,
        _ => return None,
    };
    Some(10 + u32::from(letter))
}

/// `Character.isWhitespace(unit)`.
pub fn java_is_whitespace(unit: u16) -> bool {
    matches!(unit, 0x09..=0x0D | 0x1C..=0x20 | 0x1680 | 0x2000..=0x2006 | 0x2008..=0x200A | 0x2028 | 0x2029 | 0x205F | 0x3000)
}

/// `Character.isDigit(unit)`.
pub fn java_is_digit(unit: u16) -> bool {
    java_digit(unit).is_some()
}

/// `String.getBytes(UTF_8)`: an unpaired surrogate becomes `?`.
pub fn utf8_bytes(text: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for decoded in char::decode_utf16(text.iter().copied()) {
        match decoded {
            Ok(c) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            Err(_) => out.push(b'?'),
        }
    }
    out
}

/// `String.getBytes(UTF_16LE)`: an unpaired surrogate becomes U+FFFD.
pub fn utf16le_bytes(text: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for decoded in char::decode_utf16(text.iter().copied()) {
        let mut units = [0u16; 2];
        let units: &[u16] = match decoded {
            Ok(c) => c.encode_utf16(&mut units),
            Err(_) => &[0xFFFD],
        };
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

/// `new String(bytes, UTF_16LE/UTF_16BE)` as Android reads it (recorded on the Thor): each
/// unpaired surrogate becomes U+FFFD on its own, the unit after it is kept, U+FFFE stays, and an
/// odd last byte becomes U+FFFD.
pub fn decode_utf16_bytes(bytes: &[u8], big_endian: bool) -> Vec<u16> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    let units = pairs.iter().map(|&pair| {
        if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    });
    let mut out: Vec<u16> = char::decode_utf16(units)
        .flat_map(|c| {
            let mut buffer = [0u16; 2];
            c.unwrap_or(char::REPLACEMENT_CHARACTER)
                .encode_utf16(&mut buffer)
                .to_vec()
        })
        .collect();
    if !rest.is_empty() {
        out.push(0xFFFD);
    }
    out
}

/// Java's `String.trim()`.
pub fn trim(text: &[u16]) -> &[u16] {
    java_trim(text)
}

/// Java `String.equalsIgnoreCase` against an ASCII word, including the non-ASCII letters whose
/// case mapping lands on ASCII (dotted and dotless i, long s, Kelvin sign).
pub fn equals_ignore_case_ascii(text: &[u16], word: &str) -> bool {
    let fold = |unit: u16| -> u16 {
        match unit {
            0x41..=0x5A => unit + 0x20,
            0x130 | 0x131 => u16::from(b'i'),
            0x17F => u16::from(b's'),
            0x212A => u16::from(b'k'),
            _ => unit,
        }
    };
    text.len() == word.len()
        && text
            .iter()
            .zip(word.bytes())
            .all(|(&a, b)| fold(a) == fold(u16::from(b)))
}

/// `Integer.parseInt(text)` (radix 10), with OpenJDK's messages.
pub fn parse_int(text: &[u16]) -> Result<i32, JavaError> {
    parse_signed(text, 10, i64::from(i32::MIN), i64::from(i32::MAX)).map(|v| v as i32)
}

/// `Long.parseLong(text, radix)`, with OpenJDK's messages.
pub fn parse_long(text: &[u16], radix: u32) -> Result<i64, JavaError> {
    parse_signed(text, radix, i64::MIN, i64::MAX)
}

fn radix_digit(unit: u16, radix: u32) -> Option<u32> {
    if radix == 16 {
        java_hex_digit(unit)
    } else {
        java_digit(unit)
    }
    .filter(|&d| d < radix)
}

fn parse_signed(text: &[u16], radix: u32, min: i64, max: i64) -> Result<i64, JavaError> {
    let bad = || JavaError::for_input_string(text);
    let Some(&first) = text.first() else {
        return Err(bad());
    };
    let mut i = 0;
    let mut negative = false;
    if first < u16::from(b'0') {
        if first == u16::from(b'-') {
            negative = true;
        } else if first != u16::from(b'+') {
            return Err(bad());
        }
        if text.len() == 1 {
            return Err(bad());
        }
        i = 1;
    }
    let mut value: i128 = 0;
    for &unit in &text[i..] {
        let digit = radix_digit(unit, radix).ok_or_else(bad)?;
        value = value * i128::from(radix) + i128::from(digit);
        if value > i128::from(max) + 1 {
            return Err(bad());
        }
    }
    let value = if negative { -value } else { value };
    if value < i128::from(min) || value > i128::from(max) {
        return Err(bad());
    }
    Ok(value as i64)
}

/// `Long.parseUnsignedLong(text, 16)` as Android has it (recorded on the Thor): the overflow check
/// of current Java, but the first digits are read by `parseLong(s.substring(0, len - 1))`, so its
/// errors quote that shorter text.
pub fn parse_unsigned_long_hex(text: &[u16]) -> Result<u64, JavaError> {
    let shown = String::from_utf16_lossy(text);
    let Some((&last, head)) = text.split_last() else {
        return Err(JavaError::for_input_string(text));
    };
    if text[0] == u16::from(b'-') {
        return Err(JavaError::number_format(&format!(
            "Illegal leading minus sign on unsigned string {shown}."
        )));
    }
    if text.len() <= 12 {
        return parse_long(text, 16).map(|v| v as u64);
    }
    let first = parse_long(head, 16)?;
    let second = java_hex_digit(last)
        .ok_or_else(|| JavaError::number_format(&format!("Bad digit at end of {shown}")))?;
    let result = first.wrapping_mul(16).wrapping_add(i64::from(second));
    let guard = 16 * ((first as u64) >> 57) as i32;
    if guard >= 128 || (result >= 0 && guard >= 128 - 36) {
        return Err(JavaError::number_format(&format!(
            "String value {shown} exceeds range of unsigned long."
        )));
    }
    Ok(result as u64)
}

/// Strips the characters `String.trim()` strips (every unit up to U+0020).
fn java_trim(text: &[u16]) -> &[u16] {
    let start = text.iter().position(|&u| u > 0x20).unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|&u| u > 0x20)
        .map_or(start, |i| i + 1);
    &text[start..end]
}

/// IEEE formats `Float` and `Double` use.
#[derive(Clone, Copy)]
struct Format {
    precision: u32,
    min_exponent: i64,
    max_exponent: i64,
    single: bool,
}

const FLOAT: Format = Format {
    precision: 24,
    min_exponent: -126,
    max_exponent: 127,
    single: true,
};
const DOUBLE: Format = Format {
    precision: 53,
    min_exponent: -1022,
    max_exponent: 1023,
    single: false,
};

/// `Float.floatToRawIntBits(Float.parseFloat(text))`, widened.
pub fn parse_float_bits(text: &[u16]) -> Result<u64, JavaError> {
    parse_floating(text, FLOAT)
}

/// `Double.doubleToRawLongBits(Double.parseDouble(text))`.
pub fn parse_double_bits(text: &[u16]) -> Result<u64, JavaError> {
    parse_floating(text, DOUBLE)
}

/// Whether bits from `parse_*_bits` are a finite value.
pub fn is_finite_bits(bits: u64, single: bool) -> bool {
    if single {
        f32::from_bits(bits as u32).is_finite()
    } else {
        f64::from_bits(bits).is_finite()
    }
}

fn signed_zero(negative: bool, format: Format) -> u64 {
    if !negative {
        0
    } else if format.single {
        u64::from((-0.0f32).to_bits())
    } else {
        (-0.0f64).to_bits()
    }
}

fn infinity(negative: bool, format: Format) -> u64 {
    match (format.single, negative) {
        (true, false) => u64::from(f32::INFINITY.to_bits()),
        (true, true) => u64::from(f32::NEG_INFINITY.to_bits()),
        (false, false) => f64::INFINITY.to_bits(),
        (false, true) => f64::NEG_INFINITY.to_bits(),
    }
}

/// OpenJDK `FloatingDecimal.readJavaFormatString`, then correct rounding.
fn parse_floating(original: &[u16], format: Format) -> Result<u64, JavaError> {
    let text = java_trim(original);
    if text.is_empty() {
        return Err(JavaError::number_format("empty String"));
    }
    let bad = || JavaError::for_input_string(text);
    let at = |i: usize| text.get(i).copied().ok_or_else(bad);
    let ascii = |c: u8| u16::from(c);
    let len = text.len();
    let mut i = 0;
    let mut negative = false;
    if text[0] == ascii(b'-') || text[0] == ascii(b'+') {
        negative = text[0] == ascii(b'-');
        i = 1;
    }
    let first = at(i)?;
    if first == ascii(b'N') {
        return if text[i..] == *"NaN".encode_utf16().collect::<Vec<_>>() {
            Ok(if format.single {
                u64::from(f32::NAN.to_bits())
            } else {
                f64::NAN.to_bits()
            })
        } else {
            Err(bad())
        };
    }
    if first == ascii(b'I') {
        return if text[i..] == *INFINITY_TEXT.encode_utf16().collect::<Vec<_>>() {
            Ok(infinity(negative, format))
        } else {
            Err(bad())
        };
    }
    if first == ascii(b'0')
        && len > i + 1
        && (text[i + 1] == ascii(b'x') || text[i + 1] == ascii(b'X'))
    {
        return parse_hex(text, format);
    }
    // Mantissa: digits with at most one point.
    let mantissa_start = i;
    let mut point_seen = false;
    let mut digit_count = 0usize;
    while i < len {
        let c = text[i];
        if c == ascii(b'.') {
            if point_seen {
                return Err(JavaError::number_format("multiple points"));
            }
            point_seen = true;
        } else if (ascii(b'0')..=ascii(b'9')).contains(&c) {
            digit_count += 1;
        } else {
            break;
        }
        i += 1;
    }
    if digit_count == 0 {
        return Err(bad());
    }
    let mantissa_end = i;
    let mut exponent: i64 = 0;
    if i < len && (text[i] == ascii(b'e') || text[i] == ascii(b'E')) {
        i += 1;
        let mut exponent_negative = false;
        let sign = at(i)?;
        if sign == ascii(b'-') || sign == ascii(b'+') {
            exponent_negative = sign == ascii(b'-');
            i += 1;
        }
        let exponent_start = i;
        while i < len && (ascii(b'0')..=ascii(b'9')).contains(&text[i]) {
            // Saturates far past any finite result, as Java's own limit does.
            exponent = (exponent * 10 + i64::from(text[i] - ascii(b'0'))).min(1_000_000_000_000);
            i += 1;
        }
        if i == exponent_start {
            return Err(bad());
        }
        if exponent_negative {
            exponent = -exponent;
        }
    }
    if i < len {
        let suffix = text[i];
        let allowed = b"fFdD".iter().any(|&c| ascii(c) == suffix);
        if i != len - 1 || !allowed {
            return Err(bad());
        }
    }
    // Everything checked is ASCII, so Rust's correctly rounded parser can finish the job.
    let mantissa = String::from_utf16_lossy(&text[mantissa_start..mantissa_end]);
    let clean = format!("{}{mantissa}e{exponent}", if negative { "-" } else { "" });
    let parsed = if format.single {
        clean.parse::<f32>().map(|v| u64::from(v.to_bits()))
    } else {
        clean.parse::<f64>().map(f64::to_bits)
    };
    parsed.map_err(|_| bad())
}

/// OpenJDK `FloatingDecimal.parseHexString`: the pattern
/// `([-+])?0[xX](((\p{XDigit}+)\.?)|((\p{XDigit}*)\.(\p{XDigit}+)))[pP]([-+])?(\p{Digit}+)[fFdD]?`.
fn parse_hex(text: &[u16], format: Format) -> Result<u64, JavaError> {
    let bad = || JavaError::for_input_string(text);
    let hex = |u: u16| char::from_u32(u32::from(u)).and_then(|c| c.to_digit(16));
    let mut i = 0;
    let mut negative = false;
    if text.first() == Some(&u16::from(b'-')) || text.first() == Some(&u16::from(b'+')) {
        negative = text[0] == u16::from(b'-');
        i = 1;
    }
    i += 2; // "0x", checked by the caller
    let mut digits: Vec<u32> = Vec::new();
    let mut fraction_digits: i64 = 0;
    let mut point_seen = false;
    while let Some(&u) = text.get(i) {
        if u == u16::from(b'.') && !point_seen {
            point_seen = true;
        } else if let Some(d) = hex(u) {
            digits.push(d);
            if point_seen {
                fraction_digits += 1;
            }
        } else {
            break;
        }
        i += 1;
    }
    if digits.is_empty()
        || !matches!(text.get(i), Some(&u) if u == u16::from(b'p') || u == u16::from(b'P'))
    {
        return Err(bad());
    }
    i += 1;
    let mut exponent_negative = false;
    if let Some(&u) = text.get(i)
        && (u == u16::from(b'-') || u == u16::from(b'+'))
    {
        exponent_negative = u == u16::from(b'-');
        i += 1;
    }
    let exponent_start = i;
    let mut exponent: i64 = 0;
    while let Some(&u) = text.get(i) {
        if !(u16::from(b'0')..=u16::from(b'9')).contains(&u) {
            break;
        }
        exponent = (exponent * 10 + i64::from(u - u16::from(b'0'))).min(1_000_000_000_000);
        i += 1;
    }
    if i == exponent_start {
        return Err(bad());
    }
    if let Some(&u) = text.get(i) {
        let allowed = b"fFdD".iter().any(|&c| u16::from(c) == u);
        if !allowed || i + 1 != text.len() {
            return Err(bad());
        }
    }
    if exponent_negative {
        exponent = -exponent;
    }
    // Up to 30 significant hex digits exactly, the rest folded into a sticky bit.
    let significant: Vec<u32> = digits.iter().copied().skip_while(|&d| d == 0).collect();
    let kept = significant.len().min(30);
    let mut mantissa: u128 = 0;
    for &d in &significant[..kept] {
        mantissa = (mantissa << 4) | u128::from(d);
    }
    let sticky = significant[kept..].iter().any(|&d| d != 0);
    let dropped = (significant.len() - kept) as i64;
    let binary_exponent = exponent - 4 * fraction_digits + 4 * dropped;
    Ok(round_binary(
        negative,
        mantissa,
        sticky,
        binary_exponent,
        format,
    ))
}

/// Correctly rounds `mantissa * 2^exponent` (plus a sticky fraction below the mantissa's last
/// bit) to `format`, half to even, and returns its bits.
fn round_binary(
    negative: bool,
    mantissa: u128,
    sticky: bool,
    exponent: i64,
    format: Format,
) -> u64 {
    if mantissa == 0 {
        return signed_zero(negative, format);
    }
    let length = i64::from(128 - mantissa.leading_zeros());
    let top = exponent + length - 1;
    if top > format.max_exponent {
        return infinity(negative, format);
    }
    let precision = i64::from(format.precision);
    let keep = if top >= format.min_exponent {
        precision
    } else {
        precision - (format.min_exponent - top)
    };
    let shift = length - keep;
    let (mut kept, low_exponent) = if shift <= 0 {
        (mantissa << (-shift), exponent + shift)
    } else {
        let kept = if shift >= 128 { 0 } else { mantissa >> shift };
        let remainder = if shift >= 128 {
            mantissa
        } else {
            mantissa & ((1u128 << shift) - 1)
        };
        let round_up = if shift > 128 {
            false
        } else {
            let half = 1u128 << (shift - 1);
            remainder > half || (remainder == half && (sticky || kept & 1 == 1))
        };
        (kept + u128::from(round_up), exponent + shift)
    };
    if kept == 0 {
        return signed_zero(negative, format);
    }
    let bias = format.max_exponent;
    let fraction_bits = format.precision - 1;
    let kept_length = i64::from(128 - kept.leading_zeros());
    let kept_top = low_exponent + kept_length - 1;
    if kept_top > format.max_exponent {
        return infinity(negative, format);
    }
    let magnitude: u64 = if kept_top >= format.min_exponent {
        // Normal: line the leading bit up with the hidden bit.
        let aligned = if kept_length > precision {
            kept >> (kept_length - precision)
        } else {
            kept << (precision - kept_length)
        };
        let fraction = (aligned as u64) & ((1u64 << fraction_bits) - 1);
        (((kept_top + bias) as u64) << fraction_bits) | fraction
    } else {
        let subnormal_low = format.min_exponent - precision + 1;
        kept <<= low_exponent - subnormal_low;
        kept as u64
    };
    let sign_bit = if format.single {
        1u64 << 31
    } else {
        1u64 << 63
    };
    if negative {
        magnitude | sign_bit
    } else {
        magnitude
    }
}

/// `Float.toString(value)` as Android prints it: OpenJDK 8's `FloatingDecimal`, which sometimes
/// gives more digits than the shortest (`1.17549435E-38`); desktop Java 19+ prints differently.
pub fn float_to_string(value: f32) -> String {
    let bits = value.to_bits();
    let negative = bits >> 31 != 0;
    let mut fract = bits & 0x007F_FFFF;
    let mut bin_exp = ((bits >> 23) & 0xFF) as i32;
    if bin_exp == 0xFF {
        return special(fract == 0, negative);
    }
    let significant;
    if bin_exp == 0 {
        if fract == 0 {
            return zero(negative);
        }
        let leading = fract.leading_zeros() as i32;
        let shift = leading - (31 - 23);
        fract <<= shift;
        bin_exp = 1 - shift;
        significant = 32 - leading;
    } else {
        fract |= 1 << 23;
        significant = 24;
    }
    let (digits, exponent) = dtoa(bin_exp - 127, u64::from(fract) << (52 - 23), significant);
    layout(negative, &digits, exponent)
}

/// `Double.toString(value)` as Android prints it (OpenJDK 8's `FloatingDecimal`).
pub fn double_to_string(value: f64) -> String {
    let bits = value.to_bits();
    let negative = bits >> 63 != 0;
    let mut fract = bits & 0x000F_FFFF_FFFF_FFFF;
    let mut bin_exp = ((bits >> 52) & 0x7FF) as i32;
    if bin_exp == 0x7FF {
        return special(fract == 0, negative);
    }
    let significant;
    if bin_exp == 0 {
        if fract == 0 {
            return zero(negative);
        }
        let leading = fract.leading_zeros() as i32;
        let shift = leading - (63 - 52);
        fract <<= shift;
        bin_exp = 1 - shift;
        significant = 64 - leading;
    } else {
        fract |= 1 << 52;
        significant = 53;
    }
    let (digits, exponent) = dtoa(bin_exp - 1023, fract, significant);
    layout(negative, &digits, exponent)
}

fn special(infinite: bool, negative: bool) -> String {
    match (infinite, negative) {
        (false, _) => "NaN".into(),
        (true, true) => format!("-{INFINITY_TEXT}"),
        (true, false) => INFINITY_TEXT.into(),
    }
}

fn zero(negative: bool) -> String {
    if negative { "-0.0" } else { "0.0" }.into()
}

/// `BinaryToASCIIBuffer.N_5_BITS`: about ceil(log2(5^i)); Java uses `3 * i` past its end.
const N_5_BITS: [i32; 27] = [
    0, 3, 5, 7, 10, 12, 14, 17, 19, 21, 24, 26, 28, 31, 33, 35, 38, 40, 42, 45, 47, 49, 52, 54, 56,
    59, 61,
];

fn n_5_bits(i: i32) -> i32 {
    usize::try_from(i)
        .ok()
        .and_then(|i| N_5_BITS.get(i).copied())
        .unwrap_or(i.wrapping_mul(3))
}

/// `insignificantDigitsForPow2(p2)`: the decimal digits of 2^p2, less one, for 1 < p2 < 64.
fn insignificant_digits_for_pow2(p2: i32) -> i32 {
    if p2 > 1 && p2 < 64 {
        (1u64 << p2).ilog10() as i32
    } else {
        0
    }
}

/// `BinaryToASCIIBuffer.estimateDecExp`.
fn estimate_dec_exp(fract_bits: u64, bin_exp: i32) -> i32 {
    const SIGNIF: u64 = 0x000F_FFFF_FFFF_FFFF;
    let d2 = f64::from_bits((1023u64 << 52) | (fract_bits & SIGNIF));
    // Java's literal is not LOG10_2: the constant differs in the last bit and would change results.
    #[expect(
        clippy::approx_constant,
        reason = "Java's own constant, which differs from LOG10_2"
    )]
    let d = (d2 - 1.5) * 0.289529654 + 0.176091259 + f64::from(bin_exp) * 0.301029995663981;
    let bits = d.to_bits();
    let exponent = ((bits >> 52) & 0x7FF) as i32 - 1023;
    let negative = bits >> 63 != 0;
    if (0..52).contains(&exponent) {
        let mask = SIGNIF >> exponent;
        let r = (((bits & SIGNIF) | (1 << 52)) >> (52 - exponent)) as i32;
        if negative {
            if mask & bits == 0 { -r } else { -r - 1 }
        } else {
            r
        }
    } else if exponent < 0 {
        if bits & !(1 << 63) == 0 || !negative {
            0
        } else {
            -1
        }
    } else {
        d as i32
    }
}

/// `developLongDigits(0, value, insignificant)`: digits and the decimal exponent.
fn develop_long_digits(mut value: i64, insignificant: i32) -> (Vec<u8>, i32) {
    let mut exponent = 0;
    if insignificant != 0 {
        let pow10 = 10i64.pow(insignificant as u32);
        let residue = value % pow10;
        value /= pow10;
        exponent += insignificant;
        if residue >= pow10 >> 1 {
            value += 1;
        }
    }
    let mut reversed = Vec::new();
    let mut c = value % 10;
    value /= 10;
    while c == 0 {
        exponent += 1;
        c = value % 10;
        value /= 10;
    }
    while value != 0 {
        reversed.push(b'0' + c as u8);
        exponent += 1;
        c = value % 10;
        value /= 10;
    }
    reversed.push(b'0' + c as u8);
    reversed.reverse();
    (reversed, exponent + 1)
}

/// One digit-generation loop of `dtoa`, shared by its `int`, `long` and big-number branches.
/// `step` returns the next digit and the new (low, high) stop flags.
fn generate(
    dec_exp: &mut i32,
    mut step: impl FnMut() -> (i32, bool, bool),
) -> (Vec<u8>, bool, bool) {
    let mut digits = Vec::new();
    let (q, mut low, mut high) = step();
    if q == 0 && !high {
        *dec_exp -= 1;
    } else {
        digits.push(b'0' + q as u8);
    }
    // Java always prints a digit after the point, so E-form needs more than one digit.
    if *dec_exp < -3 || *dec_exp >= 8 {
        low = false;
        high = false;
    }
    while !low && !high {
        let next;
        (next, low, high) = step();
        digits.push(b'0' + next as u8);
    }
    (digits, low, high)
}

/// `BinaryToASCIIBuffer.dtoa(binExp, fractBits, nSignificantBits, true)`, ported line for line:
/// Java's `int` and `long` branches keep their wraparound, the `FDBigInteger` branch is exact.
fn dtoa(bin_exp: i32, mut fract_bits: u64, n_significant_bits: i32) -> (Vec<u8>, i32) {
    let tail_zeros = fract_bits.trailing_zeros() as i32;
    let n_fract_bits = 53 - tail_zeros;
    let n_tiny_bits = (n_fract_bits - bin_exp - 1).max(0);
    if (-21..=62).contains(&bin_exp)
        && n_tiny_bits < 27
        && n_fract_bits + n_5_bits(n_tiny_bits) < 64
        && n_tiny_bits == 0
    {
        let insignificant = if bin_exp > n_significant_bits {
            insignificant_digits_for_pow2(bin_exp - n_significant_bits - 1)
        } else {
            0
        };
        let value = if bin_exp >= 52 {
            fract_bits << (bin_exp - 52)
        } else {
            fract_bits >> (52 - bin_exp)
        };
        return develop_long_digits(value as i64, insignificant);
    }
    let mut dec_exp = estimate_dec_exp(fract_bits, bin_exp);
    let b5 = (-dec_exp).max(0);
    let mut b2 = b5 + n_tiny_bits + bin_exp;
    let s5 = dec_exp.max(0);
    let mut s2 = s5 + n_tiny_bits;
    let m5 = b5;
    let mut m2 = b2 - n_significant_bits;
    fract_bits >>= tail_zeros;
    b2 -= n_fract_bits - 1;
    let common = b2.min(s2);
    b2 -= common;
    s2 -= common;
    m2 -= common;
    // Java's hack for exact powers of two.
    if n_fract_bits == 1 {
        m2 -= 1;
    }
    if m2 < 0 {
        b2 -= m2;
        s2 -= m2;
        m2 = 0;
    }
    let b_bits = n_fract_bits + b2 + n_5_bits(b5);
    let ten_s_bits = s2 + 1 + n_5_bits(s5 + 1);
    let (mut digits, low, high, low_digit_difference);
    if b_bits < 64 && ten_s_bits < 64 {
        if b_bits < 32 && ten_s_bits < 32 {
            let mut b = (fract_bits as i32)
                .wrapping_mul(5i32.wrapping_pow(b5 as u32))
                .wrapping_shl(b2 as u32);
            let s = 5i32.wrapping_pow(s5 as u32).wrapping_shl(s2 as u32);
            let mut m = 5i32.wrapping_pow(m5 as u32).wrapping_shl(m2 as u32);
            let tens = s.wrapping_mul(10);
            let mut first = true;
            (digits, low, high) = generate(&mut dec_exp, || {
                // INFALLIBLE: s = 5^s5 * 2^s2 with fewer than 32 bits, so it is never 0.
                let q = b / s;
                b = (b % s).wrapping_mul(10);
                m = m.wrapping_mul(10);
                let flags = if first || m > 0 {
                    (b < m, b.wrapping_add(m) > tens)
                } else {
                    (true, true)
                };
                first = false;
                (q, flags.0, flags.1)
            });
            low_digit_difference = i64::from(b.wrapping_shl(1).wrapping_sub(tens));
        } else {
            let mut b = (fract_bits as i64)
                .wrapping_mul(5i64.wrapping_pow(b5 as u32))
                .wrapping_shl(b2 as u32);
            let s = 5i64.wrapping_pow(s5 as u32).wrapping_shl(s2 as u32);
            let mut m = 5i64.wrapping_pow(m5 as u32).wrapping_shl(m2 as u32);
            let tens = s.wrapping_mul(10);
            let mut first = true;
            (digits, low, high) = generate(&mut dec_exp, || {
                // INFALLIBLE: s = 5^s5 * 2^s2 with fewer than 64 bits, so it is never 0.
                let q = (b / s) as i32;
                b = (b % s).wrapping_mul(10);
                m = m.wrapping_mul(10);
                let flags = if first || m > 0 {
                    (b < m, b.wrapping_add(m) > tens)
                } else {
                    (true, true)
                };
                first = false;
                (q, flags.0, flags.1)
            });
            low_digit_difference = b.wrapping_shl(1).wrapping_sub(tens);
        }
    } else {
        let pow52 = |p5: i32, p2: i32| -> BigInt {
            num_traits::pow(BigInt::from(5u8), p5 as usize) << (p2 as usize)
        };
        let s = pow52(s5, s2);
        let mut b = (BigInt::from(fract_bits) * num_traits::pow(BigInt::from(5u8), b5 as usize))
            << (b2 as usize);
        let mut m = pow52(m5 + 1, m2 + 1);
        let ten_s = pow52(s5 + 1, s2 + 1);
        let mut first = true;
        (digits, low, high) = generate(&mut dec_exp, || {
            let (q, r) = b.div_rem(&s);
            b = r * 10u8;
            if !first {
                m = &m * 10u8;
            }
            first = false;
            // INFALLIBLE: q < 10, which Java asserts; anything larger would print ':' visibly.
            let q = u8::try_from(q).map_or(10, i32::from);
            (q, b < m, &b + &m >= ten_s)
        });
        low_digit_difference = if high && low {
            (&b << 1usize).cmp(&ten_s) as i64
        } else {
            0
        };
    }
    let mut exponent = dec_exp + 1;
    // The last digit is rounded by how the loop stopped.
    if high
        && (!low
            || low_digit_difference > 0
            || (low_digit_difference == 0 && digits.last().is_some_and(|d| d & 1 != 0)))
    {
        round_up(&mut digits, &mut exponent);
    }
    (digits, exponent)
}

/// `BinaryToASCIIBuffer.roundup()`: a carry out of all nines leaves one digit `1`.
fn round_up(digits: &mut [u8], exponent: &mut i32) {
    let mut i = digits.len();
    while i > 1 && digits[i - 1] == b'9' {
        digits[i - 1] = b'0';
        i -= 1;
    }
    match i.checked_sub(1).and_then(|last| digits.get_mut(last)) {
        Some(d) if *d == b'9' => {
            *exponent += 1;
            *d = b'1';
        }
        Some(d) => *d += 1,
        None => {}
    }
}

/// `BinaryToASCIIBuffer.getChars`: plain from 10^-3 up to 10^7, E-form otherwise.
fn layout(negative: bool, digits: &[u8], exponent: i32) -> String {
    let digits = String::from_utf8_lossy(digits);
    let n = digits.len();
    let sign = if negative { "-" } else { "" };
    if exponent > 0 && exponent < 8 {
        let whole = n.min(exponent as usize);
        let (integer, fraction) = digits.split_at(whole);
        if whole < exponent as usize {
            format!("{sign}{integer}{}.0", "0".repeat(exponent as usize - whole))
        } else if fraction.is_empty() {
            format!("{sign}{integer}.0")
        } else {
            format!("{sign}{integer}.{fraction}")
        }
    } else if exponent <= 0 && exponent > -3 {
        format!("{sign}0.{}{digits}", "0".repeat((-exponent) as usize))
    } else {
        let (first, rest) = digits.split_at(n.min(1));
        let rest = if rest.is_empty() { "0" } else { rest };
        let e = if exponent <= 0 {
            format!("-{}", 1 - exponent)
        } else {
            (exponent - 1).to_string()
        };
        format!("{sign}{first}.{rest}E{e}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn digits_follow_java() {
        assert_eq!(java_digit(u16::from(b'7')), Some(7));
        assert_eq!(java_digit(0xFF12), Some(2));
        assert_eq!(java_digit(0x0663), Some(3));
        assert_eq!(java_digit(u16::from(b'a')), None);
        assert_eq!(java_digit(0x002F), None);
    }

    #[test]
    fn big_integer_messages() {
        let message = |text: &str| parse_big_integer(&units(text)).unwrap_err().to_string();
        assert_eq!(message(""), "NumberFormatException: Zero length BigInteger");
        assert_eq!(
            message("-"),
            "NumberFormatException: Zero length BigInteger"
        );
        assert_eq!(
            message("1-"),
            "NumberFormatException: Illegal embedded sign character"
        );
        assert_eq!(
            message("-+1"),
            "NumberFormatException: Illegal embedded sign character"
        );
        assert_eq!(
            message(" 1"),
            "NumberFormatException: For input string: \" 1\""
        );
        let value = parse_big_integer(&units("-0000")).unwrap();
        assert!(!value.is_negative());
        let big = parse_big_integer(&units("18446744073709551616")).unwrap();
        assert!(big.exceeds_u64());
    }

    #[test]
    fn floats_print_like_java() {
        assert_eq!(float_to_string(1.0), "1.0");
        assert_eq!(float_to_string(1e10), "1.0E10");
        assert_eq!(float_to_string(1.4e-45), "1.4E-45");
        assert_eq!(float_to_string(0.001), "0.001");
        assert_eq!(float_to_string(1e-4), "1.0E-4");
        assert_eq!(float_to_string(9_999_999.0), "9999999.0");
        assert_eq!(double_to_string(f64::from_bits(1)), "4.9E-324");
        assert_eq!(double_to_string(f64::from_bits(4)), "2.0E-323");
        assert_eq!(double_to_string(100.0), "100.0");
        assert_eq!(double_to_string(-0.0), "-0.0");
        assert_eq!(double_to_string(0.1), "0.1");
        // Android (OpenJDK 8 FloatingDecimal), recorded on the Thor: not always the shortest.
        assert_eq!(float_to_string(f32::MIN_POSITIVE), "1.17549435E-38");
        assert_eq!(double_to_string(2e23), "1.9999999999999998E23");
        assert_eq!(double_to_string(1e23), "9.999999999999999E22");
    }

    #[test]
    fn parse_follows_java_syntax() {
        let float = |t: &str| parse_float_bits(&units(t)).map(|b| f32::from_bits(b as u32));
        assert_eq!(float(" 2.5f "), Ok(2.5));
        assert_eq!(float("0x1.8p1"), Ok(3.0));
        assert_eq!(float(".5"), Ok(0.5));
        assert_eq!(
            float("1.2.3").unwrap_err().to_string(),
            "NumberFormatException: multiple points"
        );
        assert_eq!(
            float("").unwrap_err().to_string(),
            "NumberFormatException: empty String"
        );
        assert_eq!(
            float("1e").unwrap_err().to_string(),
            "NumberFormatException: For input string: \"1e\""
        );
        let double = |t: &str| parse_double_bits(&units(t)).map(f64::from_bits);
        assert_eq!(double("0x1p-1074"), Ok(f64::from_bits(1)));
        assert_eq!(double("0x1p-1075"), Ok(0.0));
        assert_eq!(double("0x1.8p-1075"), Ok(f64::from_bits(1)));
    }
}
