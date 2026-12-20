//! The parts of `java.math.BigDecimal` the ported classes use: `new BigDecimal(String)` with
//! Android's messages (OpenJDK's parser with an older exponent check), exact add/subtract/multiply/negate, `divide(x, MathContext.DECIMAL128)`,
//! `compareTo`, `stripTrailingZeros`, `toPlainString` and `toBigIntegerExact`.

use crate::java::{JavaError, java_digit};
use num_bigint::{BigInt, Sign};
use num_integer::Integer;
use num_traits::{Signed, Zero};
use std::cmp::Ordering;

/// `unscaled × 10^-scale`, with Java's scale kept as parsed and as add/multiply produce it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decimal {
    pub unscaled: BigInt,
    pub scale: i64,
}

fn ten_pow(exponent: u64) -> BigInt {
    num_traits::pow(BigInt::from(10u8), exponent as usize)
}

/// Number of decimal digits in a non-zero magnitude.
fn digit_count(value: &BigInt) -> u64 {
    value.abs().to_string().len() as u64
}

impl Decimal {
    pub fn from_int(value: i64) -> Self {
        Self {
            unscaled: BigInt::from(value),
            scale: 0,
        }
    }

    /// `new BigDecimal(text)`, following OpenJDK's character-array constructor as Android 13 has
    /// it: an exponent beyond `int` fails at once, a scale beyond `int` only after the digit check.
    pub fn parse(text: &[u16]) -> Result<Self, JavaError> {
        let dot_message = "Character array contains more than one decimal point.";
        let mut offset = 0usize;
        let mut len = text.len();
        // Every "array index out of bounds" inside the constructor becomes `new NumberFormatException()`.
        let first = *text.first().ok_or_else(JavaError::number_format_null)?;
        let mut negative = false;
        if first == u16::from(b'-') || first == u16::from(b'+') {
            negative = first == u16::from(b'-');
            offset += 1;
            len -= 1;
        }
        let compact = len <= 18;
        let mut digits: Vec<u8> = Vec::new();
        let mut precision = 0u64;
        let mut scale: i64 = 0;
        let mut dot = false;
        let mut exponent: i64 = 0;
        while len > 0 {
            let c = text[offset];
            if let Some(digit) = java_digit(c) {
                if digit == 0 && precision == 0 {
                    precision = 1;
                } else if digit != 0 || !digits.is_empty() {
                    digits.push(digit as u8);
                    precision += 1;
                }
                if dot {
                    scale += 1;
                }
            } else if c == u16::from(b'.') {
                if dot {
                    return Err(JavaError::number_format(dot_message));
                }
                dot = true;
            } else if c == u16::from(b'e') || c == u16::from(b'E') {
                exponent = parse_exponent(text, offset, len)?;
                if i32::try_from(exponent).is_err() {
                    return Err(JavaError::number_format("Exponent overflow."));
                }
                break;
            } else if compact {
                let shown = String::from_utf16_lossy(&[c]);
                return Err(JavaError::number_format(&format!(
                    "Character {shown} is neither a decimal digit number, decimal point, nor \"e\" notation exponential mark."
                )));
            } else {
                return Err(JavaError::number_format(
                    "Character array is missing \"e\" notation exponential mark.",
                ));
            }
            offset += 1;
            len -= 1;
        }
        if precision == 0 {
            return Err(JavaError::number_format("No digits found."));
        }
        scale -= exponent;
        if i32::try_from(scale).is_err() {
            return Err(JavaError::number_format("Scale out of range."));
        }
        let mut unscaled = BigInt::default();
        for digit in digits {
            unscaled = unscaled * 10u8 + digit;
        }
        Ok(Self {
            unscaled: if negative { -unscaled } else { unscaled },
            scale,
        })
    }

    pub fn is_zero(&self) -> bool {
        self.unscaled.is_zero()
    }

    fn aligned(&self, other: &Self) -> (BigInt, BigInt, i64) {
        let scale = self.scale.max(other.scale);
        let a = &self.unscaled * ten_pow((scale - self.scale) as u64);
        let b = &other.unscaled * ten_pow((scale - other.scale) as u64);
        (a, b, scale)
    }

    pub fn add(&self, other: &Self) -> Self {
        let (a, b, scale) = self.aligned(other);
        Self {
            unscaled: a + b,
            scale,
        }
    }

    pub fn subtract(&self, other: &Self) -> Self {
        self.add(&other.negate())
    }

    pub fn multiply(&self, other: &Self) -> Self {
        Self {
            unscaled: &self.unscaled * &other.unscaled,
            scale: self.scale + other.scale,
        }
    }

    pub fn negate(&self) -> Self {
        Self {
            unscaled: -&self.unscaled,
            scale: self.scale,
        }
    }

    pub fn compare(&self, other: &Self) -> Ordering {
        let (a, b, _) = self.aligned(other);
        a.cmp(&b)
    }

    /// `divide(divisor, MathContext.DECIMAL128)`: the exact quotient rounded half-even to 34
    /// significant digits. Only its value is kept; callers strip trailing zeros afterwards.
    pub fn divide_decimal128(&self, divisor: &Self) -> Result<Self, JavaError> {
        const PRECISION: i64 = 34;
        if divisor.is_zero() {
            return Err(JavaError::arithmetic(if self.is_zero() {
                "Division undefined"
            } else {
                "Division by zero"
            }));
        }
        if self.is_zero() {
            return Ok(Self::from_int(0));
        }
        let negative =
            (self.unscaled.sign() == Sign::Minus) != (divisor.unscaled.sign() == Sign::Minus);
        let a = self.unscaled.abs();
        let b = divisor.unscaled.abs();
        // Pick k so that a·10^k / b has exactly 34 digits before rounding.
        let mut k = PRECISION + digit_count(&b) as i64 - digit_count(&a) as i64;
        let quotient_at = |k: i64| -> (BigInt, BigInt) {
            let (n, d) = if k >= 0 {
                (&a * ten_pow(k as u64), b.clone())
            } else {
                (a.clone(), &b * ten_pow((-k) as u64))
            };
            let (q, r) = n.div_rem(&d);
            (q, r * 2u8 - d)
        };
        let (mut q, mut half_diff) = quotient_at(k);
        let low = ten_pow((PRECISION - 1) as u64);
        let high = ten_pow(PRECISION as u64);
        if q >= high {
            k -= 1;
            (q, half_diff) = quotient_at(k);
        } else if q < low {
            k += 1;
            (q, half_diff) = quotient_at(k);
        }
        // half_diff = 2·remainder − divisor: its sign says below, at or above one half.
        let round_up = match half_diff.sign() {
            Sign::Plus => true,
            Sign::NoSign => q.is_odd(),
            Sign::Minus => false,
        };
        if round_up {
            q += 1u8;
        }
        let scale = k + self.scale - divisor.scale;
        Ok(Self {
            unscaled: if negative { -q } else { q },
            scale,
        })
    }

    /// `stripTrailingZeros()`; zero becomes `BigDecimal.ZERO`.
    pub fn strip_trailing_zeros(&self) -> Self {
        if self.is_zero() {
            return Self::from_int(0);
        }
        let mut unscaled = self.unscaled.clone();
        let mut scale = self.scale;
        let ten = BigInt::from(10u8);
        loop {
            let (q, r) = unscaled.div_rem(&ten);
            if !r.is_zero() {
                break;
            }
            unscaled = q;
            scale -= 1;
        }
        Self { unscaled, scale }
    }

    /// `toPlainString()`.
    pub fn to_plain_string(&self) -> String {
        if self.scale == 0 {
            return self.unscaled.to_string();
        }
        if self.scale < 0 {
            if self.is_zero() {
                return "0".into();
            }
            return format!("{}{}", self.unscaled, "0".repeat((-self.scale) as usize));
        }
        let sign = if self.unscaled.sign() == Sign::Minus {
            "-"
        } else {
            ""
        };
        let digits = self.unscaled.abs().to_string();
        let scale = self.scale as usize;
        if digits.len() > scale {
            let (integer, fraction) = digits.split_at(digits.len() - scale);
            format!("{sign}{integer}.{fraction}")
        } else {
            format!("{sign}0.{}{digits}", "0".repeat(scale - digits.len()))
        }
    }

    /// `toBigIntegerExact().toString()`.
    pub fn to_big_integer_exact_string(&self) -> Result<String, JavaError> {
        if self.scale <= 0 {
            return Ok((&self.unscaled * ten_pow((-self.scale) as u64)).to_string());
        }
        let (q, r) = self.unscaled.div_rem(&ten_pow(self.scale as u64));
        if !r.is_zero() {
            return Err(JavaError::arithmetic("Rounding necessary"));
        }
        Ok(q.to_string())
    }
}

/// OpenJDK `BigDecimal.parseExp`: `offset` is at the `e`; `len` counts the characters left.
fn parse_exponent(text: &[u16], mut offset: usize, mut len: usize) -> Result<i64, JavaError> {
    let at = |i: usize| {
        text.get(i)
            .copied()
            .ok_or_else(JavaError::number_format_null)
    };
    offset += 1;
    let mut c = at(offset)?;
    len -= 1;
    let negative = c == u16::from(b'-');
    if negative || c == u16::from(b'+') {
        offset += 1;
        c = at(offset)?;
        len -= 1;
    }
    if len == 0 {
        return Err(JavaError::number_format("No exponent digits."));
    }
    while len > 10 && java_digit(c) == Some(0) {
        offset += 1;
        c = at(offset)?;
        len -= 1;
    }
    if len > 10 {
        return Err(JavaError::number_format(
            "Too many nonzero exponent digits.",
        ));
    }
    let mut exponent: i64 = 0;
    loop {
        let digit = java_digit(c).ok_or_else(|| JavaError::number_format("Not a digit."))?;
        exponent = exponent * 10 + i64::from(digit);
        if len == 1 {
            break;
        }
        len -= 1;
        offset += 1;
        c = at(offset)?;
    }
    Ok(if negative { -exponent } else { exponent })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Decimal, JavaError> {
        Decimal::parse(&text.encode_utf16().collect::<Vec<_>>())
    }

    #[test]
    fn parse_matches_java() {
        assert_eq!(parse("1.50").unwrap().scale, 2);
        assert_eq!(parse("1e3").unwrap().scale, -3);
        assert_eq!(parse("e").unwrap_err().to_string(), "NumberFormatException");
        assert_eq!(parse("").unwrap_err().to_string(), "NumberFormatException");
        assert_eq!(
            parse("+").unwrap_err().to_string(),
            "NumberFormatException: No digits found."
        );
        assert_eq!(
            parse("1.2.3").unwrap_err().to_string(),
            "NumberFormatException: Character array contains more than one decimal point."
        );
        assert!(
            parse("NaN")
                .unwrap_err()
                .to_string()
                .contains("Character N is neither")
        );
    }

    #[test]
    fn arithmetic_matches_java() {
        let third = parse("1")
            .unwrap()
            .divide_decimal128(&parse("3").unwrap())
            .unwrap();
        assert_eq!(
            third.strip_trailing_zeros().to_plain_string(),
            "0.3333333333333333333333333333333333"
        );
        let two_thirds = parse("2")
            .unwrap()
            .divide_decimal128(&parse("3").unwrap())
            .unwrap();
        assert_eq!(
            two_thirds.strip_trailing_zeros().to_plain_string(),
            "0.6666666666666666666666666666666667"
        );
        assert_eq!(
            parse("1e3")
                .unwrap()
                .strip_trailing_zeros()
                .to_plain_string(),
            "1000"
        );
        assert_eq!(parse("0.000").unwrap().to_plain_string(), "0.000");
        assert_eq!(
            parse("1.5")
                .unwrap()
                .to_big_integer_exact_string()
                .unwrap_err()
                .to_string(),
            "ArithmeticException: Rounding necessary"
        );
    }
}
