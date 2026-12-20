use crate::java::JavaError;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Num(s) => s.parse::<i64>().ok().or_else(|| {
                let f = s.parse::<f64>().ok()?;
                if f.is_finite() { Some(f as i64) } else { None }
            }),
            Value::Str(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        self.as_i64().and_then(|v| i32::try_from(v).ok())
    }

    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Obj(o) => Some(o),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_obj()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn opt_str(&self, key: &str, default: &str) -> String {
        match self.get(key) {
            Some(Value::Str(s)) => s.clone(),
            Some(Value::Num(s)) => s.clone(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => default.to_owned(),
        }
    }

    pub fn opt_i32(&self, key: &str, default: i32) -> i32 {
        self.get(key).and_then(Value::as_i32).unwrap_or(default)
    }

    pub fn opt_bool(&self, key: &str, default: bool) -> bool {
        self.get(key).and_then(Value::as_bool).unwrap_or(default)
    }

    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| !matches!(v, Value::Null))
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Num(n) => out.push_str(n),
            Value::Str(s) => write_str(s, out),
            Value::Arr(arr) => {
                out.push('[');
                for (i, v) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_to(out);
                }
                out.push(']');
            }
            Value::Obj(obj) => {
                out.push('{');
                for (i, (k, v)) in obj.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(k, out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn err(msg: &str) -> JavaError {
    JavaError::new("JSONException", msg)
}

pub fn parse(input: &str) -> Result<Value, JavaError> {
    let bytes = input.as_bytes();
    let mut p = 0usize;
    let val = parse_val(input, bytes, &mut p, 0)?;
    skip_ws(bytes, &mut p);
    if p != bytes.len() {
        return Err(err("Trailing characters after JSON value"));
    }
    Ok(val)
}

fn skip_ws(bytes: &[u8], p: &mut usize) {
    while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t' | b'\r' | b'\n') {
        *p += 1;
    }
}

fn parse_val(s: &str, b: &[u8], p: &mut usize, depth: usize) -> Result<Value, JavaError> {
    if depth > 128 {
        return Err(err("JSON nesting too deep"));
    }
    skip_ws(b, p);
    let &ch = b.get(*p).ok_or_else(|| err("Unexpected end of JSON"))?;
    match ch {
        b'"' => parse_str(s, b, p).map(Value::Str),
        b'{' => {
            *p += 1;
            let mut entries = Vec::new();
            skip_ws(b, p);
            if b.get(*p) == Some(&b'}') {
                *p += 1;
                return Ok(Value::Obj(entries));
            }
            loop {
                skip_ws(b, p);
                if b.get(*p) != Some(&b'"') {
                    return Err(err("Expected object key string"));
                }
                let key = parse_str(s, b, p)?;
                skip_ws(b, p);
                if b.get(*p) != Some(&b':') {
                    return Err(err("Expected ':' after object key"));
                }
                *p += 1;
                let val = parse_val(s, b, p, depth + 1)?;
                entries.push((key, val));
                skip_ws(b, p);
                match b.get(*p) {
                    Some(&b',') => *p += 1,
                    Some(&b'}') => {
                        *p += 1;
                        return Ok(Value::Obj(entries));
                    }
                    _ => return Err(err("Expected ',' or '}' in object")),
                }
            }
        }
        b'[' => {
            *p += 1;
            let mut items = Vec::new();
            skip_ws(b, p);
            if b.get(*p) == Some(&b']') {
                *p += 1;
                return Ok(Value::Arr(items));
            }
            loop {
                items.push(parse_val(s, b, p, depth + 1)?);
                skip_ws(b, p);
                match b.get(*p) {
                    Some(&b',') => *p += 1,
                    Some(&b']') => {
                        *p += 1;
                        return Ok(Value::Arr(items));
                    }
                    _ => return Err(err("Expected ',' or ']' in array")),
                }
            }
        }
        b't' if b[*p..].starts_with(b"true") => {
            *p += 4;
            Ok(Value::Bool(true))
        }
        b'f' if b[*p..].starts_with(b"false") => {
            *p += 5;
            Ok(Value::Bool(false))
        }
        b'n' if b[*p..].starts_with(b"null") => {
            *p += 4;
            Ok(Value::Null)
        }
        b'-' | b'0'..=b'9' => {
            let start = *p;
            if b[*p] == b'-' {
                *p += 1;
            }
            let dstart = *p;
            while *p < b.len() && b[*p].is_ascii_digit() {
                *p += 1;
            }
            if *p == dstart {
                return Err(err("Invalid JSON number"));
            }
            if b.get(*p) == Some(&b'.') {
                *p += 1;
                let fstart = *p;
                while *p < b.len() && b[*p].is_ascii_digit() {
                    *p += 1;
                }
                if *p == fstart {
                    return Err(err("Invalid fraction in JSON number"));
                }
            }
            if matches!(b.get(*p), Some(b'e' | b'E')) {
                *p += 1;
                if matches!(b.get(*p), Some(b'+' | b'-')) {
                    *p += 1;
                }
                let estart = *p;
                while *p < b.len() && b[*p].is_ascii_digit() {
                    *p += 1;
                }
                if *p == estart {
                    return Err(err("Invalid exponent in JSON number"));
                }
            }
            Ok(Value::Num(s[start..*p].to_owned()))
        }
        _ => Err(err("Unexpected character in JSON")),
    }
}

fn parse_str(s: &str, b: &[u8], p: &mut usize) -> Result<String, JavaError> {
    if b.get(*p) != Some(&b'"') {
        return Err(err("Expected '\"'"));
    }
    *p += 1;
    let mut out = String::new();
    let mut chunk = *p;
    while *p < b.len() {
        match b[*p] {
            b'"' => {
                out.push_str(&s[chunk..*p]);
                *p += 1;
                return Ok(out);
            }
            b'\\' => {
                out.push_str(&s[chunk..*p]);
                *p += 1;
                let &esc = b.get(*p).ok_or_else(|| err("Unterminated escape"))?;
                *p += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if *p + 4 > b.len() {
                            return Err(err("Incomplete \\u escape"));
                        }
                        let code = u16::from_str_radix(&s[*p..*p + 4], 16)
                            .map_err(|_| err("Invalid \\u escape"))?;
                        *p += 4;
                        let ch = if (0xd800..=0xdbff).contains(&code)
                            && b[*p..].starts_with(b"\\u")
                            && *p + 6 <= b.len()
                            && let Ok(low) = u16::from_str_radix(&s[*p + 2..*p + 6], 16)
                            && (0xdc00..=0xdfff).contains(&low)
                        {
                            *p += 6;
                            let scalar = 0x10000
                                + (((u32::from(code) - 0xd800) << 10) | (u32::from(low) - 0xdc00));
                            char::from_u32(scalar).unwrap_or('\u{fffd}')
                        } else {
                            char::from_u32(u32::from(code)).unwrap_or('\u{fffd}')
                        };
                        out.push(ch);
                    }
                    _ => return Err(err("Invalid escape sequence")),
                }
                chunk = *p;
            }
            c if c < 0x20 => return Err(err("Unescaped control character in JSON string")),
            _ => *p += 1,
        }
    }
    Err(err("Unterminated JSON string"))
}
