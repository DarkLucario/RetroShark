enum Number {
    Signed(i64, i64),
    Unsigned(u64, u64),
    Float(f64, f64),
    Any,
}

struct Field {
    width: usize,
    bounds: Number,
    excluded: bool,
}

pub struct MixedGroup {
    fields: Vec<Field>,
    span: usize,
    min_width: usize,
    unordered: bool,
}

fn bounds<T: PartialOrd + Copy>(input: &str, parse: impl Fn(&str) -> Option<T>) -> Option<(T, T)> {
    let (low, high) = input.split_once('~').unwrap_or((input, input));
    let low = parse(low)?;
    let high = parse(high)?;
    (low <= high).then_some((low, high))
}

impl MixedGroup {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        let input = input.trim();
        let (input, mut unordered) = input.strip_prefix('!').map_or((input, false), |rest| (rest, true));
        let has_explicit_types = input.split(';').any(|item|
            item.trim().as_bytes().first().is_some_and(|ch| matches!(ch, b'u' | b'i' | b'f')));
        let notation_span = if has_explicit_types || input.contains('+') { None }
            else { input.rsplit_once("::").map(|(parts, span)| (parts, span, false))
                .or_else(|| input.rsplit_once(':').map(|(parts, span)| (parts, span, true))) };
        let (input, span) = if let Some((input, span, reverse_order)) = notation_span {
            unordered |= reverse_order;
            (input, Some(span.trim().parse::<usize>().map_err(|_| "Enter the group byte span.")?))
        } else if let Some((input, span)) = input.split_once('+') {
            (input, Some(span.trim().parse::<usize>().map_err(|_| "Enter a byte span after +.")?))
        } else { (input, None) };
        let mut fields = Vec::new();
        for item in input.split(';') {
            let item = item.trim();
            let (kind, value) = if let Some((kind, value)) = item.split_once(':') { (kind, value) }
                else if let Some(suffix) = item.chars().last().filter(|ch| "BWDQFE".contains(*ch)) {
                    let kind = match suffix { 'B' => "i8", 'W' => "i16", 'D' => "i32",
                        'Q' => "i64", 'F' => "f32", _ => "f64" };
                    (kind, &item[..item.len() - 1])
                } else if !has_explicit_types {
                    (if item == "*" { "u8" } else { "i32" }, item)
                } else if item == "*" { ("u8", item) }
                else { return Err("Use a group like u8:7;f32:1.5."); };
            let excluded = value.contains("~~");
            let normalized = value.replace("~~","~");
            let value = normalized.trim();
            if value == "*" {
                let width = match kind.trim() {
                    "u8" | "i8" => 1, "u16" | "i16" => 2,
                    "u32" | "i32" | "f32" => 4, "u64" | "i64" | "f64" => 8,
                    _ => return Err("Unknown wildcard field type."),
                };
                fields.push(Field { width, excluded, bounds: Number::Any });
                if fields.len() > 8 { return Err("Use no more than eight group values."); }
                continue;
            }
            let invalid = "Invalid value or range for the selected group type.";
            macro_rules! integer {
                ($ty:ty, $variant:ident) => {{
                    let (low, high) = bounds(value, |text| {
                        let raw = text.trim().trim_end_matches(|c| "BWDQFE".contains(c) && !text.ends_with('h'));
                        if raw.ends_with(['h','r']) {
                            crate::query::number(raw, <$ty>::BITS as u8).ok()?.parse::<u64>().ok().map(|v| v as $ty)
                        } else { raw.parse::<$ty>().ok() }
                    }).ok_or(invalid)?;
                    Field { excluded, width: std::mem::size_of::<$ty>(), bounds: Number::$variant(low.into(), high.into()) }
                }};
            }
            fields.push(match kind.trim() {
                "u8" => integer!(u8, Unsigned), "u16" => integer!(u16, Unsigned),
                "u32" => integer!(u32, Unsigned), "u64" => integer!(u64, Unsigned),
                "i8" => integer!(i8, Signed), "i16" => integer!(i16, Signed),
                "i32" => integer!(i32, Signed), "i64" => integer!(i64, Signed),
                "f32" => {
                    let (low, high) = bounds(value, |text| text.trim().trim_end_matches('F').parse::<f32>().ok().filter(|n| n.is_finite()))
                        .ok_or(invalid)?;
                    Field { excluded, width: 4, bounds: Number::Float(low.into(), high.into()) }
                }
                "f64" => {
                    let (low, high) = bounds(value, |text| text.trim().trim_end_matches('E').parse::<f64>().ok().filter(|n| n.is_finite()))
                        .ok_or(invalid)?;
                    Field { excluded, width: 8, bounds: Number::Float(low, high) }
                }
                _ => return Err("Group types use u8–u64, i8–i64, f32, or f64."),
            });
            if fields.len() > 8 { return Err("Use no more than eight group values."); }
        }
        if fields.len() < 2 { return Err("Use at least two values for a group."); }
        let min_width = fields.iter().map(|field| field.width).sum();
        let compat_syntax = !has_explicit_types && !input.starts_with('!');
        if compat_syntax && span.is_none() { unordered = true; }
        let span = span.unwrap_or(if compat_syntax {512} else {min_width});
        if !(min_width..=65536).contains(&span) { return Err("The span must fit the group and be at most 65536 bytes."); }
        Ok(Self { fields, span, min_width, unordered })
    }

    pub fn min_width(&self) -> usize { self.min_width }


    #[cfg(test)]
    pub fn matches(&self, data: &[u8]) -> bool {
        let window = &data[..self.span.min(data.len())];
        if self.unordered { return if window.len() > 64 { self.index(window,&mut ||false).unwrap().matches(0) } else { self.matches_unordered(window) }; }
        if window.len() < self.min_width || !self.fields[0].matches(window) {
            return false;
        }
        let mut cursor = self.fields[0].width;
        let mut remaining = self.min_width - cursor;
        for field in &self.fields[1..] {
            let limit = window.len() - remaining;
            let Some(position) = (cursor..=limit).find(|&index| field.matches(&window[index..])) else {
                return false;
            };
            cursor = position + field.width;
            remaining -= field.width;
        }
        true
    }

    #[cfg(test)]
    fn matches_unordered(&self, window: &[u8]) -> bool {
        if window.len() < self.min_width || !self.fields.iter().any(|field| field.matches(window)) {
            return false;
        }
        let states = 1usize << self.fields.len();
        let mut positions = [0u64; 8];
        for (index, field) in self.fields.iter().enumerate() {
            for offset in 0..=window.len() - field.width {
                if field.matches(&window[offset..]) { positions[index] |= 1 << offset; }
            }
        }
        let mut ends = [usize::MAX; 256];
        ends[0] = 0;
        for state in 0..states - 1 {
            let cursor = ends[state];
            if cursor >= window.len() { continue; }
            for (index, field) in self.fields.iter().enumerate() {
                let bit = 1 << index;
                if state & bit != 0 { continue; }
                let candidates = if state == 0 { positions[index] & 1 }
                    else { positions[index] & (u64::MAX << cursor) };
                if candidates == 0 { continue; }
                let end = candidates.trailing_zeros() as usize + field.width;
                ends[state | bit] = ends[state | bit].min(end);
            }
        }
        ends[states - 1] != usize::MAX
    }
}

pub struct GroupIndex<'a> {
    group: &'a MixedGroup,
    positions: Vec<Vec<u32>>,
}

impl MixedGroup {
    pub fn index(&self, data: &[u8], cancel: &mut impl FnMut()->bool) -> Result<GroupIndex<'_>, &'static str> {
        let mut positions = Vec::new();
        for field in &self.fields {
            let mut offsets=Vec::new();
            for (i,bytes) in data.windows(field.width).enumerate() {
                if i % 4096 == 0 && cancel() { return Err("Search canceled."); }
                if field.matches(bytes) { offsets.push(i as u32); }
            }
            positions.push(offsets);
        }
        Ok(GroupIndex { group:self, positions })
    }
}

impl GroupIndex<'_> {
    pub fn matches(&self, at: usize) -> bool {
        let fields = &self.group.fields;
        let limit = at + self.group.span;
        let next = |i: usize, start: usize| {
            let positions = &self.positions[i];
            positions.get(positions.partition_point(|&p| (p as usize) < start)).map(|&p|p as usize)
        };
        if !self.group.unordered {
            let mut cursor = at;
            for (i, field) in fields.iter().enumerate() {
                let Some(pos) = next(i,cursor) else { return false; };
                if i == 0 && pos != at { return false; }
                cursor = pos + field.width;
                if cursor > limit { return false; }
            }
            return true;
        }
        if fields.iter().enumerate().any(|(i,f)|next(i,at).is_none_or(|p|p+f.width>limit)) {return false;}
        let full = (1 << fields.len()) - 1;
        let mut ends = [usize::MAX;256];
        for (i, field) in fields.iter().enumerate() {
            if next(i,at) == Some(at) { ends[1 << i] = at + field.width; }
        }
        if !ends[..=full].iter().any(|&end| end <= limit) { return false; }
        for state in 1..full {
            if ends[state] > limit { continue; }
            for (i, field) in fields.iter().enumerate() {
                if state & (1 << i) != 0 { continue; }
                if let Some(pos) = next(i,ends[state]) {
                    let dest = state | (1 << i);
                    let end=pos+field.width;
                    if dest==full && end<=limit {return true;}
                    ends[dest] = ends[dest].min(end);
                }
            }
        }
        ends[full] <= limit
    }
}

impl Field {
    fn matches(&self, data: &[u8]) -> bool {
        let mut value = [0; 8];
        value[..self.width].copy_from_slice(&data[..self.width]);
        self.excluded ^ match self.bounds {
            Number::Any => true,
            Number::Unsigned(low, high) => (low..=high).contains(&u64::from_le_bytes(value)),
            Number::Signed(low, high) => {
                let shift = 64 - self.width * 8;
                let n = ((u64::from_le_bytes(value) << shift) as i64) >> shift;
                (low..=high).contains(&n)
            }
            Number::Float(low, high) => {
                let n = if self.width == 4 {
                    f64::from(f32::from_bits(u64::from_le_bytes(value) as u32))
                } else { f64::from_le_bytes(value) };
                (low..=high).contains(&n)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_groups_respect_order_ranges_and_total_span() {
        let mut data = vec![255, 7, 255];
        data.extend(1.5f32.to_le_bytes());
        data.extend(42u16.to_le_bytes());
        assert!(MixedGroup::parse("i8:-1;f32:1~2;u16:42+9").unwrap().matches(&data));
        assert!(!MixedGroup::parse("i8:-1;f32:1~2;u16:42+8").unwrap().matches(&data));
    }

    #[test]
    fn unordered_fields_and_typed_wildcards_do_not_overlap() {
        let mut data = 1.5f32.to_le_bytes().to_vec();
        data.extend([7, 255, 42]);
        assert!(MixedGroup::parse("!u8:42;f32:1.5;u16:*+7").unwrap().matches(&data));
        assert!(!MixedGroup::parse("u8:42;f32:1.5;u16:*+7").unwrap().matches(&data));
        assert!(MixedGroup::parse("42B;1.5F;*W:7").unwrap().matches(&data));
        assert!(!MixedGroup::parse("42B;1.5F;*W::7").unwrap().matches(&data));
    }
}
