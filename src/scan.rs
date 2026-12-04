#[derive(Clone)]
pub enum Filter {
    Exact(i32),
    Range(i32, i32),
    Unknown,
    Changed,
    Unchanged,
    Increased,
    Decreased,
    Group { bounds: Vec<(i32, i32)>, ordered: bool, span: usize },
    Xor { value: i32, offset: isize },
}

impl Filter {
    pub fn from_query(query: &str) -> Result<Self, &'static str> {
        if let Some((lower, upper)) = query.split_once('~') {
            let lower = lower.trim().parse().map_err(|_| "Enter a range like -20~100.")?;
            let upper = upper.trim().parse().map_err(|_| "Enter a range like -20~100.")?;
            if lower > upper {
                return Err("The lower bound must be at most the upper bound.");
            }
            return Ok(Self::Range(lower, upper));
        }
        query.trim().parse().map(Self::Exact).map_err(|_| "Enter a valid 32-bit integer.")
    }

    pub fn from_group(query: &str, ordered: bool) -> Result<Self, &'static str> {
        let (items, span) = if let Some((items, span)) = query.split_once(':') {
            let span = span.trim().parse::<usize>().map_err(|_| "The group span must be 2 to 32 slots.")?;
            (items, Some(span))
        } else { (query, None) };
        let mut bounds = Vec::new();
        for text in items.split(';') {
            if text.trim() == "*" {
                bounds.push((i32::MIN, i32::MAX));
                continue;
            }
            bounds.push(match Self::from_query(text)? {
                Self::Exact(value) => (value, value),
                Self::Range(low, high) => (low, high),
                _ => unreachable!(),
            });
        }
        if !(2..=8).contains(&bounds.len()) {
            return Err("Enter 2 to 8 values or ranges separated by semicolons.");
        }
        let span = span.unwrap_or(bounds.len());
        if !(bounds.len()..=32).contains(&span) {
            return Err("The group span must fit all values and use at most 32 slots.");
        }
        Ok(Self::Group { bounds, ordered, span })
    }

    pub fn from_xor(query: &str) -> Result<Self, &'static str> {
        let invalid = "Enter value X byte offset, such as 45X4. Use a nonzero multiple of 4.";
        let (value, offset) = query.split_once('X').ok_or(invalid)?;
        let value = value.trim().parse::<i32>().map_err(|_| invalid)?;
        let offset = offset.trim().parse::<i32>().map_err(|_| invalid)?;
        if offset == 0 || offset % 4 != 0 {
            return Err(invalid);
        }
        Ok(Self::Xor { value, offset: (offset / 4) as isize })
    }

    fn context_matches(&self, data: &[i32]) -> Option<Vec<bool>> {
        if let Self::Xor { value, offset } = *self {
            return Some(data.iter().enumerate().map(|(index, &current)| {
                index.checked_add_signed(offset)
                    .and_then(|other| data.get(other))
                    .is_some_and(|&other| current ^ other == value)
            }).collect());
        }
        let Self::Group { bounds, ordered, span } = self else { return None; };
        let mut matches = vec![false; data.len()];
        let len = (*span).min(data.len());
        if len < bounds.len() { return Some(matches); }
        for (start, window) in data.windows(len).enumerate() {
            for index in 0..window.len() {
                if matches[start + index] { continue; }
                matches[start + index] = bounds.iter().enumerate().any(|(slot, &bound)| {
                    accepts(bound, window[index]) && if *ordered {
                        ordered_group(&window[..index], &bounds[..slot])
                            && ordered_group(&window[index + 1..], &bounds[slot + 1..])
                    } else {
                        unordered_group(window, bounds, index, slot)
                    }
                });
            }
        }
        Some(matches)
    }

    fn accepts(&self, before: i32, now: i32) -> bool {
        match *self {
            Self::Exact(value) => now == value,
            Self::Range(lower, upper) => (lower..=upper).contains(&now),
            Self::Unknown => true,
            Self::Changed => now != before,
            Self::Unchanged => now == before,
            Self::Increased => now > before,
            Self::Decreased => now < before,
            Self::Group { .. } | Self::Xor { .. } => false,
        }
    }
}

fn accepts((low, high): (i32, i32), value: i32) -> bool {
    (low..=high).contains(&value)
}

fn ordered_group(values: &[i32], bounds: &[(i32, i32)]) -> bool {
    let mut next = 0;
    for &value in values {
        if bounds.get(next).is_some_and(|&bound| accepts(bound, value)) {
            next += 1;
        }
    }
    next == bounds.len()
}

fn unordered_group(values: &[i32], bounds: &[(i32, i32)], pinned: usize, required: usize) -> bool {
    fn assign(values: &[i32], bounds: &[(i32, i32)], pinned: usize, bound: usize,
              assignment: &mut [Option<usize>; 32], visited: &mut u32) -> bool {
        for (index, &value) in values.iter().enumerate() {
            let bit = 1 << index;
            if index == pinned || *visited & bit != 0 || !accepts(bounds[bound], value) { continue; }
            *visited |= bit;
            if assignment[index].is_none_or(|previous| assign(values, bounds, pinned, previous, assignment, visited)) {
                assignment[index] = Some(bound);
                return true;
            }
        }
        false
    }
    let mut assignment = [None; 32];
    (0..bounds.len()).filter(|&index| index != required)
        .all(|index| assign(values, bounds, pinned, index, &mut assignment, &mut 0))
}

#[derive(Clone)]
pub struct Scanner {
    previous: Vec<i32>,
    matches: Vec<usize>,
    region: std::ops::Range<usize>,
}

impl Scanner {
    #[cfg(test)]
    pub fn first(values: &[i32], filter: Filter) -> Self {
        Self::first_in(values, filter, 0..values.len())
    }

    pub fn first_in(values: &[i32], filter: Filter, region: std::ops::Range<usize>) -> Self {
        let data = &values[region.clone()];
        let context = filter.context_matches(data);
        Self {
            previous: values.to_vec(),
            matches: data.iter().enumerate()
                .filter_map(|(index, &value)| {
                    context.as_ref().map_or_else(|| filter.accepts(value, value), |mask| mask[index])
                        .then_some(region.start + index)
                })
                .collect(),
            region,
        }
    }

    pub fn next(&mut self, values: &[i32], filter: Filter) -> bool {
        if values.len() != self.previous.len() {
            return false;
        }
        let context = filter.context_matches(&values[self.region.clone()]);
        self.matches.retain(|&index| {
            context.as_ref().map_or_else(
                || filter.accepts(self.previous[index], values[index]),
                |mask| mask[index - self.region.start],
            )
        });
        self.previous.copy_from_slice(values);
        true
    }

    pub fn matches(&self) -> &[usize] {
        &self.matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_ranges_allow_gaps_without_reusing_positions() {
        let data = [10, 200, 12, 15, 200, 12];
        let group = Filter::from_group("10~15;12:3", true).unwrap();
        let scan = Scanner::first(&data, group);
        assert_eq!(scan.matches(), &[0, 2, 3, 5]);
        let group = Filter::from_group("10~15;12:2", false).unwrap();
        let scan = Scanner::first(&data, group);
        assert_eq!(scan.matches(), &[2, 3]);
        let group = Filter::from_group("10;*;12", true).unwrap();
        assert_eq!(Scanner::first(&data, group).matches(), &[0, 1, 2]);
    }

    #[test]
    fn range_search_includes_endpoints_and_refines_existing_results() {
        let mut scan = Scanner::first(&[-10, -5, 0, 100, 101], Filter::from_query("-5~100").unwrap());
        assert_eq!(scan.matches(), &[1, 2, 3]);
        assert!(scan.next(&[0, -8, 0, 101, 99], Filter::from_query("-8~99").unwrap()));
        assert_eq!(scan.matches(), &[1, 2]);
        assert!(Filter::from_query("7~2").is_err());
        assert!(Filter::from_query("4~").is_err());
    }

    #[test]
    fn refines_against_the_last_scan_without_reintroducing_matches() {
        let mut scan = Scanner::first(&[100, 100, 7, -1], Filter::Exact(100));
        assert_eq!(scan.matches(), &[0, 1]);
        assert!(scan.next(&[90, 100, 100, -1], Filter::Changed));
        assert_eq!(scan.matches(), &[0]);
        assert!(scan.next(&[99, 110, 100, -1], Filter::Increased));
        assert_eq!(scan.matches(), &[0]);
        assert!(scan.next(&[98, 110, 100, -1], Filter::Decreased));
        assert_eq!(scan.matches(), &[0]);
        assert!(scan.next(&[98, 110, 100, -1], Filter::Unchanged));
        assert_eq!(scan.matches(), &[0]);
    }

    #[test]
    fn changed_target_size_requires_a_new_scan() {
        let mut scan = Scanner::first(&[3, 9], Filter::Unknown);
        assert!(!scan.next(&[3], Filter::Changed));
        assert_eq!(scan.matches(), &[0, 1]);
    }
}
