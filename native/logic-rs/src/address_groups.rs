use crate::java::JavaError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groups {
    pub order: Vec<i32>,
    pub starts: Vec<i32>,
    pub group_of: Vec<i32>,
    pub count: i64,
}

impl Groups {
    // java: AddressGroups
    pub fn build(addresses: &[i64]) -> Self {
        let n = addresses.len();
        let mut order: Vec<i32> = (0..n as i32).collect();
        let mut group_of = vec![0i32; n];
        let mut sorted = true;
        for i in 1..n {
            if (addresses[i - 1] as u64) > (addresses[i] as u64) {
                sorted = false;
                break;
            }
        }
        if !sorted {
            let mut tmp = vec![0i32; n];
            let mut width = 1usize;
            while width < n {
                let mut a = 0usize;
                while a < n {
                    let m = n.min(a + width);
                    let b = n.min(a + width * 2);
                    let mut i = a;
                    let mut j = m;
                    let mut k = a;
                    while i < m || j < b {
                        if j >= b
                            || (i < m
                                && (addresses[order[i] as usize] as u64)
                                    <= (addresses[order[j] as usize] as u64))
                        {
                            tmp[k] = order[i];
                            i += 1;
                        } else {
                            tmp[k] = order[j];
                            j += 1;
                        }
                        k += 1;
                    }
                    a += width * 2;
                }
                order.copy_from_slice(&tmp);
                width = if width > n / 2 { n } else { width * 2 };
            }
        }
        let mut edges = vec![0i32; n + 1];
        let mut groups = 0usize;
        for i in 0..n {
            let cur = order[i] as usize;
            if i == 0 || addresses[cur] != addresses[order[i - 1] as usize] {
                edges[groups] = i as i32;
                groups += 1;
            }
            group_of[cur] = (groups - 1) as i32;
        }
        edges[groups] = n as i32;
        edges.truncate(groups + 1);
        Self {
            order,
            starts: edges,
            group_of,
            count: groups as i64,
        }
    }

    pub fn group_of(&self, index: i64) -> Result<i64, JavaError> {
        let i = to_index(index)?;
        let g = self
            .group_of
            .get(i)
            .copied()
            .ok_or_else(|| JavaError::index_out_of_bounds(i as i64, self.group_of.len()))?;
        Ok(i64::from(g))
    }

    pub fn first(&self, group: i64) -> Result<i64, JavaError> {
        let g = to_index(group)?;
        let start = self
            .starts
            .get(g)
            .copied()
            .ok_or_else(|| JavaError::index_out_of_bounds(g as i64, self.starts.len()))?
            as usize;
        let v = self
            .order
            .get(start)
            .copied()
            .ok_or_else(|| JavaError::index_out_of_bounds(start as i64, self.order.len()))?;
        Ok(i64::from(v))
    }

    pub fn size(&self, group: i64) -> Result<i32, JavaError> {
        let g = to_index(group)? as i32;
        let edge = |i: i32| {
            self.starts
                .get(i as usize)
                .copied()
                .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(i), self.starts.len()))
        };
        let end = edge(g.wrapping_add(1))?;
        let start = edge(g)?;
        Ok(end - start)
    }

    pub fn member(&self, group: i64, at: i32) -> Result<i64, JavaError> {
        let g = to_index(group)?;
        let start = self
            .starts
            .get(g)
            .copied()
            .ok_or_else(|| JavaError::index_out_of_bounds(g as i64, self.starts.len()))?;
        let pos = start.wrapping_add(at);
        if pos < 0 {
            return Err(JavaError::index_out_of_bounds(
                i64::from(pos),
                self.order.len(),
            ));
        }
        let v = self
            .order
            .get(pos as usize)
            .copied()
            .ok_or_else(|| JavaError::index_out_of_bounds(i64::from(pos), self.order.len()))?;
        Ok(i64::from(v))
    }
}

// helper: Math.toIntExact permits negative values. Array access checks bounds separately.
fn to_index(value: i64) -> Result<usize, JavaError> {
    i32::try_from(value)
        .map(|i| i as usize)
        .map_err(|_| JavaError::new("ArithmeticException", "integer overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_unsorted_unsigned_addresses() {
        let g = Groups::build(&[-1, 10, 5, 10, -1, 5]);
        assert_eq!(g.count, 3);
        // Sorted unsigned: 5 (idx 2,5), 10 (idx 1,3), -1 (idx 0,4)
        assert_eq!(g.first(0).unwrap(), 2);
        assert_eq!(g.size(0).unwrap(), 2);
        assert_eq!(g.member(0, 1).unwrap(), 5);
        assert_eq!(g.first(1).unwrap(), 1);
        assert_eq!(g.first(2).unwrap(), 0);
        assert_eq!(g.group_of(0).unwrap(), 2);
        assert_eq!(g.group_of(2).unwrap(), 0);
    }
}
