use crate::java::JavaError;

// helper: LiveWorkspace's ordered mapping aggregation and readability filter in one call.
pub fn readable_modules(catalog: &[u16]) -> Result<Vec<(String, Vec<i64>)>, JavaError> {
    let mut modules: Vec<(String, Vec<i64>)> = Vec::new();
    for r in crate::memory_view::Map::parse(catalog).regions {
        let name = String::from_utf16_lossy(&r.name);
        if name.is_empty()
            || ["[", "/dev/", "/memfd:", "/dmabuf"]
                .iter()
                .any(|p| name.starts_with(p))
        {
            continue;
        }
        if let Some((_, info)) = modules.iter_mut().find(|(key, _)| key == &name) {
            *info = observe_mapping(
                Some(std::mem::take(info)),
                r.start as i64,
                r.end as i64,
                r.readable(),
            )?;
        } else if modules.len() < 256 {
            modules.push((
                name,
                observe_mapping(None, r.start as i64, r.end as i64, r.readable())?,
            ));
        }
    }
    modules.retain(|(_, info)| has_readable_mappings(info));
    Ok(modules)
}

pub fn label(module: Option<&str>, bounds: &[i64], fallback: Option<&str>) -> Option<String> {
    let range = bounds.get(1).is_some_and(|&end| end != 0);
    if let Some(path) = module.filter(|p| !p.is_empty()) {
        let name = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let suffix = if range { " · Address range" } else { "" };
        return Some(format!("Module: {name}{suffix}"));
    }
    if range {
        Some("Selected address range".into())
    } else {
        fallback.map(str::to_owned)
    }
}

pub fn has_readable_mappings(info: &[i64]) -> bool {
    info.len() > 3 && info[2] > 0
}

pub fn observe_mapping(
    info: Option<Vec<i64>>,
    start: i64,
    end: i64,
    readable: bool,
) -> Result<Vec<i64>, JavaError> {
    let mut v = info.unwrap_or_else(|| vec![start, end, 0, 0]);
    update_mapping(&mut v, start, end, readable)?;
    Ok(v)
}

// helper: preserve Java's partial writes when a later array index is missing.
pub fn update_mapping(
    v: &mut [i64],
    start: i64,
    end: i64,
    readable: bool,
) -> Result<(), JavaError> {
    if start as u64 >= end as u64 {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Invalid module mapping.",
        ));
    }
    let len = v.len();
    if len == 0 {
        return Err(JavaError::index_out_of_bounds(0, len));
    }
    if (start as u64) < v[0] as u64 {
        v[0] = start;
    }
    if len == 1 {
        return Err(JavaError::index_out_of_bounds(1, len));
    }
    if end as u64 > v[1] as u64 {
        v[1] = end;
    }
    if readable {
        if len == 2 {
            return Err(JavaError::index_out_of_bounds(2, len));
        }
        v[2] = v[2].wrapping_add(1);
        if len == 3 {
            return Err(JavaError::index_out_of_bounds(3, len));
        }
        let length = end.wrapping_sub(start);
        v[3] = if i64::MAX.wrapping_sub(v[3]) < length {
            i64::MAX
        } else {
            v[3].wrapping_add(length)
        };
    }
    Ok(())
}

pub fn select_module(
    slots: i32,
    bounds_len: usize,
    path: Option<&str>,
    start: i64,
    end: i64,
) -> Result<[i64; 2], JavaError> {
    if slots < 1 || bounds_len < 2 || path.is_none_or(str::is_empty) || start as u64 >= end as u64 {
        return Err(JavaError::new(
            "IllegalArgumentException",
            "Invalid module scan scope.",
        ));
    }
    Ok([start, end])
}
