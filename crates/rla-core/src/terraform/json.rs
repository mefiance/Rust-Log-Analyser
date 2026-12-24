pub fn extract_json_raw_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let val = find_top_level_json_value(obj, key)?;
    let bytes = val.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let end = scan_json_string_end(bytes, 1)?;
    Some(&val[1..end])
}

pub fn extract_json_object<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let val = find_top_level_json_value(obj, key)?;
    let bytes = val.as_bytes();
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let end = skip_json_value(bytes, 0)?;
    Some(&val[..end])
}

pub fn extract_json_u64(obj: &str, key: &str) -> Option<u64> {
    let val = find_top_level_json_value(obj, key)?;
    let digits_end = val
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(val.len());
    if digits_end == 0 {
        return None;
    }
    val[..digits_end].parse::<u64>().ok()
}

pub fn extract_json_number_u64(obj: &str, key: &str) -> Option<u64> {
    let val = find_top_level_json_value(obj, key)?;
    let num_end = val
        .bytes()
        .position(|b| !b.is_ascii_digit() && b != b'.')
        .unwrap_or(val.len());
    if num_end == 0 {
        return None;
    }
    val[..num_end]
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u64)
}

fn find_top_level_json_value<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let bytes = obj.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'}') || i >= bytes.len() {
            return None;
        }
        if bytes[i] != b'"' {
            return None;
        }
        let key_start = i + 1;
        let key_end = scan_json_string_end(bytes, key_start)?;
        let current_key = &obj[key_start..key_end];
        i = key_end + 1;

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        if current_key == key {
            return Some(&obj[i..]);
        }

        i = skip_json_value(bytes, i)?;
    }
    None
}

fn scan_json_string_end(bytes: &[u8], content_start: usize) -> Option<usize> {
    let mut i = content_start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
    let first = *bytes.get(start)?;
    match first {
        b'"' => {
            let end = scan_json_string_end(bytes, start + 1)?;
            Some(end + 1)
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = start;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        let end = scan_json_string_end(bytes, i + 1)?;
                        i = end + 1;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']') {
                i += 1;
            }
            Some(i)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        extract_json_number_u64, extract_json_object, extract_json_raw_str, extract_json_u64,
    };

    #[test]
    fn extracts_top_level_fields_past_nested_objects_and_escapes() {
        let obj = r#"{"nested":{"type":"wrong","msg":"a\"b"},"type":"apply_complete","elapsed_seconds":45.8,"add":3}"#;
        assert_eq!(extract_json_raw_str(obj, "type"), Some("apply_complete"));
        assert_eq!(extract_json_number_u64(obj, "elapsed_seconds"), Some(45));
        assert_eq!(extract_json_u64(obj, "add"), Some(3));
        let nested = extract_json_object(obj, "nested").expect("nested object");
        assert_eq!(extract_json_raw_str(nested, "type"), Some("wrong"));
    }
}
