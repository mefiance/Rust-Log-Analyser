use std::borrow::Cow;
use std::fs::File;
use std::io;
use std::path::Path;

use memchr::{memchr, memchr_iter};
use memmap2::Mmap;

/// Read-only input buffer backed either by a zero-copy memory map or an owned byte vector.
pub enum MappedInput {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl MappedInput {
    /// Opens a file using `mmap` for non-empty regular files, falling back to `std::fs::read`.
    pub fn open_file(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if metadata.is_file() && metadata.len() > 0 {
            // SAFETY: `file` was just opened read-only and verified to be a non-empty regular
            // file. `memmap2::Mmap` exposes an immutable `&[u8]` view. While external concurrent
            // truncation of an active log file is theoretically possible on POSIX, any mmap
            // creation failure falls back to `std::fs::read`, and this CLI treats log snapshots
            // as read-only inputs.
            if let Ok(mmap) = unsafe { Mmap::map(&file) } {
                return Ok(Self::Mmap(mmap));
            }
        }
        let bytes = std::fs::read(path)?;
        Ok(Self::Owned(bytes))
    }

    /// Returns the underlying byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        self.as_ref()
    }
}

impl AsRef<[u8]> for MappedInput {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Mmap(mmap) => mmap.as_ref(),
            Self::Owned(vec) => vec.as_slice(),
        }
    }
}

/// Normalizes leading UTF-8 BOM or UTF-16LE/BE BOM inputs into UTF-8 bytes.
///
/// Returns `Cow::Borrowed` in O(1) when the input is already plain UTF-8 or UTF-8 with BOM.
pub fn normalize_input_encoding(data: &[u8]) -> Cow<'_, [u8]> {
    if let Some(stripped) = data.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Cow::Borrowed(stripped);
    }
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        let units = rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes);
        let decoded: String = char::decode_utf16(units)
            .map(|res| res.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        return Cow::Owned(decoded.into_bytes());
    }
    if let Some(rest) = data.strip_prefix(&[0xFE, 0xFF]) {
        let units = rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes);
        let decoded: String = char::decode_utf16(units)
            .map(|res| res.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        return Cow::Owned(decoded.into_bytes());
    }
    Cow::Borrowed(data)
}

/// Splits `data` into up to `target_chunks` newline-aligned slices using SIMD byte search.
///
/// No log line is ever split across two chunks.
pub fn split_newline_chunks(data: &[u8], target_chunks: usize) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    if target_chunks <= 1 || data.len() < 4096 {
        return vec![data];
    }

    let approx_chunk = (data.len() / target_chunks).max(1);
    let mut chunks = Vec::with_capacity(target_chunks);
    let mut offset = 0usize;

    while offset < data.len() {
        if chunks.len() + 1 >= target_chunks {
            chunks.push(&data[offset..]);
            break;
        }
        let search_from = offset.saturating_add(approx_chunk);
        if search_from >= data.len() {
            chunks.push(&data[offset..]);
            break;
        }
        match memchr(b'\n', &data[search_from..]) {
            Some(pos) => {
                let end = search_from + pos + 1;
                chunks.push(&data[offset..end]);
                offset = end;
            }
            None => {
                chunks.push(&data[offset..]);
                break;
            }
        }
    }

    chunks
}

/// Iterates over `\n`-terminated lines in `chunk` using SIMD UTF-8 pre-validation.
///
/// When `chunk` passes `simdutf8` validation as a single bulk check, line slices are converted
/// without per-line UTF-8 re-scanning. Chunks with invalid UTF-8 fall back to lossy decoding.
pub fn for_each_line_fast<F>(chunk: &[u8], mut visit: F)
where
    F: FnMut(&str),
{
    if chunk.is_empty() {
        return;
    }

    if simdutf8::basic::from_utf8(chunk).is_ok() {
        let mut start = 0usize;
        for nl_pos in memchr_iter(b'\n', chunk) {
            let mut end = nl_pos;
            if end > start && chunk[end - 1] == b'\r' {
                end -= 1;
            }
            // SAFETY: `simdutf8::basic::from_utf8(chunk)` succeeded for the entire `chunk`, and
            // `start..end` is delimited strictly at ASCII `b'\n'` (0x0A) and `b'\r'` (0x0D)
            // boundaries. Because ASCII bytes (< 0x80) can never be part of a multi-byte UTF-8
            // scalar sequence, every sub-slice between them is guaranteed to be valid UTF-8.
            let line = unsafe { std::str::from_utf8_unchecked(&chunk[start..end]) };
            visit(line);
            start = nl_pos + 1;
        }
        if start < chunk.len() {
            let mut end = chunk.len();
            if end > start && chunk[end - 1] == b'\r' {
                end -= 1;
            }
            // SAFETY: Same invariant as above; `start..end` is a suffix of a validated UTF-8
            // chunk split only at ASCII `b'\n'` and `b'\r'`.
            let line = unsafe { std::str::from_utf8_unchecked(&chunk[start..end]) };
            visit(line);
        }
        return;
    }

    for_each_line_lossy(chunk, visit);
}

/// Pure safe baseline line scanner (per-line `std::str::from_utf8`), retained for benchmarking.
pub fn for_each_line_safe<F>(chunk: &[u8], mut visit: F)
where
    F: FnMut(&str),
{
    if chunk.is_empty() {
        return;
    }

    let mut start = 0usize;
    for nl_pos in memchr_iter(b'\n', chunk) {
        let mut end = nl_pos;
        if end > start && chunk[end - 1] == b'\r' {
            end -= 1;
        }
        match std::str::from_utf8(&chunk[start..end]) {
            Ok(line) => visit(line),
            Err(_) => {
                let lossy = String::from_utf8_lossy(&chunk[start..end]);
                visit(&lossy);
            }
        }
        start = nl_pos + 1;
    }
    if start < chunk.len() {
        let mut end = chunk.len();
        if end > start && chunk[end - 1] == b'\r' {
            end -= 1;
        }
        match std::str::from_utf8(&chunk[start..end]) {
            Ok(line) => visit(line),
            Err(_) => {
                let lossy = String::from_utf8_lossy(&chunk[start..end]);
                visit(&lossy);
            }
        }
    }
}

fn for_each_line_lossy<F>(chunk: &[u8], mut visit: F)
where
    F: FnMut(&str),
{
    let mut start = 0usize;
    for nl_pos in memchr_iter(b'\n', chunk) {
        let mut end = nl_pos;
        if end > start && chunk[end - 1] == b'\r' {
            end -= 1;
        }
        let lossy = String::from_utf8_lossy(&chunk[start..end]);
        visit(&lossy);
        start = nl_pos + 1;
    }
    if start < chunk.len() {
        let mut end = chunk.len();
        if end > start && chunk[end - 1] == b'\r' {
            end -= 1;
        }
        let lossy = String::from_utf8_lossy(&chunk[start..end]);
        visit(&lossy);
    }
}

/// Strips ANSI escape sequences without allocating when none are present.
pub fn strip_ansi_cow(line: &str) -> Cow<'_, str> {
    let bytes = line.as_bytes();
    let Some(first_esc) = memchr(0x1B, bytes) else {
        return Cow::Borrowed(line);
    };

    let mut out = String::with_capacity(line.len());
    out.push_str(&line[..first_esc]);

    let mut i = first_esc;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                // CSI sequence: ESC [ ... <0x40..=0x7E>
                i += 1;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b']' {
                // OSC sequence: ESC ] ... BEL or ST
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if i < bytes.len() {
                i += 1;
            }
            continue;
        }

        let next_esc = memchr(0x1B, &bytes[i..]).map_or(bytes.len(), |pos| i + pos);
        // `line` is valid UTF-8 and both `i` and `next_esc` lie on `0x1B` or slice ends.
        out.push_str(&line[i..next_esc]);
        i = next_esc;
    }

    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        MappedInput, for_each_line_fast, for_each_line_safe, normalize_input_encoding,
        split_newline_chunks, strip_ansi_cow,
    };

    #[test]
    fn split_chunks_never_breaks_lines() {
        let mut payload = String::new();
        for i in 0..500 {
            payload.push_str(&format!("line-{i:04}: status=ok worker=alpha\n"));
        }
        let chunks = split_newline_chunks(payload.as_bytes(), 8);
        assert!(chunks.len() > 1);

        let mut reconstructed = Vec::with_capacity(payload.len());
        for chunk in &chunks {
            assert!(chunk.ends_with(b"\n"));
            reconstructed.extend_from_slice(chunk);
        }
        assert_eq!(reconstructed, payload.as_bytes());
    }

    #[test]
    fn fast_and_safe_scanners_match_exactly() {
        let input = b"first line\r\nsecond line\nutf8-\xF0\x9F\xA6\x80-crab\nlast";
        let mut fast_lines = Vec::new();
        let mut safe_lines = Vec::new();
        for_each_line_fast(input, |line| fast_lines.push(line.to_owned()));
        for_each_line_safe(input, |line| safe_lines.push(line.to_owned()));
        assert_eq!(fast_lines, safe_lines);
        assert_eq!(
            fast_lines,
            vec!["first line", "second line", "utf8-🦀-crab", "last"]
        );
    }

    #[test]
    fn fast_scanner_handles_invalid_utf8_gracefully() {
        let input = b"ok line\nbad-\xFF\xFE-bytes\nend";
        let mut lines = Vec::new();
        for_each_line_fast(input, |line| lines.push(line.to_owned()));
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "ok line");
        assert!(lines[1].starts_with("bad-"));
        assert_eq!(lines[2], "end");
    }

    #[test]
    fn strip_ansi_borrows_when_clean_and_strips_codes() {
        let clean = "2026-01-01 INFO ready";
        assert!(matches!(strip_ansi_cow(clean), Cow::Borrowed(_)));

        let colored = "\x1b[31mERROR\x1b[0m: port 8080 in use";
        assert_eq!(strip_ansi_cow(colored), "ERROR: port 8080 in use");
    }

    #[test]
    fn mapped_input_handles_regular_and_empty_files() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rla-scan-test-{stamp}"));
        fs::create_dir_all(&dir).expect("create temp dir");

        let nonempty = dir.join("sample.log");
        fs::write(&nonempty, b"hello\nworld\n").expect("write sample");
        let mapped = MappedInput::open_file(&nonempty).expect("open non-empty");
        assert_eq!(mapped.as_bytes(), b"hello\nworld\n");

        let empty = dir.join("empty.log");
        fs::write(&empty, b"").expect("write empty");
        let mapped_empty = MappedInput::open_file(&empty).expect("open empty");
        assert!(mapped_empty.as_bytes().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_input_encoding_handles_plain_and_bom_inputs() {
        let plain = b"INFO ready\n";
        assert!(matches!(normalize_input_encoding(plain), Cow::Borrowed(b) if b == plain));

        let utf8_bom = b"\xEF\xBB\xBFINFO ready\n";
        assert!(matches!(normalize_input_encoding(utf8_bom), Cow::Borrowed(b) if b == plain));

        let text = "api-1 | ERROR bind: address already in use\r\n";
        let mut utf16le = vec![0xFFu8, 0xFEu8];
        for unit in text.encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(normalize_input_encoding(&utf16le).as_ref(), text.as_bytes());

        let mut utf16be = vec![0xFEu8, 0xFFu8];
        for unit in text.encode_utf16() {
            utf16be.extend_from_slice(&unit.to_be_bytes());
        }
        assert_eq!(normalize_input_encoding(&utf16be).as_ref(), text.as_bytes());
    }
}
