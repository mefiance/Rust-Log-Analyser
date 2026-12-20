use std::fmt;
use crate::model::TextEdit;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchError {
    OutOfBounds { start: usize, end: usize, len: usize },
    NotCharBoundary { offset: usize },
    OverlappingEdits,
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds { start, end, len } => write!(f, "edit {start}..{end} out of bounds (len {len})"),
            Self::NotCharBoundary { offset } => write!(f, "edit offset {offset} is not on a UTF-8 boundary"),
            Self::OverlappingEdits => write!(f, "two fixes attempted to modify overlapping spans"),
        }
    }
}
impl std::error::Error for PatchError {}

/// Validates bounds + overlaps, then applies edits back-to-front so offsets never shift.
pub fn apply_text_edits(original: &str, edits: &[TextEdit]) -> Result<String, PatchError> {
    let mut sorted = edits.to_vec();
    for edit in &sorted {
        if edit.span.start > edit.span.end || edit.span.end > original.len() {
            return Err(PatchError::OutOfBounds {
                start: edit.span.start,
                end: edit.span.end,
                len: original.len(),
            });
        }
        if !original.is_char_boundary(edit.span.start) || !original.is_char_boundary(edit.span.end) {
            return Err(PatchError::NotCharBoundary { offset: edit.span.start });
        }
    }

    sorted.sort_by_key(|e| (e.span.start, e.span.end));
    for pair in sorted.windows(2) {
        if pair[0].span.end > pair[1].span.start {
            return Err(PatchError::OverlappingEdits);
        }
    }

    let mut patched = original.to_owned();
    for edit in sorted.iter().rev() {
        patched.replace_range(edit.span.start..edit.span.end, &edit.replacement);
    }
    Ok(patched)
}