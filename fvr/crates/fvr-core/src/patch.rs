use std::fmt;

use crate::model::{Diagnostic, FixSafety, Remediation, TextEdit};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchError {
    OutOfBounds {
        start: usize,
        end: usize,
        len: usize,
    },
    NotCharBoundary {
        offset: usize,
    },
    OverlappingEdits,
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds { start, end, len } => {
                write!(f, "edit {start}..{end} out of bounds (len {len})")
            }
            Self::NotCharBoundary { offset } => {
                write!(f, "edit offset {offset} is not on a UTF-8 boundary")
            }
            Self::OverlappingEdits => write!(f, "two fixes attempted to modify overlapping spans"),
        }
    }
}

impl std::error::Error for PatchError {}

pub fn apply_text_edits(original: &str, edits: &[TextEdit]) -> Result<String, PatchError> {
    let mut sorted = edits.to_vec();
    for edit in &sorted {
        validate_edit(original, edit)?;
    }

    sorted.sort_by_key(|e| (e.span.start, e.span.end));
    for pair in sorted.windows(2) {
        if edits_overlap(&pair[0], &pair[1]) {
            return Err(PatchError::OverlappingEdits);
        }
    }

    let mut patched = original.to_owned();
    for edit in sorted.iter().rev() {
        patched.replace_range(edit.span.start..edit.span.end, &edit.replacement);
    }
    Ok(patched)
}

pub fn apply_safe_fixes(original: &str, diagnostics: &[Diagnostic]) -> (String, usize) {
    let mut accepted: Vec<TextEdit> = Vec::new();
    let mut applied_count = 0usize;

    for diag in diagnostics {
        let Some(Remediation::TextPatch {
            safety: FixSafety::Safe,
            edits,
            ..
        }) = &diag.remediation
        else {
            continue;
        };
        if edits.is_empty() {
            continue;
        }

        let mut group = edits.clone();
        let valid_group = group.iter().all(|e| validate_edit(original, e).is_ok());
        if !valid_group {
            continue;
        }

        group.sort_by_key(|e| (e.span.start, e.span.end));
        let internal_overlap = group.windows(2).any(|p| edits_overlap(&p[0], &p[1]));
        if internal_overlap {
            continue;
        }

        let conflicts_existing = group.iter().any(|candidate| {
            accepted
                .iter()
                .any(|existing| edits_overlap(candidate, existing))
        });
        if conflicts_existing {
            continue;
        }

        accepted.extend(group);
        applied_count += 1;
    }

    if accepted.is_empty() {
        return (original.to_owned(), 0);
    }

    match apply_text_edits(original, &accepted) {
        Ok(patched) => (patched, applied_count),
        Err(_) => (original.to_owned(), 0),
    }
}

fn validate_edit(original: &str, edit: &TextEdit) -> Result<(), PatchError> {
    if edit.span.start > edit.span.end || edit.span.end > original.len() {
        return Err(PatchError::OutOfBounds {
            start: edit.span.start,
            end: edit.span.end,
            len: original.len(),
        });
    }
    if !original.is_char_boundary(edit.span.start) {
        return Err(PatchError::NotCharBoundary {
            offset: edit.span.start,
        });
    }
    if !original.is_char_boundary(edit.span.end) {
        return Err(PatchError::NotCharBoundary {
            offset: edit.span.end,
        });
    }
    Ok(())
}

fn edits_overlap(a: &TextEdit, b: &TextEdit) -> bool {
    let (first, second) = if (a.span.start, a.span.end) <= (b.span.start, b.span.end) {
        (a, b)
    } else {
        (b, a)
    };
    if first.span.start == first.span.end && second.span.start == second.span.end {
        return first.span.start == second.span.start;
    }
    first.span.end > second.span.start
}

#[cfg(test)]
mod tests {
    use super::{PatchError, apply_safe_fixes, apply_text_edits};
    use crate::model::{Diagnostic, FixSafety, Remediation, Severity, Span, Stage, TextEdit};

    #[test]
    fn applies_multiple_edits_back_to_front() {
        let src = "from alpine\ncoppy . .\n";
        let edits = vec![
            TextEdit {
                span: Span { start: 0, end: 4 },
                replacement: "FROM".into(),
            },
            TextEdit {
                span: Span { start: 12, end: 17 },
                replacement: "COPY".into(),
            },
        ];
        let patched = apply_text_edits(src, &edits).expect("valid edits");
        assert_eq!(patched, "FROM alpine\nCOPY . .\n");
    }

    #[test]
    fn rejects_invalid_or_overlapping_edits() {
        let src = "éa";
        assert_eq!(
            apply_text_edits(
                src,
                &[TextEdit {
                    span: Span { start: 0, end: 9 },
                    replacement: "x".into(),
                }]
            ),
            Err(PatchError::OutOfBounds {
                start: 0,
                end: 9,
                len: 3,
            })
        );
        assert_eq!(
            apply_text_edits(
                src,
                &[TextEdit {
                    span: Span { start: 1, end: 2 },
                    replacement: "x".into(),
                }]
            ),
            Err(PatchError::NotCharBoundary { offset: 1 })
        );
        assert_eq!(
            apply_text_edits(
                "abcdef",
                &[
                    TextEdit {
                        span: Span { start: 0, end: 3 },
                        replacement: "X".into(),
                    },
                    TextEdit {
                        span: Span { start: 2, end: 5 },
                        replacement: "Y".into(),
                    },
                ]
            ),
            Err(PatchError::OverlappingEdits)
        );
    }

    #[test]
    fn apply_safe_fixes_skips_unsafe_and_conflicting_patches() {
        let src = "coppy a b";
        let diags = vec![
            Diagnostic {
                id: "safe_1".into(),
                stage: Stage::Syntax,
                severity: Severity::Error,
                span: Some(Span { start: 0, end: 5 }),
                message: "typo".into(),
                explanation: "fix typo".into(),
                remediation: Some(Remediation::TextPatch {
                    summary: "COPPY -> COPY".into(),
                    safety: FixSafety::Safe,
                    edits: vec![TextEdit {
                        span: Span { start: 0, end: 5 },
                        replacement: "COPY".into(),
                    }],
                }),
            },
            Diagnostic {
                id: "conflict".into(),
                stage: Stage::Syntax,
                severity: Severity::Warning,
                span: Some(Span { start: 0, end: 5 }),
                message: "conflict".into(),
                explanation: "overlaps".into(),
                remediation: Some(Remediation::TextPatch {
                    summary: "conflicting".into(),
                    safety: FixSafety::Safe,
                    edits: vec![TextEdit {
                        span: Span { start: 0, end: 5 },
                        replacement: "RUN".into(),
                    }],
                }),
            },
            Diagnostic {
                id: "eof".into(),
                stage: Stage::Hygiene,
                severity: Severity::Warning,
                span: Some(Span { start: 9, end: 9 }),
                message: "eof".into(),
                explanation: "newline".into(),
                remediation: Some(Remediation::TextPatch {
                    summary: "add newline".into(),
                    safety: FixSafety::Safe,
                    edits: vec![TextEdit {
                        span: Span { start: 9, end: 9 },
                        replacement: "\n".into(),
                    }],
                }),
            },
            Diagnostic {
                id: "unsafe".into(),
                stage: Stage::Logic,
                severity: Severity::Warning,
                span: Some(Span { start: 6, end: 7 }),
                message: "unsafe".into(),
                explanation: "skip".into(),
                remediation: Some(Remediation::TextPatch {
                    summary: "skip".into(),
                    safety: FixSafety::Unsafe,
                    edits: vec![TextEdit {
                        span: Span { start: 6, end: 7 },
                        replacement: "z".into(),
                    }],
                }),
            },
        ];

        let (patched, applied) = apply_safe_fixes(src, &diags);
        assert_eq!(applied, 2);
        assert_eq!(patched, "COPY a b\n");
    }
}
