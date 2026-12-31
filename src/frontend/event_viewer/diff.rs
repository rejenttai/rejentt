//! Fold explicitly labelled, complete diff fences without editing capture data.

use std::ops::Range;

pub fn fence_prefix(line: &str) -> Option<(usize, u8, usize, &str)> {
    let indent = line
        .bytes()
        .take(4)
        .take_while(|&byte| byte == b' ')
        .count();
    if indent == 4 {
        return None;
    }
    let line = &line[indent..];
    let kind = *line.as_bytes().first()?;
    if !matches!(kind, b'`' | b'~') {
        return None;
    }
    let width = line.bytes().take_while(|&byte| byte == kind).count();
    // The counted prefix is ASCII, so width is a valid character boundary.
    (width >= 3).then(|| (indent, kind, width, &line[width..]))
}

/// Preserve literal, unfinished and cross-item fences. Tab-derived indentation
/// is excluded exactly as in the original viewer.
pub fn fold(
    text: &str,
    replies: &[Range<usize>],
    normalized_tabs: &[usize],
    finished: bool,
) -> String {
    let mut bodies = Vec::new();
    for r in replies {
        let Some(reply) = text.get(r.clone()) else {
            continue;
        };
        let reply = if !finished && r.end == text.len() && !reply.ends_with('\n') {
            reply.rsplit_once('\n').map_or("", |(complete, _)| complete)
        } else {
            reply
        };
        let mut open = None;
        let mut current = r.start;
        for segment in reply.split_inclusive('\n') {
            let start = current;
            current += segment.len();
            let Some((indent, kind, width, suffix)) =
                fence_prefix(segment.lines().next().unwrap_or(""))
            else {
                continue;
            };
            let first_tab = normalized_tabs.partition_point(|offset| *offset < start);
            if normalized_tabs
                .get(first_tab)
                .is_some_and(|offset| *offset < start + indent)
            {
                continue;
            }
            let suffix = suffix.trim_matches([' ', '\t']);
            if let Some((begin, marker, count, is_diff)) = open {
                if kind == marker && width >= count && suffix.is_empty() {
                    if is_diff && begin < start {
                        bodies.push(begin..start);
                    }
                    open = None;
                }
            } else if kind == b'~' || !suffix.contains('`') {
                open = Some((current, kind, width, suffix.eq_ignore_ascii_case("diff")));
            }
        }
    }
    let mut result = text.to_owned();
    for range in bodies.into_iter().rev() {
        result.replace_range(range, "[Diff hidden]\n");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_only_complete_diff_fences_within_one_reply() {
        let input = "before\n```diff\n- old\n+ new\n```\nafter";
        assert_eq!(
            fold(input, std::slice::from_ref(&(0..input.len())), &[], true),
            "before\n```diff\n[Diff hidden]\n```\nafter"
        );
        let split = input.find("+ new").unwrap();
        assert_eq!(
            fold(input, &[0..split, split..input.len()], &[], true),
            input
        );
        let unfinished = "before\n```diff\n- old\n+ new";
        assert_eq!(
            fold(
                unfinished,
                std::slice::from_ref(&(0..unfinished.len())),
                &[],
                false
            ),
            unfinished
        );
        let literal = "````text\n```diff\n- old\n+ new\n```\n````";
        assert_eq!(
            fold(
                literal,
                std::slice::from_ref(&(0..literal.len())),
                &[],
                true
            ),
            literal
        );
    }
}
