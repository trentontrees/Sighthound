use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;
use tree_sitter::{Node, Tree};

const MARKER: &str = "sighthound:";

#[derive(Clone, Debug)]
enum Selector {
    All,
    Rule(String),
    Range { prefix: String, first: u64, last: u64 },
}

impl Selector {
    fn parse(value: &str) -> Option<Self> {
        let valid_id = |id: &str| {
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        if let Some((first, last)) = value.split_once("..") {
            let (first, last) = (first.trim(), last.trim());
            if valid_id(first) && valid_id(last) {
                let (prefix, first) = numeric_suffix(first)?;
                let (last_prefix, last) = numeric_suffix(last)?;
                if prefix == last_prefix && first <= last {
                    return Some(Self::Range { prefix: prefix.to_owned(), first, last });
                }
            }
            return None;
        }
        valid_id(value).then(|| Self::Rule(value.to_owned()))
    }

    fn matches(&self, id: Option<&str>) -> bool {
        match self {
            Self::All => true,
            Self::Rule(rule) => id == Some(rule),
            Self::Range { prefix, first, last } => {
                id.and_then(numeric_suffix).is_some_and(|(candidate, number)| {
                    candidate == prefix && (*first..=*last).contains(&number)
                })
            }
        }
    }
}

fn numeric_suffix(id: &str) -> Option<(&str, u64)> {
    let split = id.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    let (prefix, suffix) = id.split_at(split);
    Some((prefix, suffix.parse().ok()?))
}

fn parse_directive(directive: &str) -> Option<Vec<Selector>> {
    let list = directive.trim().strip_prefix("ignore[")?.strip_suffix(']')?.trim();
    if list == "*" {
        return Some(vec![Selector::All]);
    }
    list.split(',').map(|value| Selector::parse(value.trim())).collect()
}

#[derive(Clone, Debug, Default)]
pub(crate) struct InlineSuppressions {
    lines: BTreeMap<usize, Vec<Selector>>,
    sql_directives: Vec<Range<usize>>,
}

impl InlineSuppressions {
    pub(crate) fn for_trees(file: &str, source: &[u8], trees: &[Tree], language: &str) -> Self {
        let mut suppressions = Self::default();
        if !has_marker(source) {
            return suppressions;
        }
        if language == "sql" {
            suppressions.collect_sql(file, source);
        } else {
            for tree in trees {
                suppressions.collect_nodes(file, source, tree.root_node());
            }
        }
        suppressions
    }

    fn collect_sql(&mut self, file: &str, source: &[u8]) {
        // Dialects differ on backslash escapes. A directive must be a comment under both readings.
        let mut escaped = std::collections::BTreeSet::new();
        let ambiguous = source.contains(&b'\\');
        if ambiguous {
            collect_sql_comments(source, true, |start, end, _| {
                if has_marker(&source[start..end]) {
                    escaped.insert((start, end));
                }
            });
        }
        collect_sql_comments(source, false, |start, end, line| {
            if (!ambiguous || escaped.contains(&(start, end)))
                && self.add_comment(file, source, start, end, line, false)
            {
                self.sql_directives.push(start..end);
            }
        });
    }

    pub(crate) fn search_source<'a>(&self, source: &'a [u8]) -> Cow<'a, [u8]> {
        if self.sql_directives.is_empty() {
            return Cow::Borrowed(source);
        }
        // SQL rules inspect the raw file and can otherwise report the directive as a finding.
        let mut masked = source.to_vec();
        for span in &self.sql_directives {
            masked[span.clone()].fill(b' ');
        }
        Cow::Owned(masked)
    }

    fn collect_nodes(&mut self, file: &str, source: &[u8], root: Node<'_>) {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            match node.kind() {
                "comment"
                | "line_comment"
                | "block_comment"
                | "documentation_comment"
                | "doc_comment"
                | "inline_comment"
                | "argumentless_inline_comment"
                | "line_comment_1"
                | "line_comment_2"
                | "line_comment_3"
                | "line_comment_4" => {
                    self.add_comment(
                        file,
                        source,
                        node.start_byte(),
                        node.end_byte(),
                        node.start_position().row + 1,
                        node.parent().is_some_and(|parent| parent.kind() == "jsx_expression"),
                    );
                }
                "script_element" => self.collect_script_comments(file, source, node),
                _ => {
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                }
            }
        }
    }

    fn collect_script_comments(&mut self, file: &str, source: &[u8], script: Node<'_>) {
        let Some(range) =
            super::VulnerabilityScanner::executable_inline_script_range(script, source)
        else {
            return;
        };
        if has_marker(&source[range.start_byte..range.end_byte]) {
            let _ = super::parser_helper::with_local_embedded_javascript_parser(|parser| {
                let tree = parser.parse_range(source, range)?;
                self.collect_nodes(file, source, tree.root_node());
                Ok(())
            });
        }
    }

    fn add_comment(
        &mut self,
        file: &str,
        source: &[u8],
        start: usize,
        end: usize,
        line: usize,
        jsx: bool,
    ) -> bool {
        let Ok(comment) = std::str::from_utf8(&source[start..end]) else {
            return false;
        };
        let Some(directive) =
            comment_body(comment).and_then(|body| body.trim().strip_prefix(MARKER))
        else {
            return false;
        };
        let Some(selectors) = parse_directive(directive).filter(|_| !comment.contains('\n')) else {
            log::warn!("{file}:{line}: malformed sighthound suppression");
            return false;
        };
        let target = target_line(source, start, end, line, jsx);
        self.lines.entry(target).or_default().extend(selectors);
        true
    }

    pub(crate) fn matches(&self, line: usize, id: Option<&str>) -> bool {
        self.lines.get(&line).is_some_and(|selectors| selectors.iter().any(|rule| rule.matches(id)))
    }
}

fn has_marker(source: &[u8]) -> bool {
    source.windows(MARKER.len()).any(|window| window == MARKER.as_bytes())
}

fn comment_body(comment: &str) -> Option<&str> {
    for (start, end) in
        [("<!--", "-->"), ("/*", "*/"), ("//", ""), ("--", ""), ("#", ""), (";", "")]
    {
        if let Some(body) = comment.strip_prefix(start) {
            return body.strip_suffix(end);
        }
    }
    None
}

fn target_line(source: &[u8], start: usize, end: usize, line: usize, jsx: bool) -> usize {
    let before = source[..start].rsplit(|&b| b == b'\n').next().unwrap_or_default().trim_ascii();
    let after = source[end..].split(|&b| b == b'\n').next().unwrap_or_default().trim_ascii();
    line + usize::from(
        (before.is_empty() && after.is_empty()) || (jsx && before == b"{" && after == b"}"),
    )
}

// SQL search uses a placeholder tree, so recognize SQL comments and quotes separately.
fn collect_sql_comments(
    source: &[u8],
    backslash_escapes: bool,
    mut record: impl FnMut(usize, usize, usize),
) {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"--[^\r\n]*|/\*|[\x27\x22\x60\x5B]|\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$").unwrap()
    });
    let mut offset = 0;
    let mut line = 1;
    while let Some(token) = TOKEN.find_at(source, offset) {
        let start = token.start();
        let tail = &source[token.end()..];
        line += source[offset..start].iter().filter(|&&b| b == b'\n').count();
        let (end, comment) = match token.as_bytes() {
            b"/*" => (token.end() + sql_block_end(tail), true),
            text if text.starts_with(b"--") => (token.end(), true),
            text if text.starts_with(b"$") => {
                let end = tail.windows(text.len()).position(|candidate| candidate == text);
                (end.map_or(source.len(), |end| token.end() + end + text.len()), false)
            }
            text => (token.end() + sql_quote_end(tail, text[0], backslash_escapes), false),
        };
        if comment {
            record(start, end, line);
        }
        line += source[start..end].iter().filter(|&&b| b == b'\n').count();
        offset = end;
    }
}

fn sql_block_end(source: &[u8]) -> usize {
    let mut depth = 1;
    let mut offset = 0;
    while let Some(pair) = source.get(offset..offset + 2) {
        match pair {
            b"/*" => depth += 1,
            b"*/" => depth -= 1,
            _ => {
                offset += 1;
                continue;
            }
        }
        offset += 2;
        if depth == 0 {
            return offset;
        }
    }
    source.len()
}

fn sql_quote_end(source: &[u8], opener: u8, backslash_escapes: bool) -> usize {
    let closer = if opener == b'[' { b']' } else { opener };
    let mut bytes = source.iter().copied().enumerate().peekable();
    while let Some((offset, byte)) = bytes.next() {
        if byte == b'\\' && backslash_escapes && opener != b'[' {
            bytes.next();
        } else if byte == closer && bytes.next_if(|&(_, next)| next == closer).is_none() {
            return offset + 1;
        }
    }
    source.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "html", feature = "javascript"))]
    use crate::parser::LanguageParser;

    #[test]
    fn sql_comments_skip_strings_and_nested_comment_text() {
        let source = b"SELECT '-- sighthound: ignore[*]';\n\
            -- sighthound: ignore[sql-001]\n\
            SELECT 'x' || 'y';\n\
            SELECT $tag$\n\
            -- sighthound: ignore[*]\n\
            $tag$;\n\
            /* example /* sighthound: ignore[*] */ */ SELECT 1;\n\
            SELECT 1; /* sighthound: ignore[*] */\n";
        let suppressions = InlineSuppressions::for_trees("app.sql", source, &[], "sql");
        assert_eq!(suppressions.lines.keys().copied().collect::<Vec<_>>(), [3, 8]);
        assert!(suppressions.matches(3, Some("sql-001")));
        assert!(!suppressions.matches(3, Some("sql-002")));
        assert!(suppressions.matches(8, None));
    }

    #[test]
    fn sql_ambiguous_string_escapes_cannot_enable_a_suppression() {
        let source = b"SELECT '\\' AS x, '\n-- sighthound: ignore[*]\ntext';\n";
        let suppressions = InlineSuppressions::for_trees("app.sql", source, &[], "sql");
        assert!(suppressions.lines.is_empty());
    }

    #[cfg(all(feature = "html", feature = "javascript"))]
    #[test]
    fn html_and_embedded_script_use_native_comments() {
        let source = b"<!-- sighthound: ignore[*] -->\n\
            <div></div>\n\
            <script>\n\
            const sample = '/* sighthound: ignore[*] */';\n\
            /* sighthound: ignore[js-001, js-003..js-005] */\n\
            call();\n\
            call(); // sighthound: ignore[*]\n\
            </script>\n";
        let tree = LanguageParser::new("html").unwrap().parse(source).unwrap();
        let suppressions = InlineSuppressions::for_trees("app.html", source, &[tree], "html");
        assert_eq!(suppressions.lines.keys().copied().collect::<Vec<_>>(), [2, 6, 7]);
        assert!(suppressions.matches(6, Some("js-004")));
        assert!(!suppressions.matches(6, Some("other-004")));
        assert!(!suppressions.matches(6, Some("js-006")));
    }
}
