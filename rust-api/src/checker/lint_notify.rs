//! Notification lint (REQ-1218): PR titles, bodies and commit messages must not create GitHub notifications or
//! cross-repo backlinks toward upstream. Mirrors `checker/src/lint-notify.ts` in linear time (`O(L)`).
use super::issues::{Issue, err};
use regex::Regex;
use std::{collections::HashSet, sync::LazyLock};

/// Normalize CRLF / lone CR to LF (bodies edited on github.com carry CRLF line ends).
fn normalize_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

/// Mask closed CommonMark fenced code blocks with spaces (keeping `\n` positions).
/// Unclosed fences fail closed (not masked to EOF) so bare `@mentions` or upstream backlinks cannot hide behind a stray `` ``` ``.
fn mask_fenced_code(text: &str) -> String {
    static OPEN_FENCE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^ {0,3}(`{3,}|~{3,})([^\n]*)$").unwrap());
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    let mut i = 0;
    while i < lines.len() {
        let Some(m) = OPEN_FENCE.captures(&lines[i]) else {
            i += 1;
            continue;
        };
        let open = &m[1];
        let info = &m[2];
        let ch = open.as_bytes()[0];
        if ch == b'`' && info.contains('`') {
            i += 1;
            continue;
        }
        let open_len = open.len();
        let is_close = |line: &str| {
            let trimmed = line.strip_prefix("   ").or_else(|| line.strip_prefix("  ")).or_else(|| line.strip_prefix(' ')).unwrap_or(line);
            let run = trimmed.bytes().take_while(|b| *b == ch).count();
            run >= open_len && trimmed[run..].bytes().all(|b| b == b' ' || b == b'\t')
        };
        let Some(close_idx) = ((i + 1)..lines.len()).find(|&j| is_close(&lines[j])) else {
            i += 1;
            continue;
        };
        for line in &mut lines[i..=close_idx] {
            *line = " ".repeat(line.chars().count());
        }
        i = close_idx + 1;
    }
    lines.join("\n")
}

fn is_block_interrupt(s: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^ {0,3}(?:`{3,}[^`\n]*(?:\n|$)|~{3,}|#{1,6}(?:[ \t]|\n|$)|>|[*-+][ \t]|[0-9]{1,9}\.[ \t])").unwrap()
    });
    RE.is_match(s)
}

/// Replace fenced code blocks and inline code spans with spaces, keeping line/column positions (linear-time `O(L)`).
pub fn mask_code(text: &str) -> String {
    let out = mask_fenced_code(text);
    let mut chars: Vec<char> = out.chars().collect();
    let len = chars.len();
    let mut i = 0;
    while i < len {
        if chars[i] != '`' {
            i += 1;
            continue;
        }
        let mut ticks = 0;
        while i + ticks < len && chars[i + ticks] == '`' {
            ticks += 1;
        }
        let mut j = i + ticks;
        let mut found: Option<usize> = None;
        while j < len {
            if chars[j] == '\n' {
                let mut k = j + 1;
                while k < len && (chars[k] == ' ' || chars[k] == '\t') {
                    k += 1;
                }
                if k >= len || chars[k] == '\n' {
                    break;
                }
                let next_end = (j + 1 + 256).min(len);
                let next_slice: String = chars[j + 1..next_end].iter().collect();
                if is_block_interrupt(&next_slice) {
                    break;
                }
            }
            if chars[j] == '`' {
                let mut close = 0;
                while j + close < len && chars[j + close] == '`' {
                    close += 1;
                }
                if close == ticks {
                    found = Some(j + close);
                    break;
                }
                j += close;
                continue;
            }
            j += 1;
        }
        if let Some(end) = found {
            for ch in &mut chars[i..end] {
                if *ch != '\n' {
                    *ch = ' ';
                }
            }
            i = end;
        } else {
            i += ticks;
        }
    }
    chars.into_iter().collect()
}

/// In DCO and co-author trailer lines the `<email>` part is allowed (REQ-1218); require strict email syntax so mentions cannot hide inside `<...>`.
fn mask_trailer_emails(text: &str) -> String {
    static TRAILER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?im)^((?:Signed-off-by|Co-Authored-By):[^<\n]*)(<[^<>\s@]+@[^<>\s]+>)").unwrap()
    });
    TRAILER.replace_all(text, |caps: &regex::Captures| {
        format!("{}{}", &caps[1], " ".repeat(caps[2].chars().count()))
    }).into_owned()
}

fn line_of(text: &str, byte_idx: usize) -> usize {
    text.as_bytes()[..byte_idx].iter().filter(|&&b| b == b'\n').count() + 1
}

fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Linear-time scan matching `checker/src/lint-notify.ts`'s `MENTION`:
/// `/(?<![\w@./\\+-])@([A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38})(?:\/[A-Za-z0-9_.-]+)?(?![\w@-])/g`
fn find_mentions(text: &str) -> Vec<(usize, &str)> {
    let b = text.as_bytes();
    let len = b.len();
    let mut out = vec![];
    let mut i = 0;
    while i < len {
        if b[i] != b'@' {
            i += 1;
            continue;
        }
        let left_blocked = i > 0 && {
            let prev = b[i - 1];
            is_ascii_word(prev) || matches!(prev, b'@' | b'.' | b'/' | b'\\' | b'+' | b'-')
        };
        if left_blocked || i + 1 >= len || !b[i + 1].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        // Username: 1..=39 chars, first is alphanumeric, subsequent are alphanumeric or `-` followed by alphanumeric.
        let mut end = i + 2;
        let max_user_end = (i + 1 + 39).min(len);
        while end < max_user_end {
            if b[end].is_ascii_alphanumeric() {
                end += 1;
            } else if b[end] == b'-' && end + 1 < len && b[end + 1].is_ascii_alphanumeric() {
                end += 1;
            } else {
                break;
            }
        }
        // Optional `/team` slug: `(?:/[A-Za-z0-9_.-]+)?`
        if end < len && b[end] == b'/' {
            let mut team_end = end + 1;
            while team_end < len && (b[team_end].is_ascii_alphanumeric() || matches!(b[team_end], b'_' | b'.' | b'-')) {
                team_end += 1;
            }
            if team_end > end + 1 {
                end = team_end;
            }
        }
        let right_blocked = end < len && {
            let next = b[end];
            is_ascii_word(next) || next == b'@' || next == b'-'
        };
        if !right_blocked {
            out.push((i, &text[i..end]));
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// Lint PR text (`PR title`, `PR body`, commit messages) for accidental GitHub notifications and cross-repo backlinks (REQ-1218, protocol F5).
pub fn lint_notifications(text: &str, where_field: &str, upstream_orgs: &[String]) -> Vec<Issue> {
    static URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bhttps?://[^\s<>)\]]+").unwrap());
    static EXTERNAL_ACTIVITY_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^https?://(?:www\.)?github\.com\.?/+([^/\s]+)/[^/\s]+/(?:issues|pull|pulls|discussions|commit|commits)(?:/|[?#]|$)").unwrap()
    });
    static CROSS_REF_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+#[0-9]+").unwrap()
    });

    let mut out = vec![];
    let masked = mask_trailer_emails(&mask_code(&normalize_newlines(text)));
    let extra: HashSet<String> = upstream_orgs.iter().map(|o| o.to_lowercase()).collect();

    // Strip URLs in a single O(L) pass so their paths are not mistaken for mentions or cross-refs; check external issue/PR/discussion/commit URLs.
    let mut no_urls = String::with_capacity(masked.len());
    let mut last = 0;
    for m in URL_RE.find_iter(&masked) {
        no_urls.push_str(&masked[last..m.start()]);
        let url = m.as_str();
        if let Some(caps) = EXTERNAL_ACTIVITY_URL_RE.captures(url) {
            let owner = caps[1].to_lowercase();
            if owner != "shrincsnet" || extra.contains(&owner) {
                out.push(err(
                    where_field,
                    "notify.upstream-url",
                    format!("line {}: clickable upstream issue/PR URL {url} creates a backlink; put it in a code span", line_of(&masked, m.start())),
                ));
            }
        }
        for _ in url.chars() {
            no_urls.push(' ');
        }
        last = m.end();
    }
    no_urls.push_str(&masked[last..]);

    for (idx, mention) in find_mentions(&no_urls) {
        out.push(err(
            where_field,
            "notify.mention",
            format!("line {}: standalone mention {mention} would notify someone; put it in a code span", line_of(&no_urls, idx)),
        ));
    }
    let bytes = no_urls.as_bytes();
    for m in CROSS_REF_RE.find_iter(&no_urls) {
        let left_blocked = m.start() > 0 && {
            let prev = bytes[m.start() - 1];
            is_ascii_word(prev) || matches!(prev, b'/' | b'.' | b'-')
        };
        let right_blocked = m.end() < bytes.len() && is_ascii_word(bytes[m.end()]);
        if !left_blocked && !right_blocked {
            out.push(err(
                where_field,
                "notify.cross-ref",
                format!("line {}: {} autolinks an issue in another repository; put it in a code span", line_of(&no_urls, m.start()), m.as_str()),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> Vec<String> {
        lint_notifications(text, "PR body", &["SHRINCS".into(), "bitcoin".into()])
            .into_iter()
            .map(|i| i.rule)
            .collect()
    }

    #[test]
    fn mirrors_ts_notification_lint_cases() {
        assert_eq!(rules("thanks @alice for the hint"), ["notify.mention"]);
        assert_eq!(rules("@org/team please look"), ["notify.mention"]);
        assert_eq!(rules("see SHRINCS/shrincs-bip#29"), ["notify.cross-ref"]);
        assert_eq!(rules("see bitcoin/bips#2407"), ["notify.cross-ref"]);
        assert_eq!(rules("see https://github.com/SHRINCS/shrincs-bip/issues/29"), ["notify.upstream-url"]);
        assert_eq!(rules("see https://github.com/shrincs/shrincs-bip/pull/3/files"), ["notify.upstream-url"]);
        assert_eq!(rules("see https://github.com/bitcoin/bips/pull/2407"), ["notify.upstream-url"]);
        assert_eq!(rules("see https://github.com/bitcoin/bips/commit/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de"), ["notify.upstream-url"]);
        assert_eq!(rules("see https://github.com/pqc-workgroup/CHECKSIGMUX/issues/1"), ["notify.upstream-url"]);

        assert!(rules("Signed-off-by: A Person <a@example.org>").is_empty());
        assert_eq!(rules("Signed-off-by: A Person <@weird>"), ["notify.mention"]);
        assert!(rules("use `@[simp]` and `@alice` and `SHRINCS/shrincs-bip` issue 29 and `bitcoin/bips PR 2407`").is_empty());
        assert!(rules("`https://github.com/bitcoin/bips/pull/2407`").is_empty());
        assert!(rules("```\n@decorator\nSHRINCS/x#1\nhttps://github.com/bitcoin/bips/pull/2407\n```\n").is_empty());
        assert!(rules("pinned SHRINCS/shrincs-bip@0123456789abcdef0123456789abcdef01234567 ok").is_empty());
        assert!(rules("https://github.com/SHRINCS/shrincs-bip/blob/0123456789abcdef0123456789abcdef01234567/SHRINCS.md#L1").is_empty());
        assert!(rules("https://github.com/shrincsnet/shrincs.review/issues/123").is_empty());
        assert!(rules("mail me at bob@example.org").is_empty());

        let lf = "Intro.\n\n```\n@decorator\nSHRINCS/x#1\nhttps://github.com/bitcoin/bips/pull/2407\n```\n\nSee `a\n\nb` @alice\n";
        assert_eq!(rules(lf), ["notify.mention"]);
        assert_eq!(rules(&lf.replace('\n', "\r\n")), ["notify.mention"]);
        assert_eq!(rules(&lf.replace('\n', "\r")), ["notify.mention"]);
        assert!(lint_notifications("```\r\nx\r\n```\r\n@bob", "PR body", &[])[0].message.starts_with("line 4:"));
        assert_eq!(rules("an unmatched ` tick\n  \n@alice see this\nand a later ` tick"), ["notify.mention"]);
        assert_eq!(rules("an unmatched ` tick\n\t\n@alice see this\nand a later ` tick"), ["notify.mention"]);
        assert!(rules("the handle `@alice\nis` quoted").is_empty());
        assert_eq!(mask_code("a `b` c\n```\nx\n```\nd").split('\n').count(), 5);
        assert!(rules("Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>").is_empty());
        assert_eq!(rules("Co-Authored-By: A Person <@weird>"), ["notify.mention"]);
        // Unclosed fence fails closed (does not hide mention).
        assert_eq!(rules("```\n@alice\n"), ["notify.mention"]);
        // Backtick in info string is inline code, not a fence.
        assert_eq!(rules("```foo`bar\n@alice\n```\n"), ["notify.mention"]);
    }
}
