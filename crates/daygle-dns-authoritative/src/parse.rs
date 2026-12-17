//! A small, forgiving parser for BIND-style zone files.
//!
//! Supported syntax:
//! - `$ORIGIN example.com.` and `$TTL 3600`
//! - records with optional TTL and class, in either order: `www 300 IN A
//!   192.0.2.1` and `www IN 300 A 192.0.2.1`
//! - `@` as the origin shorthand
//! - `;` comments and blank lines
//! - parentheses `(` `)` for multi-line RDATA
//! - quoted strings for TXT records
//!
//! The parser returns [`crate::model::RecordInput`] values which can be fed
//! into [`crate::store::ZoneStore::replace_records`].

use crate::model::RecordInput;
use daygle_dns_core::error::{DaygleError, Result};

/// Parse a zone file into record inputs (owners made absolute against
/// `$ORIGIN`, lowercase).
pub fn parse_zone_file(text: &str) -> Result<Vec<RecordInput>> {
    let mut records = Vec::new();
    let mut origin = String::new();
    let mut default_ttl: u32 = 3600;

    let logical_lines = logical_lines(text);
    let mut last_owner = String::new();

    for raw in logical_lines {
        // Keep leading whitespace: it marks continuation lines. Only trim the
        // trailing whitespace and skip blanks/comments.
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with(';') {
            continue;
        }

        // Directives (allow optional leading whitespace): the keyword is a
        // whole token, so `$TTLX` is not `$TTL`.
        let (keyword, argument) = split_first(line);
        match keyword.as_deref().map(str::to_ascii_uppercase).as_deref() {
            Some("$ORIGIN") => {
                origin = argument.trim().trim_end_matches('.').to_ascii_lowercase();
                continue;
            }
            Some("$TTL") => {
                default_ttl = argument
                    .trim()
                    .parse()
                    .map_err(|_| DaygleError::InvalidRecord(format!("bad $TTL in '{line}'")))?;
                continue;
            }
            Some("$INCLUDE") => {
                return Err(DaygleError::InvalidRecord(format!(
                    "$INCLUDE is not supported: '{}'",
                    argument.trim()
                )));
            }
            Some(other) if other.starts_with('$') => {
                return Err(DaygleError::InvalidRecord(format!(
                    "unsupported directive in '{line}'"
                )));
            }
            _ => {}
        }

        let (owner, mut rest) = split_owner(line, &origin, &last_owner)?;
        last_owner = owner.clone();

        // Optional TTL and class, in either order (RFC 1035 §5.1 allows
        // `www IN 300 A ...` as well as `www 300 IN A ...`), then TYPE RDATA.
        let mut ttl = default_ttl;
        let mut saw_ttl = false;
        let mut saw_class = false;
        loop {
            let (first, remainder) = split_first(&rest);
            let Some(token) = first else {
                break;
            };
            if token.chars().all(|c| c.is_ascii_digit()) {
                if saw_ttl {
                    return Err(DaygleError::InvalidRecord(format!(
                        "duplicate TTL in '{line}'"
                    )));
                }
                saw_ttl = true;
                // A value past u32 is an error, not a silent fallback.
                ttl = token
                    .parse()
                    .map_err(|_| DaygleError::InvalidRecord(format!("bad TTL in '{line}'")))?;
                rest = remainder;
            } else if matches!(
                token.to_ascii_uppercase().as_str(),
                "IN" | "CH" | "HS" | "CLASS1" | "CLASS3" | "CLASS4"
            ) {
                if saw_class {
                    return Err(DaygleError::InvalidRecord(format!(
                        "duplicate class in '{line}'"
                    )));
                }
                saw_class = true;
                rest = remainder;
            } else {
                break;
            }
        }

        let (rtype, rdata) = rest
            .split_once(char::is_whitespace)
            .ok_or_else(|| DaygleError::InvalidRecord(format!("missing rdata in '{line}'")))?;
        let rtype = rtype.trim().to_ascii_uppercase();
        let content = rdata.trim().to_string();

        records.push(RecordInput {
            name: owner,
            rtype,
            content,
            ttl,
            priority: 0,
            disabled: false,
        });
    }

    Ok(records)
}

/// Split `owner [ttl] [class] type rdata`, returning (owner, rest).
fn split_owner(line: &str, origin: &str, last_owner: &str) -> Result<(String, String)> {
    // A line that starts with whitespace inherits the previous owner.
    if line.starts_with(char::is_whitespace) {
        let rest = line.trim_start();
        if last_owner.is_empty() {
            return Err(DaygleError::InvalidRecord(
                "continuation line without a previous owner".to_string(),
            ));
        }
        return Ok((last_owner.to_string(), rest.to_string()));
    }

    let (owner, rest) = line
        .split_once(char::is_whitespace)
        .ok_or_else(|| DaygleError::InvalidRecord(format!("cannot parse '{line}'")))?;
    let owner = owner.trim().to_ascii_lowercase();

    let owner = if owner == "@" {
        if origin.is_empty() {
            return Err(DaygleError::InvalidRecord(
                "@ used before $ORIGIN was set".to_string(),
            ));
        }
        origin.to_string()
    } else if let Some(absolute) = owner.strip_suffix('.') {
        absolute.to_string()
    } else if origin.is_empty() || owner == origin || owner.ends_with(&format!(".{origin}")) {
        // Already at or under the origin (forgiving: written without its
        // trailing dot), or there is none to add.
        owner
    } else {
        // Relative: append the origin.
        format!("{owner}.{origin}")
    };

    Ok((owner, rest.trim_start().to_string()))
}

/// Split the first whitespace-delimited token from the rest.
fn split_first(s: &str) -> (Option<String>, String) {
    let s = s.trim_start();
    match s.split_once(char::is_whitespace) {
        Some((first, rest)) => (Some(first.to_string()), rest.trim_start().to_string()),
        None => {
            if s.is_empty() {
                (None, String::new())
            } else {
                (Some(s.to_string()), String::new())
            }
        }
    }
}

/// Combine physical lines, honoring parentheses and stripping comments.
/// Quoted strings are kept as written: a `;`, `(` or `)` inside one is data,
/// and a backslash escapes the next character (`\"` does not end a string).
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;

    for line in text.lines() {
        if depth > 0 {
            // Physical lines inside parentheses are separate tokens.
            current.push(' ');
        }
        let mut in_quotes = false;
        let mut chars = line.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    current.push(ch);
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                '"' => {
                    in_quotes = !in_quotes;
                    current.push(ch);
                }
                _ if in_quotes => current.push(ch),
                ';' => break,
                '(' => {
                    depth += 1;
                    current.push(' ');
                }
                ')' => {
                    depth = depth.saturating_sub(1);
                    current.push(' ');
                }
                _ => current.push(ch),
            }
        }

        if depth == 0 {
            // Preserve leading whitespace (it marks continuation lines) but
            // drop trailing whitespace.
            let trimmed = current.trim_end();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            current.clear();
        }
    }
    let remaining = current.trim_end();
    if !remaining.is_empty() {
        out.push(remaining.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_and_class_can_appear_once_in_either_order() {
        for fields in ["IN 300", "300 IN"] {
            let line = format!("www.example.com. {fields} A 192.0.2.1");
            assert_eq!(parse_zone_file(&line).unwrap()[0].ttl, 300);
        }
        for fields in ["300 IN 400", "IN 300 IN", "IN 4294967296"] {
            let line = format!("www.example.com. {fields} A 192.0.2.1");
            assert!(parse_zone_file(&line).is_err(), "{line}");
        }
    }

    #[test]
    fn parses_simple_zone() {
        let text = r#"
$ORIGIN example.com.
$TTL 3600
@    IN SOA ns1.example.com. admin.example.com. 1 3600 600 86400 3600
     IN NS  ns1.example.com.
ns1  IN A   192.0.2.1
www  IN A   192.0.2.2
mail IN MX  10 mail.example.com.
txt  IN TXT "hello world"
"#;
        let records = parse_zone_file(text).unwrap();
        assert_eq!(records.len(), 6);

        let soa = records.iter().find(|r| r.rtype == "SOA").unwrap();
        assert_eq!(soa.name, "example.com");

        let ns = records.iter().find(|r| r.rtype == "NS").unwrap();
        assert_eq!(ns.name, "example.com"); // inherited owner

        let www = records
            .iter()
            .find(|r| r.rtype == "A" && r.name == "www.example.com")
            .unwrap();
        assert_eq!(www.content, "192.0.2.2");
        assert_eq!(www.ttl, 3600);

        let mx = records.iter().find(|r| r.rtype == "MX").unwrap();
        assert_eq!(mx.content, "10 mail.example.com.");
    }

    #[test]
    fn handles_multiline_rdata() {
        let text = r#"
$ORIGIN example.com.
example.com. IN TXT (
    "line one"
    "line two"
)
"#;
        let records = parse_zone_file(text).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].content.contains("line one"));
    }

    #[test]
    fn comments_are_stripped() {
        let text = "$ORIGIN example.com.\nwww 60 IN A 192.0.2.9 ; a comment\n";
        let records = parse_zone_file(text).unwrap();
        assert_eq!(records[0].content, "192.0.2.9");
        assert_eq!(records[0].ttl, 60);
    }

    #[test]
    fn quoted_strings_keep_parentheses_semicolons_and_escapes() {
        let text = r#"$ORIGIN example.com.
txt IN TXT "a (b) ; c" "say \"hi\" ; ok" ; real comment
multi IN TXT ( "one"
"two" )
"#;
        let records = parse_zone_file(text).unwrap();
        assert_eq!(records[0].content, r#""a (b) ; c" "say \"hi\" ; ok""#);
        assert_eq!(records[1].content, r#""one" "two""#);
    }

    #[test]
    fn directives_are_whole_words_and_origins_ignore_case() {
        assert!(parse_zone_file(
            "$TTLX 60
"
        )
        .is_err());
        let text = "$ORIGIN Example.COM.
WWW.EXAMPLE.COM 60 IN A 192.0.2.1
Mail 60 IN A 192.0.2.2
";
        let records = parse_zone_file(text).unwrap();
        assert_eq!(records[0].name, "www.example.com");
        assert_eq!(records[1].name, "mail.example.com");
    }

    #[test]
    fn apex_owner_without_trailing_dot_is_not_doubled() {
        let text = "$ORIGIN example.com.\nExample.COM 60 IN A 192.0.2.1\nwww 60 IN A 192.0.2.2\n";
        let records = parse_zone_file(text).unwrap();
        assert_eq!(records[0].name, "example.com");
        assert_eq!(records[1].name, "www.example.com");
    }
}
