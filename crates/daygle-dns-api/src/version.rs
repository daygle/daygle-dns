//! Versions of the settings, DNS records, console accounts and other items
//! saved on their own, so that a client which read one, worked on it and saves
//! it again does not undo a change made in between.
//!
//! They are answered with an `ETag`. A save that sends it back as `If-Match`
//! is refused with `412` when what it replaces is no longer that.
//! Without the header a save is unconditional, as it always was.

use std::sync::OnceLock;

use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use daygle_dns_core::error::DaygleError;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The version of `settings` (or of one item), a quoted `ETag` value.
///
/// It covers the secrets the API never shows, so it is keyed: a plain digest
/// would let anyone who may read the redacted settings test guesses at a
/// password. The key is made at startup, so a restart changes every version;
/// that only makes a client read the settings again.
fn version_of(settings: &impl Serialize) -> Result<String, serde_json::Error> {
    Ok(format!("\"{}\"", of(settings)?))
}

/// The version of `value` as plain text.
pub(crate) fn of(value: &impl Serialize) -> Result<String, serde_json::Error> {
    static KEY: OnceLock<String> = OnceLock::new();
    // Through a `Value`: its maps are ordered, so equal settings always
    // serialize alike.
    let json = serde_json::to_vec(&serde_json::to_value(value)?)?;
    let mut hash = Sha256::new();
    hash.update(KEY.get_or_init(crate::random_hex::<32>));
    hash.update(json);
    Ok(hash.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Mark `response` as carrying this version of `settings`.
pub(crate) fn tagged(mut response: Response, settings: &impl Serialize) -> Response {
    if let Some(value) = version_of(settings)
        .ok()
        .and_then(|v| HeaderValue::from_str(&v).ok())
    {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

/// Refuse a save whose `If-Match` does not name the version of `current`,
/// the settings it is about to replace. Call it with the lock that settings
/// are written under held.
pub(crate) fn check(headers: &HeaderMap, current: &impl Serialize) -> Result<(), Response> {
    if matches(headers, current) {
        return Ok(());
    }
    Err(crate::handlers::map_err(DaygleError::Changed(
        "what this saves".to_string(),
    )))
}

/// Whether `If-Match` names the version of `current`, or is not there.
pub(crate) fn matches(headers: &HeaderMap, current: &impl Serialize) -> bool {
    let mut sent = headers.get_all(header::IF_MATCH).iter().peekable();
    if sent.peek().is_none() {
        return true;
    }
    let version = version_of(current).unwrap_or_default();
    sent.filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        // A proxy that compresses answers marks their tags weak.
        .map(|tag| tag.trim().trim_start_matches("W/"))
        .any(|tag| tag == "*" || tag == version)
}

/// Whether `If-None-Match: *` asks only to add an item, not to replace one.
pub(crate) fn only_new(headers: &HeaderMap) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .is_some_and(|v| v.as_bytes().trim_ascii() == b"*")
}

/// [`matches`] for the store, which asks once it holds the lock: `version`
/// gives what the version of an item is made of.
pub(crate) fn guard<'a, T, V: Serialize>(
    headers: &'a HeaderMap,
    version: impl Fn(&T) -> V + 'a,
) -> impl Fn(&T) -> bool + 'a {
    move |now| matches(headers, &version(now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use std::collections::HashMap;

    fn sent(tags: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for tag in tags {
            headers.append(header::IF_MATCH, tag.parse().unwrap());
        }
        headers
    }

    #[test]
    fn only_the_version_in_force_may_be_replaced() {
        let current = HashMap::from([("a", 1), ("b", 2), ("c", 3)]);
        let response = tagged(StatusCode::OK.into_response(), &current);
        let tag = response.headers()[header::ETAG].to_str().unwrap();
        // Equal settings have one version, however their maps are ordered.
        let same = HashMap::from([("c", 3), ("b", 2), ("a", 1)]);

        assert!(check(&HeaderMap::new(), &current).is_ok());
        assert!(check(&sent(&[tag]), &same).is_ok());
        assert!(check(&sent(&[&format!("W/{tag}")]), &current).is_ok());
        assert!(check(&sent(&["\"other\"", tag]), &current).is_ok());
        assert!(check(&sent(&[&format!("\"other\", {tag}")]), &current).is_ok());
        assert!(check(&sent(&["*"]), &current).is_ok());

        let changed = HashMap::from([("a", 1), ("b", 2), ("c", 4)]);
        let refused = check(&sent(&[tag]), &changed).unwrap_err();
        assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
        assert!(check(&sent(&["\"\""]), &current).is_err());
        assert!(check(&sent(&[""]), &current).is_err());
    }
}
