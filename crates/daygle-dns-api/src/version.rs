//! Versions of the saved settings, so that a client which read them, worked
//! on them and saves them again does not undo a change made in between.
//!
//! The settings are answered with an `ETag`. A save that sends it back as
//! `If-Match` is refused with `412` when the settings are no longer those.
//! Without the header a save is unconditional, as it always was.

use std::sync::OnceLock;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The version of `settings`, a quoted `ETag` value.
///
/// It covers the secrets the API never shows, so it is keyed: a plain digest
/// would let anyone who may read the redacted settings test guesses at a
/// password. The key is made at startup, so a restart changes every version;
/// that only makes a client read the settings again.
fn version_of(settings: &impl Serialize) -> Result<String, serde_json::Error> {
    static KEY: OnceLock<String> = OnceLock::new();
    // Through a `Value`: its maps are ordered, so equal settings always
    // serialize alike.
    let json = serde_json::to_vec(&serde_json::to_value(settings)?)?;
    let mut hash = Sha256::new();
    hash.update(KEY.get_or_init(crate::random_hex::<32>));
    hash.update(json);
    let hex: String = hash.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!("\"{hex}\""))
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
    let mut sent = headers.get_all(header::IF_MATCH).iter().peekable();
    if sent.peek().is_none() {
        return Ok(());
    }
    let version = version_of(current).unwrap_or_default();
    let matches = sent
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        // A proxy that compresses answers marks their tags weak.
        .map(|tag| tag.trim().trim_start_matches("W/"))
        .any(|tag| tag == "*" || tag == version);
    if matches {
        return Ok(());
    }
    Err(crate::handlers::error_response(
        StatusCode::PRECONDITION_FAILED,
        "the settings were changed since they were read: read them again and repeat the change",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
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
