//! Versions of the settings, DNS records, console accounts and other items
//! saved on their own, so that a client which read one, worked on it and saves
//! it again does not undo a change made in between.
//!
//! They are answered with an `ETag`. A save that sends it back as `If-Match`
//! is refused with `412` when what it replaces is no longer that.
//! Without the header a save is unconditional, as it always was, unless
//! `api.require_versions` is on (see [`required`]).

use std::sync::OnceLock;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use daygle_dns_authoritative::ZoneStore;
use daygle_dns_core::error::DaygleError;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::AppState;

/// What versions are keyed with. They cover the secrets the API never shows:
/// a plain digest would let anyone who may read the redacted settings test
/// guesses at a password.
static KEY: OnceLock<String> = OnceLock::new();

/// Use the key kept in `store`, making it on the first start, so that
/// versions outlive a restart: a page left open over one does not take every
/// stored secret for replaced. Without this, or when it fails, the key lasts
/// as long as the process.
pub fn use_kept_key(store: &ZoneStore) -> daygle_dns_core::Result<()> {
    let _ = KEY.set(kept_key(store)?);
    Ok(())
}

fn kept_key(store: &ZoneStore) -> daygle_dns_core::Result<String> {
    store.update_named_setting("version_key", |key: &mut String| {
        if key.is_empty() {
            *key = crate::random_hex::<32>();
        }
        Ok(())
    })
}

/// The version of `value` as plain text, an `ETag` value without its quotes.
pub(crate) fn of(value: &impl Serialize) -> Result<String, serde_json::Error> {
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
pub(crate) fn tagged(response: Response, settings: &impl Serialize) -> Response {
    tagged_as(response, of(settings).ok())
}

fn tagged_as(mut response: Response, version: Option<String>) -> Response {
    if let Some(value) = version.and_then(|v| HeaderValue::from_str(&format!("\"{v}\"")).ok()) {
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
    Err(changed())
}

/// The answer to a request that names another version.
pub(crate) fn changed() -> Response {
    crate::handlers::map_err(DaygleError::Changed("what this changes".to_string()))
}

/// Whether `If-Match` names the version of `current`, or is not there.
pub(crate) fn matches(headers: &HeaderMap, current: &impl Serialize) -> bool {
    names(headers, |tag| of(current).is_ok_and(|now| now == tag))
}

/// Whether `If-Match` has a version that `is_current`, or is not there.
fn names(headers: &HeaderMap, is_current: impl Fn(&str) -> bool) -> bool {
    let mut sent = headers.get_all(header::IF_MATCH).iter().peekable();
    if sent.peek().is_none() {
        return true;
    }
    sent.filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        // A proxy that compresses answers marks their tags weak.
        .map(|tag| tag.trim().trim_start_matches("W/"))
        .any(|tag| {
            let bare = tag.strip_prefix('"').and_then(|t| t.strip_suffix('"'));
            tag == "*" || bare.is_some_and(&is_current)
        })
}

/// The version of an item with two parts that change apart, such as an
/// account's profile and its credentials. Each action goes by what it touches,
/// so a change to the other part is not in its way.
pub(crate) struct Pair<A, B>(pub A, pub B);

/// The parts of a [`Pair`] that an action goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    First,
    Second,
    Both,
}

impl<A: Serialize, B: Serialize> Pair<A, B> {
    /// Mark `response` as carrying this version.
    pub(crate) fn tagged(&self, response: Response) -> Response {
        let version = of(&self.0).and_then(|first| Ok(format!("{first}.{}", of(&self.1)?)));
        tagged_as(response, version.ok())
    }

    /// Whether `If-Match` names the version of the parts in `by`, or is not
    /// there.
    pub(crate) fn matches(&self, headers: &HeaderMap, by: By) -> bool {
        let is = |sent: &str, now: Result<String, _>| now.is_ok_and(|now| now == sent);
        names(headers, |tag| {
            tag.split_once('.').is_some_and(|(first, second)| {
                (by == By::Second || is(first, of(&self.0)))
                    && (by == By::First || is(second, of(&self.1)))
            })
        })
    }

    /// [`check`] for the parts in `by`.
    #[allow(clippy::result_large_err)]
    pub(crate) fn check(&self, headers: &HeaderMap, by: By) -> Result<(), Response> {
        self.matches(headers, by).then_some(()).ok_or_else(changed)
    }
}

/// [`guard`] for a [`Pair`].
pub(crate) fn guard_pair<'a, T, A: Serialize, B: Serialize>(
    headers: &'a HeaderMap,
    by: By,
    version: impl Fn(&T) -> Pair<A, B> + 'a,
) -> impl Fn(&T) -> bool + 'a {
    move |now| version(now).matches(headers, by)
}

/// With `api.require_versions`, refuse with `428` a change that could undo
/// someone else's because it does not name the version it goes by.
/// `If-Match: *` says that any will do.
pub(crate) async fn required(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if state.config.load().api.require_versions && !req.headers().contains_key(header::IF_MATCH) {
        let method = req.method().as_str().to_ascii_lowercase();
        let path = req.extensions().get::<MatchedPath>();
        let path = path.map_or("", |p| p.as_str().trim_start_matches("/api"));
        if let Some(read) = crate::openapi::version_of(&method, path) {
            let adds = crate::openapi::ADDS.contains(&path);
            if !(adds && only_new(req.headers())) {
                let add = if adds {
                    " (or `If-None-Match: *` to add a new one)"
                } else {
                    ""
                };
                return crate::handlers::error_response(
                    StatusCode::PRECONDITION_REQUIRED,
                    format!(
                        "this server only takes changes that say what they go by \
                         (api.require_versions): send the ETag of GET /api{read} as If-Match{add}"
                    ),
                );
            }
        }
    }
    next.run(req).await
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

    #[test]
    fn an_action_goes_by_the_part_it_touches() {
        let read = Pair("profile", "password");
        let response = read.tagged(StatusCode::OK.into_response());
        let tag = response.headers()[header::ETAG].to_str().unwrap();
        let headers = sent(&[&format!("W/{tag}")]);
        let goes = |now: Pair<&str, &str>| {
            [By::First, By::Second, By::Both].map(|by| now.matches(&headers, by))
        };
        assert_eq!(goes(read), [true, true, true]);
        assert_eq!(goes(Pair("renamed", "password")), [false, true, false]);
        assert_eq!(goes(Pair("profile", "reset")), [true, false, false]);

        let now = Pair("profile", "password");
        assert!(now.matches(&HeaderMap::new(), By::Both));
        assert!(now.matches(&sent(&["*"]), By::Both));
        // One part alone is not a version.
        let half = format!("\"{}\"", of(&"profile").unwrap());
        assert!(!now.matches(&sent(&[&half]), By::First));
    }

    #[test]
    fn the_key_outlives_a_restart() {
        let store = ZoneStore::open(":memory:").unwrap();
        let key = kept_key(&store).unwrap();
        assert_eq!(key.len(), 64);
        assert_eq!(kept_key(&store).unwrap(), key);
        let other = ZoneStore::open(":memory:").unwrap();
        assert_ne!(kept_key(&other).unwrap(), key);
    }
}
