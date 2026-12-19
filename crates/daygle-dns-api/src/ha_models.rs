//! Optional one-way archival copies. Staged data never enters a model loader.
use crate::{ha, handlers::run_blocking, AppState};
use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAX: usize = 128 * 1024 * 1024;
const FILES: [&str; 2] = ["learned.bin", "learned-detector.bin"];

#[derive(serde::Deserialize)]
pub(crate) struct ModelQuery {
    name: String,
    #[serde(default)]
    known: String,
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("expected a regular model file"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > MAX {
        return Err(io::Error::other("invalid model size"));
    }
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    ha::hex(&ha::sha256(bytes))
}

pub(crate) async fn get_model(
    State(state): State<AppState>,
    Query(query): Query<ModelQuery>,
) -> Response {
    let config = state.config.load_full();
    if !config.ha.is_primary() || !config.ha.sync_models {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(ai) = state.ai.as_ref() else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let path = match query.name.as_str() {
        "learned.bin" => ai.learned_model_path(),
        "learned-detector.bin" => ai.learned_detector_path(),
        _ => return StatusCode::BAD_REQUEST.into_response(),
    }
    .to_owned();
    run_blocking(move || match read(&path) {
        Ok(bytes) => {
            let hash = digest(&bytes);
            if query.known == hash {
                return StatusCode::NOT_MODIFIED.into_response();
            }
            (
                [
                    (header::ETAG, format!("\"{hash}\"")),
                    (header::CACHE_CONTROL, "no-store".into()),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => StatusCode::NO_CONTENT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    })
    .await
}

fn stage(path: &Path, bytes: &[u8], expected: &str) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX || digest(bytes) != expected {
        return Err(io::Error::other("model size or checksum mismatch"));
    }
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("missing staging directory"))?;
    std::fs::create_dir_all(dir)?;
    if !dir.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("invalid staging directory"));
    }
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}

async fn fetch(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    path: PathBuf,
    name: &str,
) -> Result<&'static str, String> {
    let local = path.clone();
    let known = run_blocking(move || read(&local).map(|b| digest(&b)).unwrap_or_default()).await;
    let mut response = client
        .get(format!(
            "{base}/api/ha/sync/models?name={name}&known={known}"
        ))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| "model request failed")?;
    match response.status() {
        StatusCode::NOT_MODIFIED if !known.is_empty() => return Ok("current"),
        StatusCode::NO_CONTENT => return Ok("absent on primary"),
        StatusCode::OK => {}
        _ => return Err(format!("model request returned {}", response.status())),
    }
    let hash = response
        .headers()
        .get(header::ETAG)
        .and_then(|h| h.to_str().ok())
        .ok_or("missing model checksum")?
        .trim_matches('"')
        .to_owned();
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "model transfer interrupted")?
    {
        if chunk.len() > MAX - data.len() {
            return Err("oversized model".into());
        }
        data.extend_from_slice(&chunk);
    }
    run_blocking(move || stage(&path, &data, &hash))
        .await
        .map_err(|e| e.to_string())?;
    Ok("staged")
}

// One transfer per hour, or on explicit sync. Never delay DHCP lease exchange.
pub(crate) fn schedule(
    state: &AppState,
    client: reqwest::Client,
    base: String,
    token: String,
    force: bool,
) {
    let Ok(mut job) = state.ha.model_job.clone().try_lock_owned() else {
        return;
    };
    if !force && job.is_some_and(|at| at.elapsed() < Duration::from_secs(3600)) {
        return;
    }
    let state = state.clone();
    let config = state.config.load_full();
    let dir = Path::new(&config.authoritative.database).with_extension("ha-models");
    *state.ha.models.lock() = "Checking trained models".into();
    tokio::spawn(async move {
        let mut statuses = Vec::new();
        for name in FILES {
            if state.config.load().ha != config.ha {
                return;
            }
            let result = fetch(&client, &base, &token, dir.join(name), name).await;
            statuses.push(format!(
                "{name} — {}",
                result
                    .map(str::to_owned)
                    .unwrap_or_else(|e| format!("failed ({e})"))
            ));
        }
        if state.config.load().ha == config.ha {
            *state.ha.models.lock() = statuses.join(", ");
            *job = Some(Instant::now());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn corrupt_transfer_preserves_previous_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("staging").join(FILES[0]);
        stage(&path, b"first", &digest(b"first")).unwrap();
        assert!(stage(&path, b"bad", &digest(b"second")).is_err());
        assert_eq!(read(&path).unwrap(), b"first");
        stage(&path, b"second", &digest(b"second")).unwrap();
        assert_eq!(read(&path).unwrap(), b"second");
    }
}
