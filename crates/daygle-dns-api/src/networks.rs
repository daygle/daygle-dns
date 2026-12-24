//! Named networks (Settings -> Networks): `LAN` = `192.168.1.0/24` and the
//! like, which network settings name instead of repeating the addresses.
//!
//! The networks are part of the configuration (`[[networks]]`, saved with
//! the other console settings), so the config check can tell a network name
//! from a typo. Renaming a network renames every reference to it; deleting
//! one that is still in use is refused, with the list of what uses it.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use daygle_dns_core::config::{DaygleConfig, NamedNetwork, RuntimeSettings};
use serde::Deserialize;

use crate::handlers::{error_response, map_err, rebuild_advanced_blocking, validate_config_update};
use crate::{version, AppState};

/// Where the network `name` is used: config settings and stored ones, each
/// once (a domain may have several split-horizon entries for a network).
fn users(
    state: &AppState,
    config: &DaygleConfig,
    name: &str,
) -> daygle_dns_core::error::Result<Vec<String>> {
    let mut users = config.network_users(name);
    users.extend(state.catalog.store().network_users(name)?);
    let mut seen = std::collections::HashSet::new();
    users.retain(|user| seen.insert(user.clone()));
    Ok(users)
}

/// `GET /api/networks`: the built-in and configured networks, each with
/// what uses it.
pub async fn list_networks(State(state): State<AppState>) -> Response {
    crate::handlers::run_blocking(move || {
        let config = state.config.load_full();
        let builtin = daygle_dns_core::config::builtin_networks();
        let networks: Vec<serde_json::Value> = config
            .all_networks()
            .into_iter()
            .map(|n| {
                let is_builtin = builtin.iter().any(|b| b.name == n.name);
                serde_json::json!({
                    "used_by": users(&state, &config, &n.name).unwrap_or_else(|e| {
                        state.logs.warn(
                            "api",
                            format!("cannot list where network '{}' is used: {e}", n.name),
                        );
                        config.network_users(&n.name)
                    }),
                    "builtin": is_builtin,
                    "name": n.name,
                    "cidrs": n.cidrs,
                    "description": n.description,
                })
            })
            .collect();
        Json(serde_json::json!({ "networks": networks })).into_response()
    })
    .await
}

/// `GET /api/networks/{name}`: one configured network, with the version
/// `POST` takes as `If-Match`.
pub async fn get_network(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    let config = state.config.load();
    match config
        .networks
        .iter()
        .find(|n| n.name.eq_ignore_ascii_case(name.trim()))
    {
        Some(network) => version::tagged(Json(network).into_response(), network),
        None => error_response(StatusCode::NOT_FOUND, format!("no network named '{name}'")),
    }
}

/// Body for `POST /api/networks`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkInput {
    /// The network being edited (absent for a new one); a different `name`
    /// renames it and every reference to it.
    #[serde(default)]
    pub original_name: Option<String>,
    pub name: String,
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub description: String,
}

/// `POST /api/networks`: add a network, or change (and rename) one.
pub async fn save_network(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<NetworkInput>,
) -> Response {
    let _config_write = state.config_write.lock().await;
    let old = state.config.load_full();
    let network = NamedNetwork {
        name: input.name.trim().to_string(),
        cidrs: input
            .cidrs
            .iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect(),
        description: input.description.trim().to_string(),
    };
    let mut config = (*old).clone();
    let original = input.original_name.as_deref().map(str::trim);
    if original.is_some() && version::only_new(&headers) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "`If-None-Match: *` adds a network: leave out `original_name`",
        );
    }
    // A filtering group reads `dot`, `doh`, `doq` and `account:<name>` as
    // listener and account selectors, so a network may not take one of
    // those names. A network saved before this check keeps its name.
    let keeps_name = original.is_some_and(|o| o.eq_ignore_ascii_case(&network.name));
    if !keeps_name && daygle_dns_core::config::is_group_client_selector(&network.name) {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!(
                "'{}' is reserved for filtering group selectors (DoT, DoH, DoQ, account:<name>): pick another name",
                network.name
            ),
        );
    }
    match original {
        Some(original) => {
            if let Some(taken) = rename_conflict(&config, original, &network.name) {
                return error_response(
                    StatusCode::CONFLICT,
                    format!("a network named '{taken}' already exists: pick another name"),
                );
            }
            let Some(slot) = config
                .networks
                .iter_mut()
                .find(|n| n.name.eq_ignore_ascii_case(original))
            else {
                return error_response(
                    StatusCode::NOT_FOUND,
                    format!("no network named '{original}'"),
                );
            };
            if let Err(response) = version::check(&headers, slot) {
                return response;
            }
            *slot = network.clone();
        }
        None => {
            if config.find_network(&network.name).is_some() {
                return error_response(
                    StatusCode::CONFLICT,
                    format!("a network named '{}' already exists", network.name),
                );
            }
            config.networks.push(network.clone());
        }
    }
    let renamed = original.filter(|o| *o != network.name);
    if let Some(original) = renamed {
        config.rename_network_refs(original, &network.name);
    }
    if let Err(response) = validate_config_update(&state, &old, &config, "networks") {
        return response;
    }
    if let Some(original) = renamed {
        if let Err(e) = state
            .catalog
            .store()
            .rename_network_refs(original, &network.name)
        {
            return map_err(e);
        }
    }
    if let Err(e) = apply(&state, &old, config).await {
        // Nothing was saved: the stored references go back to the old name.
        if let Some(original) = renamed {
            let store = state.catalog.store();
            if let Err(undo) = store.rename_network_refs(&network.name, original) {
                tracing::warn!("could not undo the network rename: {undo}");
            }
        }
        return map_err(e);
    }
    version::tagged(Json(&network).into_response(), &network)
}

/// The name of the network that renaming `original` to `name` would collide
/// with, if any.
///
/// Renaming onto a name another network (or a built-in one) already has left
/// two entries the console cannot tell apart: `find_network` returns the
/// first, and the rename rewrote the other network's references too. Keeping
/// the current name, whatever its case, never collides with itself.
fn rename_conflict(config: &DaygleConfig, original: &str, name: &str) -> Option<String> {
    if original.eq_ignore_ascii_case(name) {
        return None;
    }
    config.find_network(name).map(|taken| taken.name)
}

/// `DELETE /api/networks/{name}`: remove a network nothing uses (`409`
/// with `used_by` otherwise).
pub async fn delete_network(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let _config_write = state.config_write.lock().await;
    let old = state.config.load_full();
    let Some(index) = old
        .networks
        .iter()
        .position(|n| n.name.eq_ignore_ascii_case(name.trim()))
    else {
        return error_response(StatusCode::NOT_FOUND, format!("no network named '{name}'"));
    };
    if let Err(response) = version::check(&headers, &old.networks[index]) {
        return response;
    }
    // Not known is not unused: a failed check refuses the delete.
    let used_by = match users(&state, &old, &old.networks[index].name) {
        Ok(used_by) => used_by,
        Err(e) => return map_err(e),
    };
    if !used_by.is_empty() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!(
                    "network '{}' is still used by: {}",
                    old.networks[index].name,
                    used_by.join(", ")
                ),
                "used_by": used_by,
            })),
        )
            .into_response();
    }
    let mut config = (*old).clone();
    config.networks.remove(index);
    if let Err(e) = apply(&state, &old, config).await {
        return map_err(e);
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Save a config whose networks changed (`old` is the config it replaces) and
/// apply it to everything that names networks: split horizon, the policy
/// engine, the recursive resolver, the zone-transfer and update gates, the
/// Advanced Blocking groups and the PROXY-protocol listeners.
pub(crate) async fn apply(
    state: &AppState,
    old: &DaygleConfig,
    config: DaygleConfig,
) -> daygle_dns_core::error::Result<()> {
    // The split-horizon index first: if it cannot be built nothing has been
    // saved, and if the save fails it goes back to the networks in force.
    state.catalog.set_networks(config.all_networks())?;
    if let Err(e) = state
        .catalog
        .store()
        .put_runtime_settings(&RuntimeSettings::capture(&config))
    {
        let _ = state.catalog.set_networks(old.all_networks());
        return Err(e);
    }
    state.config.store(Arc::new(config));
    let new = state.config.load_full();
    let mut pending = crate::ha_sync::Pending::default();
    apply_resolved_changes(state, old, &new, &mut pending).await;
    for error in pending.errors {
        state.logs.warn("api", error);
    }
    if pending.listeners {
        if let Some(rebuild) = &state.request_dns_rebuild {
            rebuild();
        }
    }
    Ok(())
}

/// Rebuild what a network change alters. Every component is built from the
/// config with its names resolved to addresses, so this compares those
/// copies: only a setting whose addresses really changed is rebuilt.
pub(crate) async fn apply_resolved_changes(
    state: &AppState,
    old: &DaygleConfig,
    new: &DaygleConfig,
    pending: &mut crate::ha_sync::Pending,
) {
    let old_r = old.with_networks_resolved();
    let new_r = new.with_networks_resolved();
    // Server-side state built from the config (RRL exemptions name networks).
    if let Some(apply) = &state.apply_runtime {
        apply(new);
    }
    if std::mem::take(&mut pending.policy) || old_r.policy != new_r.policy {
        match daygle_dns_policy::build_engine(&new_r.policy) {
            // Keep the remote and DoT-scoped blocklists; the source
            // refresher owns them.
            Ok(engine) => daygle_dns_policy::publish_rebuilt(&state.policy, engine),
            Err(e) => {
                pending.policy = true;
                pending.errors.push(format!(
                    "Policy rebuild failed, keeping the previous policy ({e})"
                ));
            }
        }
    }
    if std::mem::take(&mut pending.resolver)
        || old_r.recursive != new_r.recursive
        || old_r.authoritative.stub_zones != new_r.authoritative.stub_zones
    {
        if new_r.recursive.enabled {
            match crate::handlers::build_resolver(state, &new_r).await {
                Ok(resolver) => state.resolver.store(Some(Arc::new(resolver))),
                Err(e) => {
                    pending.resolver = true;
                    pending.errors.push(format!(
                        "Resolver rebuild failed, keeping the previous resolver ({e})"
                    ));
                }
            }
        } else {
            state.resolver.store(None);
        }
    }
    let (old_gates, new_gates) = (&old_r.authoritative, &new_r.authoritative);
    if old_gates.axfr_enabled != new_gates.axfr_enabled
        || old_gates.axfr_networks != new_gates.axfr_networks
        || old_gates.allow_dynamic_updates != new_gates.allow_dynamic_updates
        || old_gates.update_networks != new_gates.update_networks
    {
        state.catalog.update_gate_settings(
            new_gates.axfr_enabled,
            new_gates.axfr_networks.clone(),
            new_gates.allow_dynamic_updates,
            new_gates.update_networks.clone(),
        );
    }
    // Advanced Blocking groups can name networks too.
    rebuild_advanced_blocking(state);
    pending.listeners |= old_r.server != new_r.server;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(names: &[&str]) -> DaygleConfig {
        let mut config = DaygleConfig::default();
        for name in names {
            config.networks.push(NamedNetwork {
                name: (*name).to_string(),
                cidrs: vec!["192.168.50.0/24".to_string()],
                description: String::new(),
            });
        }
        config
    }

    #[test]
    fn renaming_onto_another_networks_name_is_refused() {
        let config = config_with(&["LAN", "Guest"]);
        assert_eq!(
            rename_conflict(&config, "LAN", "Guest").as_deref(),
            Some("Guest")
        );
        // Case does not make a name a different one.
        assert!(rename_conflict(&config, "LAN", "guest").is_some());
        // Keeping the current name (whatever its case) is not a rename.
        assert!(rename_conflict(&config, "LAN", "lan").is_none());
        // A built-in network's name is taken as well.
        assert_eq!(
            rename_conflict(&config, "LAN", "Private").as_deref(),
            Some("Private")
        );
        // A name nothing uses is fine.
        assert!(rename_conflict(&config, "LAN", "Office").is_none());
    }
}
