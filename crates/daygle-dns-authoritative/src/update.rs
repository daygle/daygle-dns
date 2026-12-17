//! RFC 2136 dynamic update (UPDATE) support.
//!
//! UPDATE messages for hosted primary zones are parsed here: the zone section
//! is validated, prerequisites are evaluated against the current zone data,
//! and the resulting additions/deletions are written through to SQLite in a
//! single transaction before the in-memory catalog is reloaded so the changes
//! go live immediately. A successful update bumps the zone serial unless the
//! update explicitly rewrites the SOA record.

use std::net::IpAddr;

use hickory_proto::op::{Edns, MessageType, Metadata, OpCode, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_server::server::{Request, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::{MessageResponseBuilder, UpdateRequest};
use tracing::{debug, info, warn};

use crate::catalog::AuthorityCatalog;
use crate::model::{DeleteSpec, DynamicUpdate, Record as DbRecord, RecordInput, SoaUpdate, Zone};
use daygle_dns_core::error::DaygleError;

/// Handle an RFC 2136 UPDATE message against the authoritative catalog.
///
/// On success the zone data has been persisted to SQLite and the catalog
/// reloaded, so the next query sees the new records. The response uses the
/// all-zero format described in RFC 2136 §3.8 (no answer sections), which is
/// what update clients expect.
pub async fn handle_update<R: ResponseHandler>(
    catalog: &AuthorityCatalog,
    update: &Request,
    response_edns: Option<&Edns>,
    response_handle: R,
) -> ResponseInfo {
    let client = update.src().ip().to_canonical();
    handle_update_with_notify(
        catalog,
        update,
        client,
        response_edns,
        response_handle,
        None,
    )
    .await
}

/// Like [`handle_update`], but sends RFC 1996 NOTIFY to `notify` targets when
/// the update is applied successfully. Passing `None` keeps the update silent
/// (used by tests and deployments without configured secondaries).
/// `client` is the address `update_networks` is checked against (the real
/// client behind a PROXY protocol front).
pub async fn handle_update_with_notify<R: ResponseHandler>(
    catalog: &AuthorityCatalog,
    update: &Request,
    client: std::net::IpAddr,
    response_edns: Option<&Edns>,
    response_handle: R,
    notify: Option<&crate::notify::NotifySender>,
) -> ResponseInfo {
    let store = catalog.store();
    let settings = catalog.settings();
    let mut response_tsig = None;

    // -- Zone section (RFC 2136 §2.3) ------------------------------------
    // Exactly one zone query, ZTYPE = SOA, ZCLASS = the zone's class (IN).
    let zone_query = match update.zone() {
        Ok(zone) => zone,
        Err(_) => {
            warn!("dynamic update rejected: zone section must contain exactly one record");
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::FormErr,
            )
            .await;
        }
    };
    if zone_query.query_type() != RecordType::SOA {
        warn!("dynamic update rejected: zone type must be SOA");
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::FormErr,
        )
        .await;
    }
    if zone_query.query_class() != DNSClass::IN {
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::Refused,
        )
        .await;
    }
    // Names are compared and stored in their ASCII form: hosted names are
    // punycode, and `to_string()` would render `xn--` labels as Unicode.
    let zone_name = lower_name(&zone_query.name().to_ascii());

    // -- Policy gate ------------------------------------------------------
    if !settings.allow_dynamic_updates || !update_client_allowed(&settings.update_networks, client)
    {
        debug!(
            zone = %zone_name,
            client = %client,
            "dynamic update refused by policy"
        );
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::Refused,
        )
        .await;
    }

    // -- TSIG gate (RFC 8945) ---------------------------------------------
    // When the zone requires a signed update, verify the request signature
    // before any zone state is read or modified.
    let required_key = catalog.tsig_update_key(&zone_name);
    let gss_principals = crate::gss_tsig::update_patterns(&settings, &zone_name);
    // What a GSS-TSIG client may change, once verified.
    let mut gss_grant: Option<(String, crate::gss_tsig::Grant)> = None;
    // Neither a client allow-list nor a TSIG key: nothing would stop a
    // spoofed UDP update from anyone, so such a zone takes no updates.
    if settings.update_networks.is_empty() && required_key.is_none() && gss_principals.is_empty() {
        debug!(
            zone = %zone_name,
            client = %client,
            "dynamic update refused: no update_networks and no TSIG key for this zone"
        );
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::Refused,
        )
        .await;
    }
    if crate::gss_tsig::is_gss_signed(update.as_slice()) {
        // GSS-TSIG (RFC 3645): signed with a context the client made with
        // its Kerberos credentials; its principal must be allowed here.
        //
        // A zone with a TSIG key bound to it takes TSIG-signed updates only:
        // a Kerberos principal must not bypass that shared secret when both
        // kinds of access are configured for the same zone.
        if required_key.is_some() {
            debug!(zone = %zone_name, "dynamic update refused: this zone requires its TSIG key");
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::Refused,
            )
            .await;
        }
        if gss_principals.is_empty() {
            debug!(zone = %zone_name, "dynamic update refused: no GSS-TSIG principals for this zone");
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::Refused,
            )
            .await;
        }
        match catalog
            .gss_tsig()
            .verify_request(update.as_slice(), update.metadata.id)
        {
            Ok(verified) => {
                let allowed = crate::gss_tsig::grant(&settings, &zone_name, &verified.principal);
                response_tsig = Some(ReplySigner::Gss(verified.signer));
                if allowed.is_none() {
                    info!(
                        zone = %zone_name,
                        principal = %verified.principal,
                        "dynamic update refused: principal may not update this zone"
                    );
                    return respond(
                        &mut response_tsig,
                        update,
                        response_edns,
                        response_handle,
                        ResponseCode::Refused,
                    )
                    .await;
                }
                debug!(zone = %zone_name, principal = %verified.principal, "dynamic update GSS-TSIG verified");
                gss_grant = allowed.map(|grant| (verified.principal, grant));
            }
            Err(failure) => {
                debug!(zone = %zone_name, ?failure, "dynamic update GSS-TSIG verification failed");
                return respond(
                    &mut response_tsig,
                    update,
                    response_edns,
                    response_handle,
                    ResponseCode::Refused,
                )
                .await;
            }
        }
    } else if let Some(required) = required_key {
        match crate::tsig::verify_request(
            &crate::tsig::TsigKeyRing::from_configs(&settings.tsig_keys).unwrap_or_default(),
            update.as_slice(),
            update.metadata.id,
        ) {
            crate::tsig::TsigVerifyOutcome::Valid {
                key,
                response_context,
                ..
            } if key.name == required.name => {
                debug!(zone = %zone_name, "dynamic update TSIG verified");
                response_tsig = Some(ReplySigner::Hmac(response_context));
            }
            crate::tsig::TsigVerifyOutcome::Valid { .. } => {
                debug!(zone = %zone_name, "dynamic update signed with wrong TSIG key");
                return respond(
                    &mut response_tsig,
                    update,
                    response_edns,
                    response_handle,
                    ResponseCode::Refused,
                )
                .await;
            }
            crate::tsig::TsigVerifyOutcome::Invalid(failure) => {
                debug!(zone = %zone_name, ?failure, "dynamic update TSIG verification failed");
                return respond(
                    &mut response_tsig,
                    update,
                    response_edns,
                    response_handle,
                    ResponseCode::Refused,
                )
                .await;
            }
            crate::tsig::TsigVerifyOutcome::Unsigned => {
                debug!(zone = %zone_name, "dynamic update requires TSIG");
                return respond(
                    &mut response_tsig,
                    update,
                    response_edns,
                    response_handle,
                    ResponseCode::Refused,
                )
                .await;
            }
        }
    } else if !gss_principals.is_empty() {
        debug!(zone = %zone_name, "dynamic update requires GSS-TSIG");
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::Refused,
        )
        .await;
    }

    // From here on the zone is read, checked and changed: one update at a
    // time, or two updates could both pass prerequisites only one of them
    // should (each adding the name the other required to be absent).
    let _serialized = catalog.update_lock.lock().await;

    // -- Zone must exist and be a primary zone ----------------------------
    let zone = match store.find_zone_by_name(&zone_name) {
        Ok(Some(zone)) if zone.enabled => zone,
        Ok(Some(_)) | Ok(None) => {
            debug!(zone = %zone_name, "dynamic update for unhosted zone");
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::NotAuth,
            )
            .await;
        }
        Err(e) => {
            warn!(zone = %zone_name, error = %e, "zone lookup failed for update");
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::ServFail,
            )
            .await;
        }
    };

    let secondary_ids = match store.list_secondary() {
        Ok(list) => list,
        Err(e) => {
            warn!(error = %e, "secondary-zone lookup failed for update");
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::ServFail,
            )
            .await;
        }
    };
    if secondary_ids.iter().any(|s| s.zone_id == zone.id) {
        debug!(zone = %zone.name, "dynamic update rejected for secondary zone");
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::Refused,
        )
        .await;
    }

    let records = match store.list_records(&zone.id) {
        Ok(records) => records,
        Err(e) => {
            warn!(zone = %zone.name, error = %e, "record lookup failed for update");
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::ServFail,
            )
            .await;
        }
    };

    // -- Prerequisites (RFC 2136 §2.4) ------------------------------------
    let mut checked_rrsets = std::collections::HashSet::new();
    for prereq in update.prerequisites() {
        let name = lower_name(&prereq.name.to_ascii());
        if !name_in_zone(&name, &zone.name) {
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::NotZone,
            )
            .await;
        }
        if let Err(code) = check_prerequisite(
            &zone,
            &records,
            update.prerequisites(),
            prereq,
            &name,
            &mut checked_rrsets,
        ) {
            debug!(
                zone = %zone.name,
                prereq = %name,
                code = %code,
                "prerequisite failed"
            );
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                code,
            )
            .await;
        }
    }

    // -- Build the update plan (RFC 2136 §2.5) ----------------------------
    let mut plan = DynamicUpdate::default();
    for record in update.updates() {
        let name = lower_name(&record.name.to_ascii());
        if !name_in_zone(&name, &zone.name) {
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                ResponseCode::NotZone,
            )
            .await;
        }
        if let Some((principal, grant)) = &gss_grant {
            if !grant.allows(&name, record, &records) {
                info!(
                    zone = %zone.name,
                    %principal,
                    name = %name,
                    rtype = %record.record_type(),
                    "dynamic update refused: principal may only update its own name"
                );
                return respond(
                    &mut response_tsig,
                    update,
                    response_edns,
                    response_handle,
                    ResponseCode::Refused,
                )
                .await;
            }
        }
        if let Err(code) = build_update(&zone, &name, record, &mut plan) {
            return respond(
                &mut response_tsig,
                update,
                response_edns,
                response_handle,
                code,
            )
            .await;
        }
    }

    // RFC 2136 §3.4.2.4: the server must not delete the zone's last NS
    // record; refuse such updates rather than leaving a broken zone.
    if would_remove_last_apex_ns(&zone, &records, &plan) {
        debug!(zone = %zone.name, "update refused: would delete last apex NS");
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::Refused,
        )
        .await;
    }

    // Nothing to change (only an ignored SOA, or an empty update): the
    // zone, and so its serial, stays as it is.
    if plan.adds.is_empty() && plan.deletes.is_empty() && plan.soa.is_none() {
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::NoError,
        )
        .await;
    }

    // -- Apply atomically, then reload the catalog -------------------------
    if let Err(e) = store.apply_dynamic_updates(&zone.id, &plan) {
        let code = match &e {
            DaygleError::InvalidRecord(_) => ResponseCode::Refused,
            _ => ResponseCode::ServFail,
        };
        warn!(zone = %zone.name, error = %e, "dynamic update apply failed");
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            code,
        )
        .await;
    }
    if let Err(e) = catalog.reload() {
        warn!(zone = %zone.name, error = %e, "catalog reload after update failed");
        return respond(
            &mut response_tsig,
            update,
            response_edns,
            response_handle,
            ResponseCode::ServFail,
        )
        .await;
    }

    info!(
        zone = %zone.name,
        adds = plan.adds.len(),
        deletes = plan.deletes.len(),
        soa = plan.soa.is_some(),
        "dynamic update applied"
    );
    if let Some(sender) = notify {
        // Fire-and-forget: NOTIFYs must not delay the update response (a
        // dead secondary can cost up to the NOTIFY timeout per target).
        let sender = sender.clone();
        let zone_name = zone.name.clone();
        tokio::spawn(async move {
            sender.notify_zone(&zone_name).await;
        });
    }
    respond(
        &mut response_tsig,
        update,
        response_edns,
        response_handle,
        ResponseCode::NoError,
    )
    .await
}

/// Evaluate one prerequisite record against the current zone data.
///
/// The three forms are distinguished by the record's class and RDATA, per
/// RFC 2136 §2.4: class NONE = "does not exist", class ANY = "exists (value
/// independent)", class IN = "exists (value dependent)".
fn check_prerequisite(
    zone: &Zone,
    records: &[DbRecord],
    prerequisites: &[Record],
    prereq: &Record,
    name: &str,
    checked_rrsets: &mut std::collections::HashSet<(String, RecordType)>,
) -> std::result::Result<(), ResponseCode> {
    let rtype = prereq.record_type();
    if prereq.ttl != 0 || rtype == RecordType::ZERO {
        return Err(ResponseCode::FormErr);
    }
    match prereq.dns_class {
        DNSClass::NONE => {
            if !matches!(&prereq.data, RData::Update0(_)) {
                return Err(ResponseCode::FormErr);
            }
            if rtype == RecordType::ANY {
                if name_has_records(zone, records, name) {
                    Err(ResponseCode::YXDomain)
                } else {
                    Ok(())
                }
            } else if rrset_exists(zone, records, name, rtype) {
                Err(ResponseCode::YXRRSet)
            } else {
                Ok(())
            }
        }
        DNSClass::ANY => {
            if !matches!(&prereq.data, RData::Update0(_)) {
                return Err(ResponseCode::FormErr);
            }
            if rtype == RecordType::ANY {
                if name_has_records(zone, records, name) {
                    Ok(())
                } else {
                    Err(ResponseCode::NXDomain)
                }
            } else if rrset_exists(zone, records, name, rtype) {
                Ok(())
            } else {
                Err(ResponseCode::NXRRSet)
            }
        }
        DNSClass::IN => {
            if rtype == RecordType::ANY || matches!(&prereq.data, RData::Update0(_)) {
                return Err(ResponseCode::FormErr);
            }
            // Check each distinct RRset once, even when the request includes
            // many records in it. Every record is still validated above.
            if !checked_rrsets.insert((name.to_string(), rtype)) {
                return Ok(());
            }
            // RFC 2136 requires the entire RRset to match, not merely that
            // each supplied value is present in a possibly larger set.
            let expected: std::collections::HashSet<RData> = prerequisites
                .iter()
                .filter(|p| {
                    p.dns_class == DNSClass::IN
                        && p.record_type() == rtype
                        && lower_name(&p.name.to_ascii()) == name
                })
                .map(|p| p.data.clone())
                .collect();
            // Compare DNS values rather than presentation strings: embedded
            // domain names are case-insensitive, while TXT bytes are not.
            let actual: std::collections::HashSet<RData> = if name == zone.name
                && rtype == RecordType::SOA
            {
                [RData::try_from_str(rtype, &synthesized_soa_content(zone))
                    .map_err(|_| ResponseCode::ServFail)?]
                .into_iter()
                .collect()
            } else {
                records
                    .iter()
                    .filter(|r| !r.disabled && r.name == name && r.rtype == rtype.to_string())
                    .map(|r| {
                        RData::try_from_str(rtype, &r.content).map_err(|_| ResponseCode::ServFail)
                    })
                    .collect::<std::result::Result<_, _>>()?
            };
            if !actual.is_empty() && actual == expected {
                Ok(())
            } else {
                Err(ResponseCode::NXRRSet)
            }
        }
        _ => Err(ResponseCode::FormErr),
    }
}

/// Turn one update record into additions/deletions in `plan`.
///
/// Class IN with RDATA = add; class ANY with empty RDATA = delete RRset;
/// class ANY/type ANY = delete everything at the name; class NONE with RDATA
/// = delete the specific RR (RFC 2136 §2.5.4). An SOA update at the apex
/// rewrites the zone's SOA metadata instead of adding a stored record.
fn build_update(
    zone: &Zone,
    name: &str,
    record: &Record,
    plan: &mut DynamicUpdate,
) -> std::result::Result<(), ResponseCode> {
    let rtype = record.record_type();
    match record.dns_class {
        DNSClass::IN => {
            if rtype == RecordType::ANY
                || rtype == RecordType::ZERO
                || matches!(&record.data, RData::Update0(_))
            {
                return Err(ResponseCode::FormErr);
            }
            if rtype == RecordType::SOA && name == zone.name {
                let soa = match &record.data {
                    // RFC 2136 §3.4.2.2: an SOA whose serial is not newer
                    // than the zone's is ignored. Applying it would move the
                    // serial back, and secondaries would stop picking up
                    // changes until it passed the old value again.
                    RData::SOA(soa) if !crate::secondary::serial_newer(soa.serial, zone.serial) => {
                        return Ok(());
                    }
                    RData::SOA(soa) => SoaUpdate {
                        primary_ns: soa.mname.to_ascii(),
                        admin_mailbox: soa.rname.to_ascii(),
                        serial: soa.serial,
                        refresh: soa.refresh as u32,
                        retry: soa.retry as u32,
                        expire: soa.expire as u32,
                        minimum: soa.minimum,
                    },
                    _ => return Err(ResponseCode::FormErr),
                };
                plan.soa = Some(soa);
            } else {
                plan.adds.push(RecordInput {
                    name: format!("{name}."),
                    rtype: rtype.to_string(),
                    content: crate::model::rdata_to_content(&record.data),
                    ttl: record.ttl,
                    priority: 0,
                    disabled: false,
                });
            }
            Ok(())
        }
        DNSClass::ANY | DNSClass::NONE => {
            if record.ttl != 0
                || rtype == RecordType::ZERO
                || (record.dns_class == DNSClass::ANY && !matches!(&record.data, RData::Update0(_)))
                || (record.dns_class == DNSClass::NONE
                    && (rtype == RecordType::ANY || matches!(&record.data, RData::Update0(_))))
            {
                return Err(ResponseCode::FormErr);
            }
            if rtype == RecordType::ANY {
                plan.deletes.push(DeleteSpec {
                    name: name.to_string(),
                    rtype: None,
                    content: None,
                });
            } else if matches!(&record.data, RData::Update0(_)) {
                plan.deletes.push(DeleteSpec {
                    name: name.to_string(),
                    rtype: Some(rtype.to_string()),
                    content: None,
                });
            } else {
                plan.deletes.push(DeleteSpec {
                    name: name.to_string(),
                    rtype: Some(rtype.to_string()),
                    content: Some(crate::model::rdata_to_content(&record.data)),
                });
            }
            Ok(())
        }
        _ => Err(ResponseCode::Refused),
    }
}

/// True when applying `plan` would delete every NS record at the zone apex.
///
/// An update that deletes the apex NS RRset or name and adds a new apex NS
/// record in the same message leaves the zone with an NS record, so it is
/// allowed. Deletes run before adds, and a delete spec removes every record
/// it matches: matching records are removed from the surviving set, so
/// duplicate delete specs for the same NS do not count twice.
fn would_remove_last_apex_ns(zone: &Zone, records: &[DbRecord], plan: &DynamicUpdate) -> bool {
    let is_apex_ns = |name: &str, rtype: &str, disabled: bool| {
        !disabled
            && name.trim_end_matches('.').eq_ignore_ascii_case(&zone.name)
            && rtype.eq_ignore_ascii_case("NS")
    };
    let mut remaining: Vec<&DbRecord> = records
        .iter()
        .filter(|r| is_apex_ns(&r.name, &r.rtype, r.disabled))
        .collect();
    if remaining.is_empty() {
        return false;
    }
    for del in &plan.deletes {
        if !del
            .name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&zone.name)
        {
            continue;
        }
        match del.rtype.as_deref() {
            None => remaining.clear(),
            Some(rtype) if rtype.eq_ignore_ascii_case("NS") => match &del.content {
                Some(content) => {
                    remaining.retain(|r| !crate::store::same_rdata("NS", &r.content, content))
                }
                None => remaining.clear(),
            },
            _ => {}
        }
    }
    // Adds are applied after all deletes. A wire-format apex NS add is valid
    // (the apex exists and cannot hold a CNAME), so the store inserts it or
    // finds an identical enabled NS already there: either way a NS remains.
    if plan
        .adds
        .iter()
        .any(|a| is_apex_ns(&a.name, &a.rtype, a.disabled))
    {
        return false;
    }
    remaining.is_empty()
}

fn name_has_records(zone: &Zone, records: &[DbRecord], name: &str) -> bool {
    if name == zone.name {
        // The apex always carries the synthesized SOA plus NS records.
        return true;
    }
    records.iter().any(|r| !r.disabled && r.name == name)
}

fn rrset_exists(zone: &Zone, records: &[DbRecord], name: &str, rtype: RecordType) -> bool {
    if name == zone.name && rtype == RecordType::SOA {
        return true; // synthesized from zone metadata
    }
    records
        .iter()
        .any(|r| !r.disabled && r.name == name && r.rtype == rtype.to_string())
}

fn synthesized_soa_content(zone: &Zone) -> String {
    format!(
        "{} {} {} {} {} {} {}",
        zone.primary_ns,
        zone.admin_mailbox,
        zone.serial,
        zone.refresh,
        zone.retry,
        zone.expire,
        zone.minimum,
    )
}

fn name_in_zone(name: &str, zone_name: &str) -> bool {
    name == zone_name || name.ends_with(&format!(".{zone_name}"))
}

fn lower_name(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

/// Enforce the `update_networks` allow-list (empty = allow everyone).
fn update_client_allowed(networks: &[String], client: IpAddr) -> bool {
    if networks.is_empty() {
        return true;
    }
    // A bare address (accepted by the config check) is a single host.
    networks.iter().any(|net| {
        daygle_dns_core::config::parse_network(net).is_some_and(|ip| ip.contains(&client))
    })
}

/// Signs an update response with the key its request was signed with.
enum ReplySigner {
    /// A shared-secret TSIG key.
    Hmac(hickory_proto::rr::TSigResponseContext),
    /// A GSS-TSIG context.
    Gss(crate::gss_tsig::GssResponseSigner),
}

impl ReplySigner {
    fn sign(
        self,
        response: &[u8],
    ) -> Result<Box<Record<hickory_proto::rr::rdata::tsig::TSIG>>, String> {
        match self {
            Self::Hmac(context) => context.sign(response).map_err(|e| e.to_string()),
            Self::Gss(signer) => signer.sign(response),
        }
    }
}

/// Send an RFC 2136 update response with only a response code.
async fn respond<R: ResponseHandler>(
    response_tsig: &mut Option<ReplySigner>,
    update: &Request,
    response_edns: Option<&Edns>,
    mut response_handle: R,
    code: ResponseCode,
) -> ResponseInfo {
    let mut metadata = Metadata::new(update.metadata.id, MessageType::Response, OpCode::Update);
    metadata.response_code = code;
    let mut response =
        MessageResponseBuilder::new(&update.queries, response_edns).build_no_records(metadata);
    if let Some(context) = response_tsig.take() {
        let mut bytes = Vec::new();
        let unsigned =
            MessageResponseBuilder::new(&update.queries, response_edns).build_no_records(metadata);
        if let Err(e) = unsigned.destructive_emit(
            &mut hickory_proto::serialize::binary::BinEncoder::new(&mut bytes),
        ) {
            warn!("cannot encode dynamic update response for TSIG: {e}");
            return fallback_response();
        }
        match context.sign(&bytes) {
            Ok(signature) => response.set_signature(signature),
            Err(e) => {
                warn!("cannot sign dynamic update response: {e}");
                return fallback_response();
            }
        }
    }
    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(e) => {
            warn!("failed to send dynamic update response: {e}");
            fallback_response()
        }
    }
}

/// A minimal `ResponseInfo` used when the transport failed entirely.
fn fallback_response() -> ResponseInfo {
    ResponseInfo::from(hickory_proto::op::Header {
        metadata: hickory_proto::op::Metadata::new(0, MessageType::Response, OpCode::Update),
        counts: hickory_proto::op::HeaderCounts::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_acl_accepts_bare_addresses_and_networks() {
        let client: IpAddr = "2001:db8::5".parse().unwrap();
        assert!(update_client_allowed(&["2001:db8::5".to_string()], client));
        assert!(update_client_allowed(
            &["2001:db8::/64".to_string()],
            client
        ));
        assert!(!update_client_allowed(&["2001:db8::6".to_string()], client));
        assert!(update_client_allowed(&[], client));
    }

    #[test]
    fn lower_names_and_zone_membership() {
        assert_eq!(lower_name("Example.COM."), "example.com");
        assert!(name_in_zone("www.example.com", "example.com"));
        assert!(name_in_zone("example.com", "example.com"));
        assert!(!name_in_zone("notexample.com", "example.com"));
        assert!(!name_in_zone("a.b.otherexample.com", "example.com"));
    }

    #[test]
    fn txt_content_is_quoted() {
        // A single TXT character-string with a space, as parsed from the wire.
        let rdata = RData::try_from_str(RecordType::TXT, "\"hello world\"").unwrap();
        assert_eq!(rdata.to_string(), "hello world");
        let content = crate::model::rdata_to_content(&rdata);
        assert_eq!(content, "\"hello world\"");
        // The stored content round-trips through try_from_str unchanged.
        let round = RData::try_from_str(RecordType::TXT, &content).unwrap();
        assert_eq!(round.to_string(), "hello world");
    }

    #[test]
    fn txt_content_preserves_character_strings() {
        let input = r#""v=spf1 " "-all""#;
        let rdata = RData::try_from_str(RecordType::TXT, input).unwrap();
        let content = crate::model::rdata_to_content(&rdata);
        assert_eq!(content, input);
        let round = RData::try_from_str(RecordType::TXT, &content).unwrap();
        assert_eq!(round, rdata);
    }

    fn apex_ns(content: &str) -> DbRecord {
        DbRecord {
            id: String::new(),
            zone_id: "z".to_string(),
            name: "example.com".to_string(),
            rtype: "NS".to_string(),
            content: content.to_string(),
            ttl: 3600,
            priority: 0,
            disabled: false,
            last_modified_at: String::new(),
            last_used_at: None,
        }
    }

    fn add_record(name: &str, rtype: &str, content: &str) -> RecordInput {
        RecordInput {
            name: name.to_string(),
            rtype: rtype.to_string(),
            content: content.to_string(),
            ttl: 300,
            priority: 0,
            disabled: false,
        }
    }

    fn delete_spec(name: &str, rtype: Option<&str>, content: Option<&str>) -> DeleteSpec {
        DeleteSpec {
            name: name.to_string(),
            rtype: rtype.map(str::to_string),
            content: content.map(str::to_string),
        }
    }

    #[test]
    fn replacing_all_apex_ns_in_one_update_is_allowed() {
        let zone = test_zone();
        let records = [apex_ns("ns1.example.com.")];
        let mut plan = DynamicUpdate {
            deletes: vec![delete_spec("example.com", Some("NS"), None)],
            adds: vec![add_record("example.com.", "NS", "ns2.example.com.")],
            ..Default::default()
        };
        assert!(!would_remove_last_apex_ns(&zone, &records, &plan));

        // Delete by RRset then add, and delete everything at the name then add.
        plan.deletes = vec![delete_spec("example.com", None, None)];
        assert!(!would_remove_last_apex_ns(&zone, &records, &plan));

        // An NS record added at another name does not replace the apex NS.
        plan.adds = vec![add_record("www.example.com.", "NS", "ns2.example.com.")];
        assert!(would_remove_last_apex_ns(&zone, &records, &plan));

        // Without an apex NS add, deleting the apex NS is still refused.
        plan.adds.clear();
        assert!(would_remove_last_apex_ns(&zone, &records, &plan));
    }

    #[test]
    fn deleting_the_same_apex_ns_twice_leaves_the_other() {
        let zone = test_zone();
        let records = [apex_ns("ns1.example.com."), apex_ns("ns2.example.com.")];
        let plan = DynamicUpdate {
            deletes: vec![
                delete_spec("example.com", Some("NS"), Some("ns1.example.com.")),
                delete_spec("example.com", Some("NS"), Some("ns1.example.com.")),
            ],
            ..Default::default()
        };
        assert!(!would_remove_last_apex_ns(&zone, &records, &plan));

        let both = DynamicUpdate {
            deletes: vec![
                delete_spec("example.com", Some("NS"), Some("ns1.example.com.")),
                delete_spec("example.com", Some("NS"), Some("ns2.example.com.")),
            ],
            ..Default::default()
        };
        assert!(would_remove_last_apex_ns(&zone, &records, &both));
    }

    fn test_zone() -> Zone {
        Zone {
            id: "z".to_string(),
            name: "example.com".to_string(),
            primary_ns: "ns1.example.com.".to_string(),
            admin_mailbox: "admin.example.com.".to_string(),
            serial: 7,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
            created_at: String::new(),
            enabled: true,
            last_modified_at: String::new(),
        }
    }

    #[test]
    fn apex_soa_is_always_present() {
        let zone = test_zone();
        assert!(rrset_exists(&zone, &[], "example.com", RecordType::SOA));
        assert!(!rrset_exists(&zone, &[], "www.example.com", RecordType::A));
        assert_eq!(
            synthesized_soa_content(&zone),
            "ns1.example.com. admin.example.com. 7 3600 600 86400 300"
        );
    }
}
