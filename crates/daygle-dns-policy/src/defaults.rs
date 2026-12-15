//! The Default filtering group and how other groups follow it.
//!
//! The Default group ([`DEFAULT_GROUP_ID`]) holds the settings every group
//! starts from. Each group chooses, section by section ([`GroupSection`]),
//! to use the Default's settings, add its own to them, or replace them
//! ([`SectionMode`]). [`apply_defaults`] folds the two into the settings a
//! group actually enforces, so the matching engine only ever sees plain
//! groups.

use std::collections::BTreeMap;

use daygle_dns_core::blocking::{
    BlockResponse, BlockingGroup, GroupSection, SectionMode, DEFAULT_GROUP_ID,
};

use crate::security::{self, Section};

/// Whether `id` names a privacy category (native tracking included).
/// Unknown ids count as security, where the console lists them.
fn is_privacy(id: &str) -> bool {
    security::find(id).is_some_and(|c| c.section == Section::Privacy)
}

/// Whether the group's own settings for `section` are empty or off, which
/// is how a section without a stored mode is read: it follows the Default.
fn own_is_empty(group: &BlockingGroup, section: GroupSection) -> bool {
    match section {
        GroupSection::Response => group.response == BlockResponse::default(),
        GroupSection::Rules => {
            group.allow.is_empty()
                && group.block.is_empty()
                && group.allow_regex.is_empty()
                && group.block_regex.is_empty()
        }
        GroupSection::Security => {
            // A retired id is not a setting: ignoring it keeps the section
            // following the Default group instead of silently overriding it.
            !group
                .blocked_security
                .iter()
                .any(|id| !security::is_retired(id) && !is_privacy(id))
                && group.blocked_tlds.is_empty()
                && !group.block_local_addresses
                && !group.limit_payloads
        }
        GroupSection::Privacy => !group
            .blocked_security
            .iter()
            .any(|id| !security::is_retired(id) && is_privacy(id)),
        GroupSection::Services => group.blocked_services.is_empty(),
        GroupSection::Categories => group.blocked_categories.is_empty(),
        GroupSection::Blocklists => group.blocklists.is_empty(),
        GroupSection::SafeSearch => !group.safe_search && !group.youtube_restricted,
        GroupSection::Ai => group.ai_mode.is_none(),
    }
}

/// How `group` uses the Default group's `section`: its stored choice, else
/// the Default when its own setting is empty and its own otherwise. `Add`
/// on a single-choice section reads as `Override`.
pub fn section_mode(group: &BlockingGroup, section: GroupSection) -> SectionMode {
    let mode = group
        .sections
        .as_ref()
        .and_then(|m| m.get(&section).copied())
        .unwrap_or_else(|| {
            if own_is_empty(group, section) {
                SectionMode::Default
            } else {
                SectionMode::Override
            }
        });
    if mode == SectionMode::Add && !section.is_list() {
        SectionMode::Override
    } else {
        mode
    }
}

/// Every section's mode for `group`, spelled out (none for the Default
/// group itself), so the console shows what applies to a group saved
/// before the modes existed.
pub fn explicit_sections(group: &BlockingGroup) -> Option<BTreeMap<GroupSection, SectionMode>> {
    (!group.is_default()).then(|| {
        GroupSection::ALL
            .into_iter()
            .map(|s| (s, section_mode(group, s)))
            .collect()
    })
}

/// `base` followed by the entries of `extra` it does not already hold.
/// Entries are compared ignoring ASCII case (domains, ids, TLDs), except
/// with `exact`: regex sources that differ only in case can mean different
/// things (`\d` and `\D`), even though they match ignoring case.
fn union(base: &[String], extra: &[String], exact: bool) -> Vec<String> {
    // Held entries by key (as written, or lowercase when case does not
    // count): one set lookup per entry, not a scan of the list.
    let key = |e: &String| {
        if exact {
            e.clone()
        } else {
            e.to_ascii_lowercase()
        }
    };
    let mut held: std::collections::HashSet<String> = base.iter().map(key).collect();
    let mut out = base.to_vec();
    for e in extra {
        if held.insert(key(e)) {
            out.push(e.clone());
        }
    }
    out
}

/// A list section's entries for a group: the Default's, the Default's plus
/// the group's, or the group's alone.
fn merge_list(mode: SectionMode, default: &[String], own: &[String]) -> Vec<String> {
    merge_entries(mode, default, own, false)
}

/// [`merge_list`] for regex patterns, which are compared exactly.
fn merge_patterns(mode: SectionMode, default: &[String], own: &[String]) -> Vec<String> {
    merge_entries(mode, default, own, true)
}

fn merge_entries(
    mode: SectionMode,
    default: &[String],
    own: &[String],
    exact: bool,
) -> Vec<String> {
    match mode {
        SectionMode::Default => default.to_vec(),
        SectionMode::Add => union(default, own, exact),
        SectionMode::Override => own.to_vec(),
    }
}

/// A switch in a list section: like [`merge_list`], adding means either.
fn merge_flag(mode: SectionMode, default: bool, own: bool) -> bool {
    match mode {
        SectionMode::Default => default,
        SectionMode::Add => default || own,
        SectionMode::Override => own,
    }
}

/// The settings `group` enforces once each section follows `default` as
/// the group chose. Until the Default group is saved, a section set to use
/// it follows empty settings (what the console shows for it); a section
/// without a stored mode then keeps the group's own, as before the Default
/// existed. The Default group itself comes back unchanged.
pub fn apply_defaults(group: &BlockingGroup, default: Option<&BlockingGroup>) -> BlockingGroup {
    let mut g = group.clone();
    if group.is_default() {
        return g;
    }
    let blank;
    let d = match default {
        Some(d) => d,
        None => {
            blank = blank_default();
            &blank
        }
    };
    let mode = |s| section_mode(group, s);

    if mode(GroupSection::Response) == SectionMode::Default {
        g.response = d.response.clone();
    }

    let rules = mode(GroupSection::Rules);
    g.allow = merge_list(rules, &d.allow, &group.allow);
    g.block = merge_list(rules, &d.block, &group.block);
    g.allow_regex = merge_patterns(rules, &d.allow_regex, &group.allow_regex);
    g.block_regex = merge_patterns(rules, &d.block_regex, &group.block_regex);

    // Security and privacy categories share one stored list: merge each
    // half on its own.
    let split = |ids: &[String]| -> (Vec<String>, Vec<String>) {
        ids.iter().cloned().partition(|id| !is_privacy(id))
    };
    let (d_sec, d_priv) = split(&d.blocked_security);
    let (own_sec, own_priv) = split(&group.blocked_security);
    let sec = mode(GroupSection::Security);
    let mut ids = merge_list(sec, &d_sec, &own_sec);
    ids.extend(merge_list(mode(GroupSection::Privacy), &d_priv, &own_priv));
    g.blocked_security = ids;
    g.blocked_tlds = merge_list(sec, &d.blocked_tlds, &group.blocked_tlds);
    g.block_local_addresses = merge_flag(sec, d.block_local_addresses, group.block_local_addresses);
    g.limit_payloads = merge_flag(sec, d.limit_payloads, group.limit_payloads);

    g.blocked_services = merge_list(
        mode(GroupSection::Services),
        &d.blocked_services,
        &group.blocked_services,
    );
    g.blocked_categories = merge_list(
        mode(GroupSection::Categories),
        &d.blocked_categories,
        &group.blocked_categories,
    );
    g.blocklists = merge_list(
        mode(GroupSection::Blocklists),
        &d.blocklists,
        &group.blocklists,
    );

    if mode(GroupSection::SafeSearch) == SectionMode::Default {
        g.safe_search = d.safe_search;
        g.youtube_restricted = d.youtube_restricted;
    }
    if mode(GroupSection::Ai) == SectionMode::Default {
        g.ai_mode = d.ai_mode;
    }
    g
}

/// The Default group as it stands before its first save: nothing set.
fn blank_default() -> BlockingGroup {
    BlockingGroup {
        id: DEFAULT_GROUP_ID.to_string(),
        name: daygle_dns_core::blocking::DEFAULT_GROUP_NAME.to_string(),
        enabled: true,
        clients: vec![],
        allow: vec![],
        block: vec![],
        allow_regex: vec![],
        block_regex: vec![],
        blocklists: vec![],
        response: BlockResponse::default(),
        ai_mode: None,
        safe_search: false,
        youtube_restricted: false,
        schedule: vec![],
        blocked_services: vec![],
        blocked_categories: vec![],
        blocked_security: vec![],
        blocked_tlds: vec![],
        block_local_addresses: false,
        limit_payloads: false,
        sections: None,
        position: 0,
        last_modified_at: None,
    }
}

/// Whether the Default group sets nothing at all, so clients no other
/// group covers are treated exactly as with no Default group.
pub fn is_blank(default: &BlockingGroup) -> bool {
    GroupSection::ALL
        .into_iter()
        .filter(|s| *s != GroupSection::Response)
        .all(|s| own_is_empty(default, s))
}

/// Split the stored groups into the others, in order, and the Default
/// group (when it has been saved).
pub fn split_default(groups: &[BlockingGroup]) -> (Vec<&BlockingGroup>, Option<&BlockingGroup>) {
    let default = groups.iter().find(|g| g.id == DEFAULT_GROUP_ID);
    let others = groups.iter().filter(|g| g.id != DEFAULT_GROUP_ID).collect();
    (others, default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use daygle_dns_core::config::AiMode;

    fn group(id: &str) -> BlockingGroup {
        BlockingGroup {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            clients: vec![],
            allow: vec![],
            block: vec![],
            allow_regex: vec![],
            block_regex: vec![],
            blocklists: vec![],
            response: BlockResponse::NxDomain,
            ai_mode: None,
            safe_search: false,
            youtube_restricted: false,
            schedule: vec![],
            blocked_services: vec![],
            blocked_categories: vec![],
            blocked_security: vec![],
            blocked_tlds: vec![],
            block_local_addresses: false,
            limit_payloads: false,
            sections: None,
            position: 0,
            last_modified_at: None,
        }
    }

    fn default_group() -> BlockingGroup {
        BlockingGroup {
            block: vec!["ads.test".into()],
            blocked_services: vec!["tiktok".into()],
            blocked_security: vec!["dynamic_dns".into(), "native_apple".into()],
            blocked_tlds: vec!["zip".into()],
            safe_search: true,
            ai_mode: Some(AiMode::Enforce),
            response: BlockResponse::Refused,
            ..group(DEFAULT_GROUP_ID)
        }
    }

    #[test]
    fn a_group_without_modes_follows_the_default_where_its_own_is_empty() {
        let d = default_group();
        let g = BlockingGroup {
            blocked_services: vec!["youtube".into()],
            ..group("kids")
        };
        let e = apply_defaults(&g, Some(&d));
        // Own services replace the Default's; everything else follows it.
        assert_eq!(e.blocked_services, vec!["youtube".to_string()]);
        assert_eq!(e.block, d.block);
        assert_eq!(e.blocked_security, d.blocked_security);
        assert_eq!(e.blocked_tlds, d.blocked_tlds);
        assert!(e.safe_search);
        assert_eq!(e.ai_mode, Some(AiMode::Enforce));
        assert_eq!(e.response, BlockResponse::Refused);
    }

    #[test]
    fn add_merges_and_override_replaces() {
        let d = default_group();
        let g = BlockingGroup {
            blocked_services: vec!["youtube".into(), "TikTok".into()],
            blocked_security: vec!["native_samsung".into()],
            sections: Some(BTreeMap::from([
                (GroupSection::Services, SectionMode::Add),
                (GroupSection::Privacy, SectionMode::Add),
                (GroupSection::Security, SectionMode::Override),
                (GroupSection::SafeSearch, SectionMode::Override),
                (GroupSection::Ai, SectionMode::Add),
            ])),
            ..group("kids")
        };
        let e = apply_defaults(&g, Some(&d));
        assert_eq!(
            e.blocked_services,
            vec!["tiktok".to_string(), "youtube".to_string()]
        );
        // Security overridden with nothing; privacy is the Default's plus own.
        assert_eq!(
            e.blocked_security,
            vec!["native_apple".to_string(), "native_samsung".to_string()]
        );
        assert!(e.blocked_tlds.is_empty());
        // A group can turn Safe Search off against the Default.
        assert!(!e.safe_search);
        // Add on a single choice is the group's own (here: follow ai.mode).
        assert_eq!(e.ai_mode, None);
    }

    #[test]
    fn the_default_group_and_groups_without_a_default_are_unchanged() {
        let d = default_group();
        assert_eq!(apply_defaults(&d, Some(&d)), d);
        let g = group("kids");
        assert_eq!(apply_defaults(&g, None), g);
    }

    #[test]
    fn explicit_use_default_applies_before_the_default_group_is_saved() {
        let g = BlockingGroup {
            safe_search: true,
            blocked_services: vec!["tiktok".into()],
            sections: Some(BTreeMap::from([(
                GroupSection::SafeSearch,
                SectionMode::Default,
            )])),
            ..group("kids")
        };
        let e = apply_defaults(&g, None);
        // Explicitly following the (blank) Default turns Safe Search off...
        assert!(!e.safe_search);
        // ...while a section without a stored mode keeps the group's own.
        assert_eq!(e.blocked_services, vec!["tiktok".to_string()]);
    }

    #[test]
    fn added_regex_patterns_differing_only_in_case_are_both_kept() {
        let d = BlockingGroup {
            block_regex: vec![r"^\d+\.test$".into()],
            ..group(DEFAULT_GROUP_ID)
        };
        let g = BlockingGroup {
            block_regex: vec![r"^\D+\.test$".into(), r"^\d+\.test$".into()],
            block: vec!["ADS.test".into()],
            sections: Some(BTreeMap::from([(GroupSection::Rules, SectionMode::Add)])),
            ..group("kids")
        };
        let d = BlockingGroup {
            block: vec!["ads.test".into()],
            ..d
        };
        let e = apply_defaults(&g, Some(&d));
        assert_eq!(
            e.block_regex,
            vec![r"^\d+\.test$".to_string(), r"^\D+\.test$".to_string()]
        );
        // Domains still merge ignoring case.
        assert_eq!(e.block, vec!["ads.test".to_string()]);
    }

    #[test]
    fn explicit_sections_spell_out_derived_modes() {
        let g = BlockingGroup {
            safe_search: true,
            ..group("kids")
        };
        let m = explicit_sections(&g).unwrap();
        assert_eq!(m[&GroupSection::SafeSearch], SectionMode::Override);
        assert_eq!(m[&GroupSection::Services], SectionMode::Default);
        assert_eq!(m.len(), GroupSection::ALL.len());
        assert!(explicit_sections(&default_group()).is_none());
    }

    #[test]
    fn blank_default_ignores_the_response() {
        let d = BlockingGroup {
            response: BlockResponse::Refused,
            ..group(DEFAULT_GROUP_ID)
        };
        assert!(is_blank(&d));
        assert!(!is_blank(&default_group()));
    }
}
