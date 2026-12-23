//! Data model for Advanced Blocking: named per-client-group allow/block
//! policies with domain lists, regex patterns and a configurable response.
//!
//! These are plain serializable structures shared by the storage layer
//! (`daygle-dns-authoritative`) and the matching engine
//! (`daygle-dns-policy`); neither the compiled regex nor any runtime state
//! lives here.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::AiMode;
use crate::schedule::ScheduleWindow;

/// What to answer when a query is blocked by an Advanced Blocking group.
///
/// Serialized adjacently-tagged so the API/DB round-trips as
/// `{"kind":"nx_domain"}` or `{"kind":"redirect","address":"0.0.0.0"}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "address", rename_all = "snake_case")]
pub enum BlockResponse {
    /// NXDOMAIN - the name does not exist.
    #[default]
    NxDomain,
    /// REFUSED.
    Refused,
    /// Empty NODATA (NOERROR, no records).
    NoData,
    /// Synthesize an address answer pointing at this IP (e.g. `0.0.0.0`).
    Redirect(std::net::IpAddr),
}

/// The id of the Default filtering group: the settings every other group
/// can use or add to section by section, and the policy for clients no
/// other group covers. It is stored like any group, created the first time
/// it is saved, always evaluated last and covers every client.
pub const DEFAULT_GROUP_ID: &str = "default";

/// The name the Default group is stored and explained under.
pub const DEFAULT_GROUP_NAME: &str = "Default";

/// A part of a group's settings that can follow the Default group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupSection {
    /// The blocked response.
    Response,
    /// Custom allow and block domains and patterns.
    Rules,
    /// Security categories, blocked TLDs and the two response filters.
    Security,
    /// Privacy categories (native tracking included).
    Privacy,
    /// Blocked services.
    Services,
    /// Blocked AI content categories.
    Categories,
    /// Group-scoped blocklists.
    Blocklists,
    /// Safe Search and YouTube Restricted Mode.
    SafeSearch,
    /// AI threat blocking mode.
    Ai,
}

impl GroupSection {
    /// Every section, in the console's order.
    pub const ALL: [GroupSection; 9] = [
        GroupSection::Response,
        GroupSection::Security,
        GroupSection::Privacy,
        GroupSection::Services,
        GroupSection::Categories,
        GroupSection::Blocklists,
        GroupSection::Ai,
        GroupSection::SafeSearch,
        GroupSection::Rules,
    ];

    /// Whether the section is a set of entries a group can add to the
    /// Default's (`SectionMode::Add`), rather than a single choice.
    pub fn is_list(self) -> bool {
        !matches!(
            self,
            GroupSection::Response | GroupSection::SafeSearch | GroupSection::Ai
        )
    }
}

/// How a group uses one section of the Default group's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionMode {
    /// Use the Default group's settings; the group's own are ignored.
    Default,
    /// The Default group's entries plus the group's own (list sections; a
    /// single-choice section treats it as `Override`).
    Add,
    /// The group's own settings alone.
    Override,
}

/// One Advanced Blocking group: a set of client networks and the allow/block
/// rules applied to their queries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockingGroup {
    /// Primary key (UUID).
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Whether the group is evaluated.
    pub enabled: bool,
    /// Who the group applies to: networks (CIDR), addresses, network names,
    /// the listener names `dot`/`doh`/`doq`, and `account:<name>` entries.
    /// Empty means every client.
    pub clients: Vec<String>,
    /// Allowed domains (exact or `*.suffix`) - a whitelist that overrides the
    /// block rules for matching names.
    pub allow: Vec<String>,
    /// Blocked domains (exact or `*.suffix`).
    pub block: Vec<String>,
    /// Allow regex patterns - matched names are never blocked (override).
    pub allow_regex: Vec<String>,
    /// Block regex patterns.
    pub block_regex: Vec<String>,
    /// Names of the remote blocklist sources (scope `groups`) this group
    /// blocks with.
    #[serde(default)]
    pub blocklists: Vec<String>,
    /// Response returned for blocked queries.
    pub response: BlockResponse,
    /// How AI *threat* auto-blocking applies to these clients: `None`
    /// follows the global `ai.mode`, `Some(Train)` records threats without
    /// blocking them, and `Some(Enforce)` auto-blocks them even when the
    /// global mode is Train. The first enabled group a client belongs to
    /// decides; clients in no group follow the global mode.
    #[serde(default)]
    pub ai_mode: Option<AiMode>,
    /// Force Safe Search on Google, Bing and DuckDuckGo for these clients.
    /// Like `ai_mode`, the first enabled group a client belongs to
    /// decides (the global switch applies to everyone either way).
    #[serde(default)]
    pub safe_search: bool,
    /// Force YouTube Restricted Mode for these clients (same rule).
    #[serde(default)]
    pub youtube_restricted: bool,
    /// When the group applies; empty means always. Outside its windows the
    /// group is skipped as if it did not exist.
    #[serde(default)]
    pub schedule: Vec<ScheduleWindow>,
    /// Services (by id, e.g. `tiktok`) whose domains the group blocks.
    #[serde(default)]
    pub blocked_services: Vec<String>,
    /// AI content categories this group blocks (lowercase labels, e.g.
    /// `gambling`, `ads`). The scanner only *labels* a domain; blocking a
    /// label is an operator policy, scoped to these clients. Independent of
    /// `ai_mode`, which governs auto-blocking of detected threats.
    #[serde(default)]
    pub blocked_categories: Vec<String>,
    /// Security categories (by id, e.g. `dynamic_dns`) whose built-in lists
    /// the group blocks.
    #[serde(default)]
    pub blocked_security: Vec<String>,
    /// Top-level domains (lowercase punycode, no dots, e.g. `zip`) whose
    /// every name the group blocks.
    #[serde(default)]
    pub blocked_tlds: Vec<String>,
    /// Block answers that carry private, loopback or link-local addresses
    /// for public names (DNS rebinding protection) for these clients.
    #[serde(default)]
    pub block_local_addresses: bool,
    /// Block answers that carry unusually large payloads (NULL records, or
    /// more TXT data than everyday use needs) for these clients.
    #[serde(default)]
    pub limit_payloads: bool,
    /// How each section follows the Default group. A section missing here
    /// (every section of a group saved before the Default group existed, or
    /// by an API client that does not send this) follows the Default when
    /// the group's own setting for it is empty or off, and is the group's
    /// own otherwise. Ignored on the Default group itself.
    #[serde(default)]
    pub sections: Option<BTreeMap<GroupSection, SectionMode>>,
    /// Ordering position (lower groups are evaluated first).
    pub position: i64,
    /// When the group was last created or edited through the console or API,
    /// as RFC 3339. `null` for rows that predate this field and have not been
    /// edited since; reordering alone does not change it.
    #[serde(default)]
    pub last_modified_at: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Payload to create or update an Advanced Blocking group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockingGroupInput {
    /// The group being edited: updated by id, so it can be renamed. Without
    /// one, a group with the same name is updated in place or a new one is
    /// created.
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub clients: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub block: Vec<String>,
    #[serde(default)]
    pub allow_regex: Vec<String>,
    #[serde(default)]
    pub block_regex: Vec<String>,
    #[serde(default)]
    pub blocklists: Vec<String>,
    #[serde(default)]
    pub response: BlockResponse,
    #[serde(default)]
    pub ai_mode: Option<AiMode>,
    #[serde(default)]
    pub safe_search: bool,
    #[serde(default)]
    pub youtube_restricted: bool,
    #[serde(default)]
    pub schedule: Vec<ScheduleWindow>,
    #[serde(default)]
    pub blocked_services: Vec<String>,
    #[serde(default)]
    pub blocked_categories: Vec<String>,
    #[serde(default)]
    pub blocked_security: Vec<String>,
    #[serde(default)]
    pub blocked_tlds: Vec<String>,
    #[serde(default)]
    pub block_local_addresses: bool,
    #[serde(default)]
    pub limit_payloads: bool,
    #[serde(default)]
    pub sections: Option<BTreeMap<GroupSection, SectionMode>>,
}

impl BlockingGroup {
    /// The Default group as it is until it is first saved: it sets nothing.
    pub fn unsaved_default() -> Self {
        Self {
            id: DEFAULT_GROUP_ID.to_string(),
            name: DEFAULT_GROUP_NAME.to_string(),
            enabled: true,
            clients: Vec::new(),
            allow: Vec::new(),
            block: Vec::new(),
            allow_regex: Vec::new(),
            block_regex: Vec::new(),
            blocklists: Vec::new(),
            response: BlockResponse::default(),
            ai_mode: None,
            safe_search: false,
            youtube_restricted: false,
            schedule: Vec::new(),
            blocked_services: Vec::new(),
            blocked_categories: Vec::new(),
            blocked_security: Vec::new(),
            blocked_tlds: Vec::new(),
            block_local_addresses: false,
            limit_payloads: false,
            sections: None,
            position: 0,
            last_modified_at: None,
        }
    }

    /// Whether this is the Default group.
    pub fn is_default(&self) -> bool {
        self.id == DEFAULT_GROUP_ID
    }

    /// The input that saves this group back unchanged (by id).
    pub fn to_input(&self) -> BlockingGroupInput {
        BlockingGroupInput {
            id: Some(self.id.clone()),
            name: self.name.clone(),
            enabled: self.enabled,
            clients: self.clients.clone(),
            allow: self.allow.clone(),
            block: self.block.clone(),
            allow_regex: self.allow_regex.clone(),
            block_regex: self.block_regex.clone(),
            blocklists: self.blocklists.clone(),
            response: self.response.clone(),
            ai_mode: self.ai_mode,
            safe_search: self.safe_search,
            youtube_restricted: self.youtube_restricted,
            schedule: self.schedule.clone(),
            blocked_services: self.blocked_services.clone(),
            blocked_categories: self.blocked_categories.clone(),
            blocked_security: self.blocked_security.clone(),
            blocked_tlds: self.blocked_tlds.clone(),
            block_local_addresses: self.block_local_addresses,
            limit_payloads: self.limit_payloads,
            sections: self.sections.clone(),
        }
    }
}
