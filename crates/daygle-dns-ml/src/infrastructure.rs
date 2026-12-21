//! Internet infrastructure that the AI's content labels never block.
//!
//! A filtering group's category block acts on the classifier's labels, and
//! the classifier reads names, not services: it called certificate
//! revocation lists "ads", Google's update servers "dating" and Firefox Sync
//! "ads", each confidently enough to block. Cutting these off breaks
//! certificate checks, updates, sign-in, time and location for every
//! client in the group. The names here keep their labels on screen but
//! never trigger a category block. A label the operator sets by hand still
//! blocks, and threat blocks are unaffected.
//!
//! Services the classifier misreads but a group may well want to block
//! (Netflix, Minecraft) are not infrastructure: they carry their right
//! label instead ([`known_category`]), and block by it.

/// Registrable domains and host suffixes whose every name is
/// infrastructure, matched on the name or any parent of it.
const SUFFIXES: &[&str] = &[
    // Certificate authorities: revocation lists, OCSP, issuer certificates.
    "accv.es",
    "amazontrust.com",
    "buypass.com",
    "buypass.no",
    "certigna.fr",
    "certum.pl",
    "comodoca.com",
    "d-trust.net",
    "dhimyotis.com",
    "digicert.com",
    "entrust.net",
    "globalsign.com",
    "globalsign.net",
    "harica.gr",
    "identrust.com",
    "lencr.org",
    "letsencrypt.org",
    "pki.goog",
    "quovadisglobal.com",
    "sectigo.com",
    "ssl.com",
    "starfieldtech.com",
    "usertrust.com",
    // Operating-system connectivity checks, time and updates.
    "msftconnecttest.com",
    "msftncsi.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "time.windows.com",
    "time.apple.com",
    "captive.apple.com",
    "mesu.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "time.google.com",
    "ntp.org",
    // Google's software download and update servers.
    "gvt1.com",
    "gvt1-cn.com",
    "gvt2.com",
    "gvt3.com",
    // Location services.
    "location.live.net",
    "location.services.mozilla.com",
    // Browser sync, updates and captive-portal checks.
    "sync.services.mozilla.com",
    "push.services.mozilla.com",
    "aus5.mozilla.org",
    "detectportal.firefox.com",
    // Phone number verification for Android messaging and calls.
    "phonedeviceverification-pa.googleapis.com",
    // Payment fraud checks at online checkouts.
    "forter.com",
    // More certificate authorities' status servers.
    "geotrust.com",
    "rapidssl.com",
    // Payments at checkouts and in apps.
    "braintreegateway.com",
    "smp-paymentservices.apple.com",
    // eSIM provisioning (GSMA discovery).
    "ds.gsma.com",
    // AWS WAF's bot challenge, which many sites load before their pages.
    "awswaf.com",
    // SafeSearch enforcement targets: blocking them breaks the enforcement.
    "forcesafesearch.google.com",
    "restrict.youtube.com",
    "restrictmoderate.youtube.com",
    "strict.bing.com",
    "safe.duckduckgo.com",
    // Chrome's own configuration service.
    "clientservices.googleapis.com",
    // Sign-in.
    "accounts.firefox.com",
    "auth.services.adobe.com",
    "adobeid-na1.services.adobe.com",
    "federatedid-na1.services.adobe.com",
    // Browser security lists and settings.
    "settings.services.mozilla.com",
    "firefox-settings-attachments.cdn.mozilla.net",
    "mitmdetection.services.mozilla.com",
    // Windows and Edge download and site reputation checks.
    "smartscreen.microsoft.com",
    // Device management and parental controls.
    "manage.microsoft.com",
    "family.microsoft.com",
    // NAS, firewall and antivirus updates and remote access.
    "synology.com",
    "quickconnect.to",
    "opnsense.org",
    "crowdsec.net",
    "clamav.net",
];

/// Services whose names the classifier reads wrongly, with the label they
/// carry instead (Netflix's video servers read as "adult", Minecraft's
/// sign-in as "ads"). Unlike infrastructure these still block: a group
/// that blocks "gaming" blocks Minecraft, by its right label. An operator's
/// relabel still wins. Matched like [`SUFFIXES`], the longest match first.
const KNOWN_LABELS: &[(&str, &str)] = &[
    // Netflix's video servers and image and script hosts.
    ("nflxvideo.net", "streaming"),
    ("nflxso.net", "streaming"),
    ("nflximg.net", "streaming"),
    ("nflxext.com", "streaming"),
    ("indazn.com", "streaming"),
    ("dailymotion.com", "streaming"),
    // Games and their sign-in, chat and stores.
    ("minecraft-services.net", "gaming"),
    ("xboxlive.com", "gaming"),
    ("xboxservices.com", "gaming"),
    ("privatemessages.roblox.com", "gaming"),
    // News.
    ("ntp.msn.com", "news"),
    // Content delivery and cloud hosting.
    ("ampproject.org", "cdn"),
    ("ctfassets.net", "cdn"),
    ("resources.office.net", "cdn"),
    ("msedge.net", "cdn"),
    ("boltdns.net", "cdn"),
    ("brightcove.net", "cdn"),
    ("fontawesome.com", "cdn"),
    ("trafficmanager.net", "cloud"),
    ("firebasestorage.googleapis.com", "cloud"),
    ("footprintdns.com", "internet-infrastructure"),
    ("akadns.net", "internet-infrastructure"),
    // Developer tools and package downloads.
    ("rustup.rs", "developer"),
    ("astral.sh", "developer"),
    ("gradle.org", "developer"),
    ("tfhub.dev", "developer"),
    // Read as "dating", the classifier's catch-all: Disney+'s API and
    // image hosts, YouTube's channel images, and a few ordinary sites.
    ("bamgrid.com", "streaming"),
    ("ggpht.com", "cdn"),
    ("imgur.com", "social"),
    ("kaggle.com", "developer"),
    ("wayfair.com", "shopping"),
    ("zepp.com", "iot"),
    ("posthog.com", "telemetry"),
    ("pushwoosh.com", "telemetry"),
    ("doofinder.com", "business"),
    // Company sites read as remote access (Microsoft's account, support
    // and Store pages) or dating (HP's driver downloads). The update and
    // device-management hosts under them stay infrastructure.
    ("microsoft.com", "business"),
    ("hp.com", "business"),
    // Advertising and audience sync hosts read as dating, adult, file
    // sharing, remote access or dynamic DNS.
    ("dotomi.com", "ads"),
    ("mgid.com", "ads"),
    ("adform.net", "ads"),
    ("gumgum.com", "ads"),
    ("id5-sync.com", "ads"),
    ("eu-3-id5-sync.com", "ads"),
    ("eu-4-id5-sync.com", "ads"),
    ("media.net", "ads"),
    ("demdex.net", "ads"),
    ("tapad.com", "ads"),
    ("rfihub.com", "ads"),
    ("e-planning.net", "ads"),
    ("deepintent.com", "ads"),
    ("adrta.com", "ads"),
    ("jampp.com", "ads"),
    ("tynt.com", "ads"),
    ("sharethis.com", "ads"),
    ("360yield.com", "ads"),
    ("contextweb.com", "ads"),
    ("useinsider.com", "ads"),
    // Cookie-consent services read as remote access: a group blocking it
    // broke sites' cookie banners.
    ("onetrust.com", "business"),
    ("cookielaw.org", "business"),
    ("trustarc.com", "business"),
    // Analytics and session recording read as URL shorteners or adult.
    ("clarity.ms", "telemetry"),
    ("heatmap.com", "telemetry"),
    ("hotjar.com", "telemetry"),
    ("omtrdc.net", "telemetry"),
    ("nelreports.net", "telemetry"),
    ("adobedtm.com", "telemetry"),
    ("adjust.com", "telemetry"),
    // More advertising and audience sync hosts read as dating or remote
    // access.
    ("zeotap.com", "ads"),
    ("sharethrough.com", "ads"),
    ("rundsp.com", "ads"),
    ("ctnsnet.com", "ads"),
    ("eskimi.com", "ads"),
    ("bidtheatre.com", "ads"),
    ("clmbtech.com", "ads"),
    ("ambientdsp.com", "ads"),
    ("ml314.com", "ads"),
    ("inner-active.mobi", "ads"),
    ("tremorhub.com", "ads"),
    ("crwdcntrl.net", "ads"),
    // Ordinary services read as remote access, dynamic DNS, URL
    // shorteners or file sharing.
    ("taobao.com", "shopping"),
    ("shop.app", "shopping"),
    ("alipay.com", "finance"),
    ("zip.co", "finance"),
    ("devolutions.net", "business"),
    ("acrobat.com", "business"),
    ("bitwarden.com", "security"),
    ("bitwarden.net", "security"),
    ("pythonhosted.org", "developer"),
    ("ntfy.sh", "messaging"),
    ("wikimedia.org", "education"),
    ("wikipedia.org", "education"),
    ("openai.com", "ai"),
    ("icanhazip.com", "internet-infrastructure"),
];

/// First labels that name a certificate service on any authority's domain
/// (`ocsp.example-ca.com`, `crl3.example-ca.com`).
const SERVICE_LABELS: &[&str] = &["ocsp", "crl"];

/// Whether `domain` is infrastructure a category block must not cut off.
pub fn is_infrastructure(domain: &str) -> bool {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    has_service_label(&domain)
        || is_route53_name_server(&domain)
        || SUFFIXES.iter().any(|suffix| under(&domain, suffix))
}

/// Whether `domain` (lowercased) is one of Amazon Route 53's name servers
/// (`ns-1110.awsdns-10.org`, `ns-1843.awsdns-38.co.uk`): Amazon's
/// `awsdns-00` to `awsdns-63` domains under .com, .net, .org and .co.uk,
/// read as "DNS bypass" or "dynamic DNS". Only that set: anyone could
/// register `awsdns-123456789.com`, which must not escape category blocks.
fn is_route53_name_server(domain: &str) -> bool {
    ["com", "net", "org", "co.uk"].iter().any(|tld| {
        domain
            .strip_suffix(tld)
            .and_then(|head| head.strip_suffix('.'))
            .map(|head| head.rsplit('.').next().unwrap_or(head))
            .and_then(|label| label.strip_prefix("awsdns-"))
            .is_some_and(|n| {
                n.len() == 2
                    && n.chars().all(|c| c.is_ascii_digit())
                    && n.parse::<u8>().is_ok_and(|n| n <= 63)
            })
    })
}

/// Whether `domain` (lowercased) starts with a certificate service label.
fn has_service_label(domain: &str) -> bool {
    let first = domain.split('.').next().unwrap_or_default();
    domain.contains('.')
        && SERVICE_LABELS.iter().any(|label| {
            first
                .strip_prefix(label)
                .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
        })
}

/// Whether `domain` is `suffix` or a name under it.
fn under(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.'))
}

/// The label a known service carries in place of the classifier's (see
/// [`KNOWN_LABELS`]), when `domain` is one.
///
/// Infrastructure named more specifically than the known service stays
/// infrastructure: `microsoft.com` is business, but its update and
/// device-management hosts keep never blocking.
pub fn known_category(domain: &str) -> Option<&'static str> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let (suffix, category) = KNOWN_LABELS
        .iter()
        .filter(|(suffix, _)| under(&domain, suffix))
        .max_by_key(|(suffix, _)| suffix.len())?;
    let infrastructure_below = has_service_label(&domain)
        || SUFFIXES
            .iter()
            .any(|infra| infra.len() > suffix.len() && under(&domain, infra));
    (!infrastructure_below).then_some(*category)
}

#[cfg(test)]
mod tests {
    use super::{is_infrastructure, known_category};

    #[test]
    fn infrastructure_names_and_their_subdomains_match() {
        for name in [
            "publication.certigna.fr",
            "publication.dhimyotis.com",
            "gvt1.com",
            "rr1---sn-uxanug5-hxaes.gvt1.com",
            "edgedl.me.gvt1.com",
            "sync-1-us-west1-g.sync.services.mozilla.com",
            "inference.location.live.net",
            "phonedeviceverification-pa.googleapis.com",
            "cdn3.forter.com",
            "dns.msftncsi.com",
            "ocsp.example-ca.com",
            "crl3.example-ca.com",
            "CDN0.FORTER.COM.",
        ] {
            assert!(is_infrastructure(name), "{name}");
        }
    }

    #[test]
    fn lookalikes_and_ordinary_names_do_not_match() {
        for name in [
            "notforter.com",
            "forter.com.evil.example",
            "gvt1.com.example",
            "location.services.mozilla.com.example",
            "googleapis.com",
            "other-pa.googleapis.com",
            "ocspfake.example.com",
            "crlx.example.com",
            "ocsp",
            "imgur.com",
        ] {
            assert!(!is_infrastructure(name), "{name}");
        }
    }

    #[test]
    fn more_infrastructure_matches() {
        for name in [
            "lpa.ds.gsma.com",
            "edge.sdk.awswaf.com",
            "forcesafesearch.google.com",
            "js.braintreegateway.com",
            "account.synology.com",
            "usc.quickconnect.to",
            "rulesets.opnsense.org",
            "database.clamav.net",
            "api.accounts.firefox.com",
            "firefox.settings.services.mozilla.com",
            "agentsnprim.manage.microsoft.com",
            "public.settings.family.microsoft.com",
            "auth.services.adobe.com",
            "status.rapidssl.com",
            "ns-1110.awsdns-10.org",
            "ns-1843.awsdns-38.co.uk",
            "ns-106.awsdns-13.com",
            "ns-512.awsdns-00.net",
            "awsdns-10.org",
        ] {
            assert!(is_infrastructure(name), "{name}");
        }
        for name in [
            "awsdns-10.example",
            "notawsdns-10.org",
            "awsdns-x1.org",
            "awsdns-.com",
            "awsdns-64.com",
            "awsdns-1.com",
            "awsdns-123456789.com",
            "ns-1.awsdns-123456789.com",
        ] {
            assert!(!is_infrastructure(name), "{name}");
        }
        for name in ["sstats.adobe.com", "telemetry.mozilla.org", "microsoft.com"] {
            assert!(!is_infrastructure(name), "{name}");
        }
    }

    #[test]
    fn known_services_carry_their_own_label() {
        for (name, label) in [
            ("ipv4-c090-syd002-ix.1.oca.nflxvideo.net", "streaming"),
            ("authorization.franchise.minecraft-services.net", "gaming"),
            ("store.mktpl.minecraft-services.net", "gaming"),
            ("chat.xboxlive.com", "gaming"),
            ("ntp.msn.com", "news"),
            ("NTP.MSN.COM.", "news"),
            ("cdn.ampproject.org", "cdn"),
            ("vscode-sync.trafficmanager.net", "cloud"),
            ("sh.rustup.rs", "developer"),
            ("account.microsoft.com", "business"),
            ("support.microsoft.com", "business"),
            ("ftp.hp.com", "business"),
            ("dclk-match.dotomi.com", "ads"),
            ("eu-4-id5-sync.com", "ads"),
            ("c.clarity.ms", "telemetry"),
            ("geolocation.onetrust.com", "business"),
            ("disney.api.edge.bamgrid.com", "streaming"),
            ("yt3.ggpht.com", "cdn"),
            ("i.imgur.com", "social"),
            ("us.i.posthog.com", "telemetry"),
            ("cdn.cookielaw.org", "business"),
            ("choices.trustarc.com", "business"),
            ("ut.taobao.com", "shopping"),
            ("iclientgw.alipay.com", "finance"),
            ("assets.adobedtm.com", "telemetry"),
            ("app.adjust.com", "telemetry"),
            ("spl.zeotap.com", "ads"),
            ("match.sharethrough.com", "ads"),
            ("icons.bitwarden.net", "security"),
            ("files.pythonhosted.org", "developer"),
            ("upload.wikimedia.org", "education"),
            ("files.openai.com", "ai"),
            ("ntfy.sh", "messaging"),
            ("ipv4.icanhazip.com", "internet-infrastructure"),
        ] {
            assert_eq!(known_category(name), Some(label), "{name}");
        }
        for name in [
            "browser.events.data.msn.com",
            "msn.com",
            "metrics.roblox.com",
            "notnflxvideo.net",
            "nflxvideo.net.example",
            // Infrastructure under a known service stays infrastructure.
            "update.microsoft.com",
            "fe2.update.microsoft.com",
            "agentsnprim.manage.microsoft.com",
            "data-edge.smartscreen.microsoft.com",
            "ocsp.microsoft.com",
        ] {
            assert_eq!(known_category(name), None, "{name}");
        }
        assert!(is_infrastructure("data-edge.smartscreen.microsoft.com"));
    }
}
