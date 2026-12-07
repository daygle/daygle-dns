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
];

/// First labels that name a certificate service on any authority's domain
/// (`ocsp.example-ca.com`, `crl3.example-ca.com`).
const SERVICE_LABELS: &[&str] = &["ocsp", "crl"];

/// Whether `domain` is infrastructure a category block must not cut off.
pub fn is_infrastructure(domain: &str) -> bool {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let first = domain.split('.').next().unwrap_or_default();
    if domain.contains('.')
        && SERVICE_LABELS.iter().any(|label| {
            first
                .strip_prefix(label)
                .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit()))
        })
    {
        return true;
    }
    SUFFIXES.iter().any(|suffix| {
        domain == *suffix
            || domain
                .strip_suffix(suffix)
                .is_some_and(|head| head.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::is_infrastructure;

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
}
