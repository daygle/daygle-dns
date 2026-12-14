//! Registered domains: the name a domain was registered as, which several
//! checks compare (a CNAME target on another registered domain is third
//! party; registration dates are looked up per registered domain).

/// Second-level labels that are part of a country's public suffix
/// (`example.co.uk`).
const SECOND_LEVEL: &[&str] = &[
    "co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "nic", "mil", "ltd",
    "plc", "sch", "nom", "info", "biz", "gen", "web", "in",
];

/// The label a domain was registered as, and how many labels the registered
/// name has (3 for `shop.example.co.uk`, else 2).
fn label_and_len(qname: &str) -> Option<(&str, usize)> {
    let mut labels = qname.rsplit('.');
    let tld = labels.next()?;
    let second = labels.next()?;
    if tld.len() == 2 && SECOND_LEVEL.contains(&second) {
        if let Some(third) = labels.next() {
            return Some((third, 3));
        }
    }
    Some((second, 2))
}

/// The label a domain was registered as: `example` for `www.example.com`
/// and `shop.example.co.uk`. `None` for a single-label name.
pub fn registered_label(qname: &str) -> Option<&str> {
    label_and_len(qname).map(|(label, _)| label)
}

/// The domain a name was registered as: `example.com` for
/// `www.example.com`, `example.co.uk` for `shop.example.co.uk`. `None` for
/// a single-label name.
pub fn registered_domain(qname: &str) -> Option<&str> {
    let (_, keep) = label_and_len(qname)?;
    // The domain is the last `keep` labels: it starts after the dot before
    // them, the `keep - 1`th dot from the right. Matching the label's text
    // instead would find an earlier label with the same name.
    let start = qname
        .rmatch_indices('.')
        .nth(keep - 1)
        .map_or(0, |(dot, _)| dot + 1);
    Some(&qname[start..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_labels_and_domains() {
        assert_eq!(registered_label("www.example.com"), Some("example"));
        assert_eq!(registered_label("shop.example.co.uk"), Some("example"));
        assert_eq!(registered_label("example.co"), Some("example"));
        assert_eq!(registered_label("localhost"), None);
        assert_eq!(
            registered_domain("a.b.example.co.uk"),
            Some("example.co.uk")
        );
        assert_eq!(registered_domain("www.example.com"), Some("example.com"));
        // A label repeated earlier in the name must not move the start.
        assert_eq!(
            registered_domain("example.example.com"),
            Some("example.com")
        );
        assert_eq!(
            registered_domain("a.test.example.example.com"),
            Some("example.com")
        );
        assert_eq!(
            registered_domain("example.example.co.uk"),
            Some("example.co.uk")
        );
    }
}
