//! The verifying second pass: a cheap primary classifier's *threat* verdicts
//! get re-checked against an independent (more expensive) classifier.
//!
//! Design table from [`crate::backend`]: the fastText/heuristic classifier is
//! the primary; the MiniLM/ONNX verifier corroborates or refutes threat
//! verdicts. Content-category verdicts (severity `Info`) pass through
//! untouched - the verifier's job is to raise confidence in (or veto)
//! something that could auto-block.
//!
//! Rules (deliberately conservative, train-first stays the default):
//!
//! | Verifier result                                  | Effect                              |
//! |--------------------------------------------------|-------------------------------------|
//! | same threat category, at or above its threshold  | corroboration (confidence kept)     |
//! | different category, at or above its threshold    | severity `Disputed`: never blocks   |
//! | below its threshold, or no verdict               | annotation (`unverified`), keep base |
//!
//! A dispute never destroys information: the category and confidence are
//! kept, verdicts remain visible in the console, and the operator allowlist
//! still outranks anything derived here.

use crate::backend::{ClassificationInput, DomainClassifier, Severity, Verdict};
use arc_swap::ArcSwap;
use daygle_dns_core::config::AiSettings;
use std::sync::Arc;

/// Any primary + verifier pair. `threshold` (`ai.verifier_threshold`,
/// default 0.35 cosine for MiniLM) is where the verifier's answer starts to
/// count: below it, it neither corroborates nor disputes.
///
/// The classifier name recorded on verdicts is composed from the inner
/// backends at construction time (e.g. `fasttext+minilm-onnx`), so the
/// console's Backend column names the actual pipeline rather than the
/// opaque stage it implements.
pub struct VerifyingBackend<B, V> {
    pub base: B,
    pub verifier: V,
    threshold: f32,
    name: String,
    /// The verifier's name, read once: `classify` runs per domain on the
    /// scan's worker threads, and asking the verifier for an owned name on
    /// every unverified verdict was a needless allocation there.
    verifier_name: String,
    binary_policy: Option<Arc<ArcSwap<AiSettings>>>,
}

impl<B, V> VerifyingBackend<B, V>
where
    B: DomainClassifier,
    V: DomainClassifier,
{
    pub fn new(base: B, verifier: V, threshold: f32) -> Self {
        let verifier_name = verifier.name();
        let name = format!("{}+{verifier_name}", base.name());
        Self {
            base,
            verifier,
            threshold,
            name,
            verifier_name,
            binary_policy: None,
        }
    }

    #[cfg(any(feature = "verifier-onnx", test))]
    pub(crate) fn with_binary_policy(mut self, settings: Arc<ArcSwap<AiSettings>>) -> Self {
        if crate::backend::is_binary_backend(&self.name) {
            self.binary_policy = Some(settings);
        }
        self
    }
}

/// What the verify stage appends to a threat's evidence when the verifier
/// agrees. The signal report ([`crate::assessment`]) and the corroborated-
/// training query in the store read it back, so all three share this.
pub(crate) const CORROBORATED_NOTE: &str = ", corroborated by ";

/// The verifier's agreement is recorded, but the model's confidence is kept:
/// the verifier's number is an embedding's cosine similarity to a category
/// centroid, not a probability. Taking it as the confidence turned a 12%
/// model reading into a 50% threat whenever the embedding sat near the
/// malware centroid.
fn corroborated(v: Verdict, base: Verdict) -> Verdict {
    Verdict {
        evidence: format!(
            "{}{CORROBORATED_NOTE}{} ({})",
            base.evidence, v.category, v.evidence
        ),
        ..base
    }
}

fn disputed(mut base: Verdict, verifier: Verdict) -> Verdict {
    // `Disputed`, not `Info`: the block snapshot goes by category and
    // confidence, so a threat merely relabelled `Info` still auto-blocked.
    base.severity = Severity::Disputed;
    base.evidence = format!(
        "{}, verifier disagrees (category '{}', {}): disputed",
        base.evidence, verifier.category, verifier.evidence
    );
    base
}

/// What the verify stage appends when it sets the verifier's disagreement
/// aside because the name is random letters.
pub(crate) const RANDOM_NAME_NOTE: &str =
    ", verifier's reading set aside: the name is random letters";

fn random_name(base: Verdict, verifier: Verdict) -> Verdict {
    Verdict {
        evidence: format!(
            "{}{RANDOM_NAME_NOTE} (it read category '{}', {})",
            base.evidence, verifier.category, verifier.evidence
        ),
        ..base
    }
}

fn annotated(base: Verdict, verifier_name: &str) -> Verdict {
    Verdict {
        evidence: format!("{}, unverified by {verifier_name}", base.evidence),
        ..base
    }
}

impl<B, V> DomainClassifier for VerifyingBackend<B, V>
where
    B: DomainClassifier,
    V: DomainClassifier,
{
    fn name(&self) -> String {
        self.name.clone()
    }

    // The verifier never emits categories of its own; the primary backend's
    // list is the pipeline's.
    fn categories(&self) -> Vec<String> {
        self.base.categories()
    }

    fn classify(&self, input: &ClassificationInput) -> Option<Verdict> {
        let base = self.base.classify(input)?;
        if base.severity != Severity::Threat {
            return Some(base);
        }
        match self
            .verifier
            .classify(input)
            .filter(|v| v.confidence >= self.threshold)
        {
            // Labels compare case-insensitively: fastText labels are
            // lowercased on load, but a centroid file (hand-written or
            // refreshed) may spell the same label `Phishing`, which turned
            // every agreement into a dispute.
            Some(v) if v.category.eq_ignore_ascii_case(&base.category) => {
                Some(corroborated(v, base))
            }
            Some(v)
                if base.category == crate::backend::BINARY_THREAT_LABEL
                    && self.binary_policy.as_ref().is_some_and(|settings| {
                        settings.load().is_auto_block_category(&v.category)
                    }) =>
            {
                Some(corroborated(v, base))
            }
            // A word embedding has nothing to read in random letters: its
            // "category" for `qsxmlczgojkfr.space` is noise (cosines of 0.35
            // to 0.56, a different category for each name), and disputing on
            // it kept such names out of the AI's record even after threat
            // feeds listed them.
            Some(v) if crate::evidence::reads_as_random_name(&input.domain) => {
                Some(random_name(base, v))
            }
            Some(v) => {
                // A confident disagreement on the category destroys the
                // threat's plausibility even if the verifier is itself just
                // a heuristic: two cheap signals disagreeing is noise, and
                // this stage feeds enforce mode.
                Some(disputed(base, v))
            }
            None => Some(annotated(base, &self.verifier_name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::ClassificationInput;

    fn verdict(category: &str, confidence: f32, severity: Severity) -> Verdict {
        Verdict {
            category: category.to_string(),
            confidence,
            severity,
            evidence: format!("test '{category}'"),
            threat_score: None,
        }
    }

    struct Fixed(Option<Verdict>);
    impl DomainClassifier for Fixed {
        fn name(&self) -> String {
            if self
                .0
                .as_ref()
                .is_some_and(|v| v.category == crate::backend::BINARY_THREAT_LABEL)
            {
                crate::backend::BINARY_BACKEND_NAME.to_string()
            } else {
                "fixed".to_string()
            }
        }
        fn classify(&self, _input: &ClassificationInput) -> Option<Verdict> {
            self.0.clone()
        }
    }

    fn threat_input() -> ClassificationInput {
        ClassificationInput::domain_only("evil.example")
    }

    #[test]
    fn info_verdicts_pass_through_untouched() {
        let backend = VerifyingBackend::new(
            Fixed(Some(verdict("news", 0.8, Severity::Info))),
            Fixed(Some(verdict("shopping", 0.9, Severity::Info))),
            0.35,
        );
        let v = backend.classify(&threat_input()).unwrap();
        // Base info verdict survives even though the verifier disagrees, and
        // no second-pass annotation is applied.
        assert_eq!(v.category, "news");
        assert_eq!(v.severity, Severity::Info);
        assert!(!v.evidence.contains("disagrees"));
    }

    #[test]
    fn agreement_corroborates_without_taking_the_cosine_as_confidence() {
        // A weak reading stays weak: the cosine is not a probability.
        let backend = VerifyingBackend::new(
            Fixed(Some(verdict("malware", 0.12, Severity::Threat))),
            Fixed(Some(verdict("malware", 0.5, Severity::Threat))),
            0.35,
        );
        let v = backend.classify(&threat_input()).unwrap();
        assert_eq!(v.category, "malware");
        assert_eq!(v.severity, Severity::Threat);
        assert_eq!(v.confidence, 0.12);
        assert!(v.evidence.contains("corroborated"));
        // Nor is a strong one lowered.
        let backend = VerifyingBackend::new(
            Fixed(Some(verdict("phishing", 0.95, Severity::Threat))),
            Fixed(Some(verdict("phishing", 0.4, Severity::Threat))),
            0.35,
        );
        assert_eq!(backend.classify(&threat_input()).unwrap().confidence, 0.95);
    }

    #[test]
    fn binary_finding_keeps_the_verifiers_ordinary_and_suppressed_vetoes() {
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let check = |label| {
            VerifyingBackend::new(
                Fixed(Some(verdict(
                    crate::backend::BINARY_THREAT_LABEL,
                    0.8,
                    Severity::Threat,
                ))),
                Fixed(Some(verdict(label, 0.9, Severity::Info))),
                0.35,
            )
            .with_binary_policy(settings.clone())
            .classify(&threat_input())
            .unwrap()
            .severity
        };
        assert_eq!(check("phishing"), Severity::Threat);
        assert_eq!(check("news"), Severity::Disputed);
        let mut suppressed = (*settings.load_full()).clone();
        suppressed.auto_block_removals.push("phishing".to_string());
        settings.store(Arc::new(suppressed));
        assert_eq!(check("phishing"), Severity::Disputed);
    }

    #[test]
    fn agreement_ignores_label_case() {
        let backend = VerifyingBackend::new(
            Fixed(Some(verdict("phishing", 0.55, Severity::Threat))),
            Fixed(Some(verdict("Phishing", 0.9, Severity::Info))),
            0.35,
        );
        let v = backend.classify(&threat_input()).unwrap();
        assert_eq!(v.severity, Severity::Threat);
        assert!(v.evidence.contains("corroborated"), "{}", v.evidence);
    }

    #[test]
    fn disagreement_downgrades_threat() {
        let backend = VerifyingBackend::new(
            Fixed(Some(verdict("phishing", 0.99, Severity::Threat))),
            Fixed(Some(verdict("news", 0.7, Severity::Info))),
            0.35,
        );
        let v = backend.classify(&threat_input()).unwrap();
        assert_eq!(v.category, "phishing", "original category stays visible");
        assert_eq!(v.severity, Severity::Disputed, "verifier veto disputes");
        assert!(v.evidence.contains("disagrees"));
    }

    #[test]
    fn random_letter_names_keep_the_threat_over_a_disagreement() {
        let backend = VerifyingBackend::new(
            Fixed(Some(verdict("malware", 0.87, Severity::Threat))),
            Fixed(Some(verdict("security", 0.51, Severity::Info))),
            0.35,
        );
        for random in ["mqwaoumfgexuq.site", "nebpfhqbnkvab.site"] {
            let v = backend
                .classify(&ClassificationInput::domain_only(random))
                .unwrap();
            assert_eq!(v.severity, Severity::Threat, "{random}");
            assert_eq!(v.confidence, 0.87, "confidence is not raised");
            assert!(v.evidence.contains(RANDOM_NAME_NOTE), "{}", v.evidence);
        }
        // A platform's generated id under its shared suffix, and an ordinary
        // name, are still disputed.
        for name in [
            "dfhkkpbuskwyw.cloudfront.net",
            "evil.example",
            "microsoftonline.com",
        ] {
            let v = backend
                .classify(&ClassificationInput::domain_only(name))
                .unwrap();
            assert_eq!(v.severity, Severity::Disputed, "{name}");
        }
    }

    #[test]
    fn verifier_answers_below_its_threshold_do_not_count() {
        // Neither a weak disagreement nor a weak agreement changes the
        // primary's verdict.
        for weak in ["news", "phishing"] {
            let backend = VerifyingBackend::new(
                Fixed(Some(verdict("phishing", 0.99, Severity::Threat))),
                Fixed(Some(verdict(weak, 0.2, Severity::Info))),
                0.35,
            );
            let v = backend.classify(&threat_input()).unwrap();
            assert_eq!(v.severity, Severity::Threat);
            assert_eq!(v.confidence, 0.99);
            assert!(v.evidence.contains("unverified"), "{}", v.evidence);
        }
    }

    #[test]
    fn no_verifier_verdict_annotates_but_keeps_base() {
        let backend = VerifyingBackend::new(
            Fixed(Some(verdict("malware", 0.99, Severity::Threat))),
            Fixed(None),
            0.35,
        );
        let v = backend.classify(&threat_input()).unwrap();
        assert_eq!(v.severity, Severity::Threat);
        assert!(v.evidence.contains("unverified"));
    }

    #[test]
    fn no_base_verdict_stays_none() {
        let backend = VerifyingBackend::new(
            Fixed(None),
            Fixed(Some(verdict("adult", 0.9, Severity::Info))),
            0.35,
        );
        assert!(backend.classify(&threat_input()).is_none());
    }
}
