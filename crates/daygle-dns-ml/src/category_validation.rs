//! Measure category decisions against a separate, operator-labelled holdout.
//! The holdout is for evaluation only and never supplies training labels.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;

use daygle_dns_core::config::AiSettings;
use daygle_dns_core::error::{DaygleError, Result};
use sha2::{Digest, Sha256};

use crate::backend::{ClassificationInput, DomainClassifier};

const MAX_BYTES: u64 = 256 * 1024;
const MAX_ROOTS: usize = 2_000;
const INFORMATION_ERROR_BUDGET: f32 = 0.20;

#[derive(Default)]
struct Counts {
    decisions: usize,
    errors: usize,
}

impl Counts {
    fn record(&mut self, correct: bool) {
        self.decisions += 1;
        self.errors += usize::from(!correct);
    }

    fn passes(&self, minimum: usize, budget: f32) -> bool {
        self.decisions >= minimum
            && crate::threshold::fpr_upper_bound(self.errors, self.decisions)
                .is_some_and(|upper| upper <= budget)
    }

    fn report(&self, minimum: usize, budget: f32) -> serde_json::Value {
        serde_json::json!({
            "decisions": self.decisions,
            "errors": self.errors,
            "upper_error_bound": crate::threshold::fpr_upper_bound(self.errors, self.decisions),
            "error_budget": budget,
            "passed": self.passes(minimum, budget),
        })
    }
}

pub(crate) struct CategoryValidation {
    pub path: String,
    pub version: String,
    pub digest: Vec<u8>,
    floors: (f32, f32),
    roots: usize,
    informational: Counts,
    filtering: BTreeMap<String, Counts>,
}

impl CategoryValidation {
    pub fn matches_floors(&self, cfg: &AiSettings) -> bool {
        self.floors == (cfg.category_confidence_floor, cfg.category_block_floor)
    }

    pub fn allows(&self, label: &str, cfg: &AiSettings) -> bool {
        self.filtering.get(label).is_some_and(|counts| {
            counts.passes(
                cfg.authority.advance_min_reviews as usize,
                cfg.authority.advance_fp_rate,
            )
        })
    }

    pub fn report(&self, cfg: &AiSettings) -> serde_json::Value {
        let minimum = cfg.authority.advance_min_reviews as usize;
        serde_json::json!({
            "scoring_version": self.version,
            "validation_roots": self.roots,
            "minimum_decisions": minimum,
            "informational": self.informational.report(minimum, INFORMATION_ERROR_BUDGET),
            "filtering": self.filtering.iter().map(|(label, counts)| {
                (label, counts.report(minimum, cfg.authority.advance_fp_rate))
            }).collect::<BTreeMap<_, _>>(),
        })
    }
}

pub(crate) fn read_holdout(path: &str) -> Result<String> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(DaygleError::Config(
            "category validation path must be a regular file".into(),
        ));
    }
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_BYTES {
        return Err(DaygleError::Config(
            "category validation file is too large".into(),
        ));
    }
    Ok(text)
}

pub(crate) fn fingerprint(text: &str) -> Vec<u8> {
    Sha256::digest(text.as_bytes()).to_vec()
}

pub(crate) fn holdout_rows(text: &str, cfg: &AiSettings) -> Result<BTreeMap<String, String>> {
    let starter = crate::learn::bundled_starter_corpus(&cfg.model_path)
        .map_or_else(crate::learn::starter_pairs, |text| {
            crate::learn::starter_pairs_from(&text)
        });
    let starter_roots: HashSet<_> = starter
        .into_iter()
        .map(|(_, domain)| crate::assessment::registrable(&domain))
        .collect();
    let mut roots = HashSet::new();
    let mut rows = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, label) = line.split_once('\t').ok_or_else(|| {
            DaygleError::Config(format!(
                "category validation line {} needs a domain and a tab-separated label",
                index + 1
            ))
        })?;
        let domain = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let label = label.trim().to_ascii_lowercase();
        if !crate::scanner::looks_like_domain(&domain)
            || label.is_empty()
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(DaygleError::Config(format!(
                "invalid category validation line {}",
                index + 1
            )));
        }
        let root = crate::assessment::registrable(&domain);
        if starter_roots.contains(&root) || !roots.insert(root) {
            return Err(DaygleError::Config(format!(
                "category validation line {} reuses a training or validation registrable domain",
                index + 1
            )));
        }
        if roots.len() > MAX_ROOTS {
            return Err(DaygleError::Config(
                "too many category validation domains".into(),
            ));
        }
        rows.insert(domain, label);
    }
    if rows.is_empty() {
        return Err(DaygleError::Config(
            "category validation file has no labelled domains".into(),
        ));
    }
    Ok(rows)
}

pub(crate) fn evaluate(
    text: &str,
    digest: Vec<u8>,
    version: String,
    cfg: &AiSettings,
    classifier: &dyn DomainClassifier,
) -> Result<CategoryValidation> {
    let rows = holdout_rows(text, cfg)?;
    let mut validation = CategoryValidation {
        path: cfg.authority.category_validation_path.clone(),
        version,
        digest,
        floors: (cfg.category_confidence_floor, cfg.category_block_floor),
        roots: rows.len(),
        informational: Counts::default(),
        filtering: BTreeMap::new(),
    };
    for (domain, expected) in rows {
        let Some(verdict) = classifier.classify(&ClassificationInput::domain_only(domain)) else {
            continue;
        };
        let label = verdict.category.to_ascii_lowercase();
        let correct = label == expected;
        if verdict.confidence >= cfg.category_confidence_floor {
            validation.informational.record(correct);
            if verdict.confidence >= cfg.category_block_floor {
                validation
                    .filtering
                    .entry(label)
                    .or_default()
                    .record(correct);
            }
        }
    }
    Ok(validation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_registrable_domains_cannot_inflate_the_holdout() {
        let result = holdout_rows(
            "one.validation-only.example\tshopping\ntwo.validation-only.example\ttech\n",
            &AiSettings::default(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn scheduled_training_excludes_corrected_siblings_of_validation_domains() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::AiStore::open(&dir.path().join("ai.db")).unwrap();
        let path = dir.path().join("holdout.tsv");
        std::fs::write(&path, "audit.validation-only.example\tshopping\n").unwrap();
        store
            .set_category_override("www.validation-only.example", "shopping")
            .unwrap();
        store
            .set_category_override("other-training-site.example", "shopping")
            .unwrap();
        let mut settings = AiSettings::default();
        settings.authority.category_validation_path = path.to_string_lossy().into_owned();
        let (pairs, _) = crate::learn::collect(&store, &settings).unwrap();
        assert!(pairs
            .iter()
            .any(|(_, domain)| domain == "other-training-site.example"));
        assert!(!pairs
            .iter()
            .any(|(_, domain)| domain == "www.validation-only.example"));
    }

    #[test]
    fn informational_and_filtering_budgets_are_independent() {
        let counts = Counts {
            decisions: 40,
            errors: 0,
        };
        assert!(counts.passes(20, INFORMATION_ERROR_BUDGET));
        assert!(!counts.passes(20, 0.05));
        assert!(Counts {
            decisions: 100,
            errors: 0
        }
        .passes(20, 0.05));
        assert!(!Counts {
            decisions: 100,
            errors: 6
        }
        .passes(20, 0.05));
    }
}
