//! The binary threat detector (`ai.binary_threat_detector`).
//!
//! When it is on, the threat channel runs a binary threat-or-not model while
//! the category model keeps naming what sites are. The category model cannot
//! learn from threat-feed names without flagging real sites, so it caught few
//! threats nobody had listed yet. A binary model learns from those names side
//! by side with popular sites, which is what it was designed for: on one
//! network's data it caught 163 of 300 held-out feed names, against 12 for the
//! category model.
//!
//! The detector is maintained on its own, apart from the category model's
//! retrainer, trials and candidate versions. It starts from the built-in
//! binary starter, whose findings never block, and retrains from outcomes this
//! network confirmed independently (see [`crate::learn::binary_outcomes`]). A
//! retrain goes live only if, on names it never trained on, it flags no more
//! established and popular sites and catches no fewer feed names than the
//! detector in use (see [`crate::maintain::Probes`]).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use arc_swap::ArcSwap;
use daygle_dns_core::config::AiSettings;
use daygle_dns_core::{DaygleError, LogLevel, LogStore, Result};

use crate::backend::BINARY_THREAT_LABEL;
use crate::evidence::NetworkEvidence;
use crate::learn;
use crate::maintain::{Installer, Predictor, Probes};
use crate::store::AiStore;
use crate::threshold::LabelSource;

/// The detector a retrain produced, beside `ai.db`.
pub const DETECTOR_FILE: &str = "learned-detector.bin";

/// Where the detector a retrain produced is kept.
pub fn detector_path(database: &Path) -> PathBuf {
    database.with_file_name(DETECTOR_FILE)
}

/// Fewest independent training names per class a retrain needs.
const MIN_PER_CLASS: usize = 20;
/// Fewest held-out names per class before a retrain can be judged.
const MIN_HELD_OUT: usize = 10;
/// The largest share of ordinary names it never trained on (this network's
/// established domains and popular sites) a retrained detector may flag.
const MAX_FLAGGED_SHARE: f64 = 0.03;
/// Most held-out hostnames under popular domains a retrain is checked on.
const MAX_HOSTNAME_PROBE: usize = 1_000;

/// The share of ordinary names a retrain may flag, given how many it
/// flagged (`flagged`) and the detector in use flagged (`live`) of the
/// `total` it never trained on. `Ok` carries the note for the record.
///
/// Being no worse than the detector in use is not enough on its own: a
/// noisy detector would let every retrain as noisy as itself through. So a
/// retrain within [`MAX_FLAGGED_SHARE`] goes live, and so does one that
/// flags at least a quarter fewer than the detector in use. Without the
/// second, a detector over the target could never be replaced by a much
/// better one that is still over it: one network kept a detector that
/// flagged about a tenth of its traffic because a retrain flagged 4.1%.
/// Each retrain can then only improve, and the target still applies to
/// every one that is not a clear improvement.
fn flag_limit(flagged: usize, live: usize, total: usize) -> std::result::Result<String, String> {
    let allowed = (total as f64 * MAX_FLAGGED_SHARE).floor() as usize;
    if flagged <= allowed {
        // The counts are in the note before this one; only the rule it met
        // is said here, so the console does not repeat them.
        return Ok(format!(
            "that is within the 3% target (at most {allowed} of {total})"
        ));
    }
    if flagged * 4 <= live * 3 {
        return Ok(format!(
            "that is over the 3% target ({allowed}) but at least a quarter fewer than the detector it replaced ({live}), so it went live"
        ));
    }
    Err(format!(
        "the new threat detector flagged {flagged} of {total} ordinary names it never trained on, against {live} for the current one: over the 3% target ({allowed}) and not at least a quarter fewer, so the current threat detector was kept"
    ))
}

/// What one detector retrain learned from.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct DetectorStats {
    /// Threats this network confirmed: feed listings, page readings, marks.
    pub threats: usize,
    /// Ordinary names: popular sites and "not a threat" marks.
    pub ordinary: usize,
    /// Of the threats, the ones a page reading confirmed.
    pub page_threats: usize,
    /// Starter names trained alongside.
    pub starter: usize,
}

/// Maintains the binary threat detector.
pub struct Detector {
    store: Arc<AiStore>,
    settings: Arc<ArcSwap<AiSettings>>,
    logs: Arc<LogStore>,
    evidence: Arc<NetworkEvidence>,
    learned: PathBuf,
    starter: PathBuf,
    installer: OnceLock<Installer>,
    last_attempt: Mutex<Option<i64>>,
    /// One retrain or rollback at a time: they share the temp file and
    /// rotate the same model files.
    running: Mutex<()>,
}

impl Detector {
    pub fn new(
        store: Arc<AiStore>,
        settings: Arc<ArcSwap<AiSettings>>,
        logs: Arc<LogStore>,
        evidence: Arc<NetworkEvidence>,
        database: &Path,
    ) -> Self {
        let learned = detector_path(database);
        // A stop between the two renames of a promotion leaves the previous
        // detector without a current one: put it back.
        let previous = learn::previous_model_path(&learned);
        if !learned.is_file() && previous.is_file() {
            let _ = std::fs::rename(&previous, &learned);
            let _ = std::fs::rename(
                learn::previous_stats_path(&learned),
                learn::stats_path(&learned),
            );
        }
        Self {
            store,
            settings,
            logs,
            evidence,
            starter: database.with_file_name(learn::BINARY_STARTER_FILE),
            learned,
            installer: OnceLock::new(),
            last_attempt: Mutex::new(None),
            running: Mutex::new(()),
        }
    }

    /// Hand the detector the step that loads a detector into the running
    /// threat channel. Without one a retrain is only written to disk.
    pub fn set_installer(&self, installer: Installer) {
        let _ = self.installer.set(installer);
    }

    /// The detector file a retrain writes.
    pub fn learned_model(&self) -> &Path {
        &self.learned
    }

    /// The detector to run: the retrained one when it loads, else the
    /// built-in starter (trained on first use).
    pub fn live_model(&self) -> Result<PathBuf> {
        if learn::is_binary_model(&self.learned) {
            return Ok(self.learned.clone());
        }
        learn::prepare_binary_starter(&self.starter)?;
        Ok(self.starter.clone())
    }

    fn log(&self, level: LogLevel, message: String) {
        self.logs.push(level, "ai", message);
    }

    /// Log a change to the detector's place in the pipeline.
    pub(crate) fn note(&self, message: &str) {
        self.log(LogLevel::Info, message.to_string());
    }

    /// The last retrain's record, if one went live.
    pub fn record(&self) -> Option<serde_json::Value> {
        let raw = std::fs::read(learn::stats_path(&self.learned)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// The detector's state, as the status API reports it.
    pub fn status(&self) -> serde_json::Value {
        let settings = self.settings.load();
        serde_json::json!({
            "enabled": settings.binary_threat_detector,
            "path": self.learned.display().to_string(),
            "present": self.learned.is_file(),
            "previous": learn::previous_model_path(&self.learned).is_file(),
            "last": self.record(),
        })
    }

    /// Retrain when the detector is on, retraining is on and the retrain
    /// interval has passed since the last attempt.
    pub fn maybe_retrain(&self) -> Option<Result<DetectorStats>> {
        let settings = self.settings.load_full();
        if !settings.enabled || !settings.binary_threat_detector || !settings.auto_retrain {
            return None;
        }
        let now = chrono::Utc::now().timestamp();
        let interval = settings.retrain_interval_secs.max(3_600) as i64;
        {
            let mut last = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
            // After a restart, wait out the interval from the last retrain
            // that went live, so restarts do not each cost a retrain.
            if last.is_none() {
                *last = self.record().and_then(|record| record["at"].as_i64());
            }
            if last.is_some_and(|at| now - at < interval) {
                return None;
            }
            *last = Some(now);
        }
        let outcome = self.retrain();
        if let Err(e) = &outcome {
            let why = match e {
                DaygleError::Config(why) => why.clone(),
                other => other.to_string(),
            };
            self.log(
                LogLevel::Info,
                format!("AI threat detector retrain skipped: {why}"),
            );
        }
        Some(outcome)
    }

    /// Retrain the detector and put it live if it passes every check.
    pub fn retrain(&self) -> Result<DetectorStats> {
        let _running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let settings = self.settings.load_full();
        let intel = self.evidence.intel();
        let now = chrono::Utc::now().timestamp();
        let outcomes = learn::binary_outcomes(&self.store, &settings, &intel, false, now)?;
        let threats = outcomes.iter().filter(|(_, threat, _)| *threat).count();
        let ordinary = outcomes.len() - threats;
        if threats < MIN_PER_CLASS || ordinary < MIN_PER_CLASS {
            return Err(DaygleError::Config(format!(
                "the threat detector needs {MIN_PER_CLASS} independent training names per class ({threats} threat, {ordinary} ordinary)"
            )));
        }
        let page_threats = outcomes
            .iter()
            .filter(|(_, _, source)| *source == LabelSource::DirectPage)
            .count();
        let mut pairs: Vec<_> = outcomes
            .into_iter()
            .map(|(domain, threat, _)| learn::binary_pair(domain, threat))
            .collect();
        let starter: Vec<_> = learn::binary_starter_pairs()
            .into_iter()
            .filter(|(_, domain)| !crate::threshold::held_out(domain))
            .collect();
        let stats = DetectorStats {
            threats,
            ordinary,
            page_threats,
            starter: starter.len(),
        };
        pairs.extend(starter);
        let digest = training_digest(&pairs);
        if self
            .record()
            .is_some_and(|record| record["digest"].as_str() == Some(digest.as_str()))
        {
            return Err(DaygleError::Config(
                "no new independent outcomes since the last threat detector retrain".to_string(),
            ));
        }

        let temp = self.learned.with_extension("tmp");
        let judged = self.judge(&settings, &temp, &pairs, now);
        let notes = match judged {
            Ok(notes) => notes,
            Err(e) => {
                let _ = std::fs::remove_file(&temp);
                return Err(e);
            }
        };
        let record = serde_json::json!({
            "at": now,
            "digest": digest,
            "stats": stats,
            "checks": notes,
        });
        if let Err(e) = self.promote(&temp, &record) {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
        self.log(
            LogLevel::Info,
            format!(
                "AI retrained its threat detector from {threats} confirmed threats and {ordinary} ordinary names; it is in use now ({})",
                notes.join("; ")
            ),
        );
        Ok(stats)
    }

    /// Train into `temp` and compare it with the detector in use on names
    /// neither trained on. `Ok` carries notes for the record.
    fn judge(
        &self,
        settings: &AiSettings,
        temp: &Path,
        pairs: &[(String, String)],
        now: i64,
    ) -> Result<Vec<String>> {
        learn::train_classifier(pairs, temp)?;
        let train_accuracy = learn::probe_accuracy(temp, pairs)?;
        if train_accuracy < learn::MIN_ACCURACY {
            return Err(DaygleError::Config(format!(
                "the new threat detector reproduced only {:.0}% of its own training data",
                train_accuracy * 100.0
            )));
        }
        // The held-out half of the outcomes: whole registrable domains the
        // retrain never saw.
        let held_out =
            learn::binary_outcomes(&self.store, settings, &self.evidence.intel(), true, now)?;
        let threats: Vec<(String, String)> = held_out
            .iter()
            .filter(|(_, threat, _)| *threat)
            .map(|(domain, _, _)| (BINARY_THREAT_LABEL.to_string(), domain.clone()))
            .collect();
        let mut ordinary: Vec<String> = held_out
            .iter()
            .filter(|(_, threat, _)| !*threat)
            .map(|(domain, _, _)| domain.clone())
            .collect();
        // The held-out hostnames under popular domains: the long machine
        // names a network actually looks up, which bare registered names
        // alone would not check.
        // Keep roots seen in training or labelled as threats out of both
        // sources of additional benign probes. The starter corpus and the
        // other sources partition differently, so even held-out hostnames
        // can have trained siblings.
        let trained_roots: std::collections::HashSet<String> = pairs
            .iter()
            .map(|(_, domain)| crate::assessment::registrable(domain))
            .collect();
        let held_out_threat_roots: std::collections::HashSet<String> = threats
            .iter()
            .map(|(_, domain)| crate::assessment::registrable(domain))
            .collect();
        let held_out_hostnames =
            learn::popular_hostnames(&self.store, settings, &self.evidence.intel(), true)?
                .into_iter()
                .filter(|domain| {
                    let root = crate::assessment::registrable(domain);
                    !trained_roots.contains(&root) && !held_out_threat_roots.contains(&root)
                })
                .take(MAX_HOSTNAME_PROBE)
                .collect::<Vec<_>>();
        let mut seen: std::collections::HashSet<String> = ordinary.iter().cloned().collect();
        for domain in self
            .evidence
            .established_sample()
            .into_iter()
            .chain(held_out_hostnames)
        {
            let root = crate::assessment::registrable(&domain);
            if !trained_roots.contains(&root)
                && !held_out_threat_roots.contains(&root)
                && seen.insert(domain.clone())
            {
                ordinary.push(domain);
            }
        }
        if threats.len() < MIN_HELD_OUT || ordinary.len() < MIN_HELD_OUT {
            return Err(DaygleError::Config(format!(
                "the threat detector needs {MIN_HELD_OUT} held-out names per class to be checked ({} threat, {} ordinary)",
                threats.len(),
                ordinary.len()
            )));
        }
        let candidate = Predictor::load(&temp.to_string_lossy())?;
        let live = Predictor::load(&self.live_model()?.to_string_lossy())?;
        let is_threat = |label: &str| label == BINARY_THREAT_LABEL;
        // The over-certainty check reads the top label's confidence, and a
        // binary model is rightly sure an ordinary name is benign: skip it.
        let probes = Probes {
            intel: &threats,
            established: &ordinary,
            trained: None,
        };
        let mut notes = probes.judge(&candidate, &live, &is_threat).map_err(|why| {
            DaygleError::Config(format!("{why}, so the current threat detector was kept"))
        })?;
        let count = |model: &Predictor| {
            ordinary
                .iter()
                .filter(|domain| is_threat(&model.label(domain)))
                .count()
        };
        let note = flag_limit(count(&candidate), count(&live), ordinary.len())
            .map_err(DaygleError::Config)?;
        notes.insert(
            0,
            format!("{:.0}% of training data reproduced", train_accuracy * 100.0),
        );
        notes.push(note);
        Ok(notes)
    }

    fn install(&self, path: &Path) -> Result<()> {
        match self.installer.get() {
            Some(install) => install(path),
            None => Ok(()),
        }
    }

    /// Put `file` in place as the detector and load it; the detector it
    /// replaces is kept as the previous one. A failure puts the files back.
    fn promote(&self, file: &Path, record: &serde_json::Value) -> Result<()> {
        let mut moves = Moves::default();
        let mut replaced = Vec::new();
        if self.learned.is_file() {
            for (current, previous) in [
                (
                    self.learned.clone(),
                    learn::previous_model_path(&self.learned),
                ),
                (
                    learn::stats_path(&self.learned),
                    learn::previous_stats_path(&self.learned),
                ),
            ] {
                // The older detector is only given up once the new one works.
                if previous.is_file() {
                    let mut aside = previous.clone().into_os_string();
                    aside.push(".old");
                    let aside = PathBuf::from(aside);
                    moves.rename(&previous, &aside)?;
                    replaced.push(aside);
                }
                if current.is_file() {
                    moves.rename(&current, &previous)?;
                }
            }
        }
        moves.rename(file, &self.learned)?;
        self.install(&self.learned).map_err(|error| {
            DaygleError::Config(format!(
                "the new threat detector could not be loaded: {error}"
            ))
        })?;
        moves.keep();
        for aside in replaced {
            let _ = std::fs::remove_file(aside);
        }
        if let Err(e) = std::fs::write(
            learn::stats_path(&self.learned),
            serde_json::to_vec_pretty(record).unwrap_or_default(),
        ) {
            self.log(
                LogLevel::Warn,
                format!("could not record the threat detector retrain: {e}"),
            );
        }
        Ok(())
    }

    /// Swap the previous detector back in for the current one and load it.
    /// Both files are kept, so this is itself reversible.
    pub fn rollback(&self) -> Result<()> {
        let _running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let previous = learn::previous_model_path(&self.learned);
        if !previous.is_file() {
            return Err(DaygleError::Config(
                "there is no previous threat detector to restore".to_string(),
            ));
        }
        let mut moves = Moves::default();
        for (current, previous) in [
            (self.learned.clone(), previous),
            (
                learn::stats_path(&self.learned),
                learn::previous_stats_path(&self.learned),
            ),
        ] {
            let staged = current.with_extension("swap");
            let had_current = current.is_file();
            if had_current {
                moves.rename(&current, &staged)?;
            }
            if previous.is_file() {
                moves.rename(&previous, &current)?;
            }
            if had_current {
                moves.rename(&staged, &previous)?;
            }
        }
        self.install(&self.learned).map_err(|error| {
            DaygleError::Config(format!(
                "the previous threat detector could not be loaded: {error}"
            ))
        })?;
        moves.keep();
        self.log(
            LogLevel::Info,
            "AI restored the previous threat detector".to_string(),
        );
        Ok(())
    }
}

/// File renames that belong together: unless [`Self::keep`] is called, they
/// are undone, last first, when this is dropped.
#[derive(Default)]
struct Moves(Vec<(PathBuf, PathBuf)>);

impl Moves {
    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::rename(from, to)?;
        self.0.push((from.to_path_buf(), to.to_path_buf()));
        Ok(())
    }

    fn keep(mut self) {
        self.0.clear();
    }
}

impl Drop for Moves {
    fn drop(&mut self) {
        for (from, to) in self.0.iter().rev() {
            let _ = std::fs::rename(to, from);
        }
    }
}

fn training_digest(pairs: &[(String, String)]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for (label, domain) in pairs {
        hash.update(label);
        hash.update(b" ");
        hash.update(domain);
        hash.update(b"\n");
    }
    crate::candidate::hex(&hash.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A detector over files in `dir` whose loader accepts any model that
    /// does not start with "bad".
    fn detector(dir: &Path) -> Detector {
        let database = dir.join("ai.db");
        let store = Arc::new(AiStore::open(&database).unwrap());
        let settings = Arc::new(ArcSwap::from_pointee(AiSettings::default()));
        let logs = Arc::new(LogStore::new(16));
        let intel = crate::intel::Intel::new(store.clone(), settings.clone(), logs.clone());
        let evidence = NetworkEvidence::new(store.clone(), intel, settings.clone());
        let detector = Detector::new(store, settings, logs, evidence, &database);
        detector.set_installer(Box::new(|path| {
            match std::fs::read_to_string(path)?.starts_with("bad") {
                true => Err(DaygleError::Config("bad model".to_string())),
                false => Ok(()),
            }
        }));
        detector
    }

    /// The files of a detector: current, previous, and their records.
    fn files(detector: &Detector) -> [Option<String>; 4] {
        [
            detector.learned.clone(),
            learn::previous_model_path(&detector.learned),
            learn::stats_path(&detector.learned),
            learn::previous_stats_path(&detector.learned),
        ]
        .map(|path| std::fs::read_to_string(path).ok())
    }

    /// A detector that does not load changes nothing: the current one, the
    /// one before it and both their records stay as they were.
    #[test]
    fn a_detector_that_does_not_load_leaves_the_files_as_they_were() {
        let dir = tempfile::tempdir().unwrap();
        let detector = detector(dir.path());
        let new = dir.path().join("new.bin");
        for name in ["one", "two"] {
            std::fs::write(&new, name).unwrap();
            detector.promote(&new, &serde_json::json!(name)).unwrap();
        }
        let before = files(&detector);
        assert_eq!(
            before,
            ["two", "one", "\"two\"", "\"one\""].map(|s| Some(s.to_string()))
        );
        std::fs::write(&new, "bad").unwrap();
        assert!(detector.promote(&new, &serde_json::json!("bad")).is_err());
        assert_eq!(files(&detector), before);

        // A restore exchanges models and records together, or not at all.
        detector.rollback().unwrap();
        let [current, previous, record, previous_record] = before.clone();
        assert_eq!(
            files(&detector),
            [previous, current, previous_record, record]
        );
        detector.rollback().unwrap();
        std::fs::write(learn::previous_model_path(&detector.learned), "bad old").unwrap();
        let before = files(&detector);
        assert!(detector.rollback().is_err());
        assert_eq!(files(&detector), before);
    }

    #[test]
    fn a_retrain_within_the_target_goes_live() {
        let note = flag_limit(34, 0, 1_160).unwrap();
        assert_eq!(note, "that is within the 3% target (at most 34 of 1160)");
    }

    /// Over the target but far better than the detector in use: it goes
    /// live, so a noisy detector can be replaced step by step.
    #[test]
    fn a_clear_improvement_goes_live_over_the_target() {
        let note = flag_limit(48, 112, 1_160).unwrap();
        assert!(
            note.contains("at least a quarter fewer than the detector it replaced (112)"),
            "{note}"
        );
    }

    #[test]
    fn over_the_target_without_a_clear_improvement_is_kept_out() {
        let why = flag_limit(48, 60, 1_160).unwrap_err();
        assert!(why.contains("48 of 1160"), "{why}");
        assert!(why.contains("against 60 for the current one"), "{why}");
        // As noisy as the detector in use: never.
        assert!(flag_limit(48, 48, 1_160).is_err());
        assert!(flag_limit(48, 0, 1_160).is_err());
    }
}
