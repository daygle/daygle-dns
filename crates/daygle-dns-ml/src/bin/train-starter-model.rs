//! Regenerate `models/daygle-starter.bin` from `models/starter-training.txt`.
//!
//! The committed model was produced with this tool (a train-once step, not
//! part of any build). To rebuild after editing the dataset:
//!
//! ```sh
//! cargo run --release -p daygle-dns-ml --bin train-starter-model
//! ```
//!
//! The tool expands each dataset line into tokenization variants (www.-
//! prefix, hyphen-joined, space-joined) so the classifier is robust to the
//! label-boundary shapes the scanner feeds it, then trains a compact
//! supervised model (dim 24, 50k ngram buckets ⇒ a few MB) and saves it.

use std::collections::BTreeSet;
use std::path::PathBuf;

const REPO_MODELS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../models");
const DATA_FILE: &str = "starter-training.txt";
const OUTPUT_FILE: &str = "daygle-starter.bin";

/// Tokenization variants of one domain, deduplicated.
fn variants(domain: &str) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    let plain = domain.to_string();
    if !domain.starts_with("www.") {
        out.insert(format!("www.{plain}"));
    }
    out.insert(plain.clone());
    // Hyphen-joined: matches how a browser strips dots, e.g. www-example-com.
    out.insert(plain.replace('.', "-"));
    // Space-joined tokens: matches heuristic-style label splitting.
    let tokens = domain.split(['.', '-']).collect::<Vec<_>>().join(" ");
    out.insert(tokens);
    out.into_iter().collect()
}

fn main() {
    let data_path = PathBuf::from(REPO_MODELS).join(DATA_FILE);
    let output_path = PathBuf::from(REPO_MODELS).join(OUTPUT_FILE);

    let raw = std::fs::read_to_string(&data_path).expect("read training data");
    let mut expanded = String::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((label, domain)) = line.split_once(char::is_whitespace) else {
            panic!("line without label/domain pair: {line:?}");
        };
        for variant in variants(domain) {
            expanded.push_str(label);
            expanded.push(' ');
            expanded.push_str(&variant);
            expanded.push('\n');
        }
    }

    let temp = std::env::temp_dir().join("daygle-starter-expanded.fasttext");
    std::fs::write(&temp, expanded).expect("write expanded dataset");
    println!(
        "expanded dataset: {} lines",
        std::fs::read_to_string(&temp).unwrap().lines().count()
    );

    let mut args = fasttext::args::Args {
        input: temp.clone(),
        output: temp.with_extension("model"),
        ..Default::default()
    };
    args.apply_supervised_defaults();
    // A single-word-probe supervised classifier: distinct labels, small
    // corpus ⇒ deterministic settings matter more than a big one.
    args.dim = 24;
    args.lr = 0.3;
    args.epoch = 40;
    args.word_ngrams = 1;
    // Character n-grams generalize to unseen domains (the scanner meets far
    // more names than the dataset ever lists), using a bounded bucket so the
    // .bin stays a few MB instead of the ~1 GB default (2M buckets).
    args.minn = 3;
    args.maxn = 5;
    args.bucket = 50_000;
    args.thread = 4;
    args.seed = 42;
    args.verbose = 0;

    let model = fasttext::FastText::train(args).expect("fastText training failed");
    model.save_model(&output_path).expect("save model");

    // Round-trip check: the probes below must land in their trained
    // categories or the committed artifact is useless.
    let reload = fasttext::FastText::load_model(&output_path).expect("reload trained model");
    // One probe per tier: harm, policy-blockable content, and plain content.
    let probes = [
        ("secure-obviousaccount-verify-login.com", "phishing"),
        ("trojan-botnet-payload-download.click", "malware"),
        ("lottery-winner-claim.info", "scam"),
        ("casino-slot-bonus-spin.win", "gambling"),
        ("tinder.com", "dating"),
        ("wikipedia.org", "education"),
        ("doubleclick.net", "ads"),
        ("zillow.com", "real-estate"),
        ("indeed.com", "jobs"),
        ("nfl.com", "sports"),
        ("gov.uk", "government"),
        ("ethereum.org", "crypto"),
        // Infrastructure a network asks for on its own. The update hosts
        // share "download" and "update" with the malware examples and must
        // not land there.
        ("download.windowsupdate.com", "system"),
        ("3.au.download.windowsupdate.com", "system"),
        ("incoming.telemetry.mozilla.org", "telemetry"),
        ("contoso.sharepoint.com", "business"),
        ("d111111abcdef8.cloudfront.net", "cdn"),
        ("mail.proton.me", "email"),
        ("security-app.eufylife.com", "iot"),
        ("labs.sophos.com", "security"),
        ("server.au.action1.com", "remote-access"),
        ("chatgpt.com", "ai"),
        ("web.whatsapp.com", "messaging"),
        ("nordvpn.com", "vpn-proxy"),
        ("dns.quad9.net", "dns-bypass"),
        ("myhome.duckdns.org", "dynamic-dns"),
        ("pastebin.com", "file-sharing"),
        ("bit.ly", "url-shortener"),
        // Registry hosts under a TLD the malware examples use.
        ("rdap.registry.click", "internet-infrastructure"),
        ("whois.nic.click", "internet-infrastructure"),
        ("rdap.nic.bond", "internet-infrastructure"),
        ("vidmoly.biz", "file-sharing"),
        ("rewards.nordcurrent.com", "gaming"),
        ("abc.net.au", "news"),
        ("harveynorman.com.au", "shopping"),
        ("aes.mnc001.mcc505.pub.3gppnetwork.org", "system"),
        ("ims.mnc002.mcc505.pub.3gppnetwork.org", "system"),
        ("schlund.de", "cloud"),
        ("office.com", "business"),
    ];
    let mut failures = 0;
    for (probe, want) in probes {
        let got = reload
            .predict(probe, 1, 0.0)
            .first()
            .map(|p| p.label.trim_start_matches("__label__").to_string())
            .unwrap_or_default();
        let ok = got == want;
        if !ok {
            failures += 1;
        }
        println!(
            "  probe: {probe} → {got}{}",
            if ok {
                String::new()
            } else {
                format!(" (wanted {want})")
            }
        );
    }
    // Held-out names that must not read as a threat, whatever ordinary
    // category they land in. None is in the dataset: they check that the
    // hard negatives generalise past the exact hosts listed there, the way
    // the scanner meets them (new subdomains of known vendors).
    const HARM: &[&str] = &["malware", "phishing", "scam"];
    let not_threats = [
        "pixel.doubleverify.com",
        "tpsc-video-ue.doubleverify.com",
        "secure-us.imrworldwide.com",
        "secure.rubiconproject.com",
        "secure-eu.livechatinc.com",
        "en.gravatar.com",
        "checkout3-api.iherb.biz",
        "yandex.com.tr",
        "downloads.arduino.org",
        "secure.employmenthero.com.au",
    ];
    for probe in not_threats {
        let got = reload
            .predict(probe, 1, 0.0)
            .first()
            .map(|p| p.label.trim_start_matches("__label__").to_string())
            .unwrap_or_default();
        let ok = !HARM.contains(&got.as_str());
        if !ok {
            failures += 1;
        }
        println!(
            "  not a threat: {probe} → {got}{}",
            if ok {
                ""
            } else {
                " (wanted any non-harm label)"
            }
        );
    }
    // Held-out ordinary sites under suffixes the registry examples share
    // (.com.au) or the harm examples lean on (.click): neither a registry nor
    // harm. None is in the dataset.
    let ordinary = [
        "theaustralian.com.au",
        "petbarn.com.au",
        "nine.com.au",
        "dominos.com.au",
        "mesfilms.click",
        "newhdmovie2.click",
    ];
    for probe in ordinary {
        let got = reload
            .predict(probe, 1, 0.0)
            .first()
            .map(|p| p.label.trim_start_matches("__label__").to_string())
            .unwrap_or_default();
        let ok = !HARM.contains(&got.as_str()) && got != "internet-infrastructure";
        if !ok {
            failures += 1;
        }
        println!(
            "  ordinary: {probe} → {got}{}",
            if ok {
                ""
            } else {
                " (wanted neither harm nor a registry)"
            }
        );
    }
    // The hard negatives must not cost real detections: these share the
    // same words and must still come out as harm.
    let threats = [
        ("secure-paypal-account-verify.info", "phishing"),
        ("appleid-verify-signin-secure.com", "phishing"),
        ("microsoft-365-secure-login-check.xyz", "phishing"),
        ("free-crack-trojan-download.click", "malware"),
    ];
    for (probe, want) in threats {
        let got = reload
            .predict(probe, 1, 0.0)
            .first()
            .map(|p| p.label.trim_start_matches("__label__").to_string())
            .unwrap_or_default();
        let ok = got == want;
        if !ok {
            failures += 1;
        }
        println!(
            "  threat: {probe} → {got}{}",
            if ok {
                String::new()
            } else {
                format!(" (wanted {want})")
            }
        );
    }
    panic_if_bad(failures);

    let size = std::fs::metadata(&output_path)
        .map(|m| m.len())
        .unwrap_or(0);
    println!(
        "wrote {} ({} bytes); remove {} at your leisure",
        output_path.display(),
        size,
        temp.display()
    );
    std::fs::remove_file(&temp).ok();
}

fn panic_if_bad(failures: usize) {
    if failures > 0 {
        panic!("{failures} probe(s) misclassified - fix the dataset or keep the committed model");
    }
    println!("all probes classified as expected");
}
