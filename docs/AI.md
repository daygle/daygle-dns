# AI scanner

`daygle-dns-ml` is a small, CPU-only classifier that runs in the background
over domains seen in the query log. It never runs on the DNS hot path. A
fastText starter model ships in [`models/`](../models/README.md), so it works
out of the box. For how it is built internally, see
[ARCHITECTURE.md](ARCHITECTURE.md#ai-scanner-daygle-dns-ml).

## Modes and defaults

The scanner is off in the built-in defaults (`ai.enabled = false`). A fresh
install turns it on in **enforce mode under earned authority** (see
[Signals, calibration and versioned scoring](#signals-calibration-and-versioned-scoring)): findings a threat
feed corroborates block from the start, and the model's own findings are only
recorded until independent evidence has confirmed enough of them. Set
`ai.mode = "train"` to record threat verdicts by default. Filtering groups
with their own Enforce setting still apply threat blocks to their clients.
An upgrade keeps its configuration. An upgrade from before the AI section
gets it in train mode. Set
`DAYGLE_DNS_AI=0` when installing to leave the scanner off.

- The operator allowlist always wins.
- Expired verdicts go back into the scan queue. Threats are re-checked
  after 14 days and classifications after 90 days
  (`ai.threat_ttl_secs`, `ai.category_ttl_secs`), and expired verdicts are
  looked for every hour (`ai.expire_check_secs`). An expired threat stops
  blocking until it is checked again, so that check stays frequent; it costs
  one indexed query.
- Verdicts are available from the REST API under `/api/ai/*` (see
  [API.md](API.md#ai-scanner)).

## Autonomy and enforcement

Two settings that are easy to confuse, and are kept apart:

- **`ai.autonomy`** (on by default) says whether the scanner may work on its
  own: harvest domains from the query log, classify them, fetch pages, ask the
  language model and retrain itself. With it off, the scanner still expires
  old entries and keeps its block snapshot current, so enforcement follows the
  verdicts and evidence that already exist; it just finds nothing new.
- **`ai.mode`** (`train` or `enforce`) says what enforcement does with what
  the scanner found. Only in enforce mode does a threat block.

Neither one is a safety rail on its own; the rails are separate and always
on: the per-cycle cap on new blocks, the verifier's disputes, exemptions,
corrections, expiry, and the retrain gate that refuses a candidate model that
loses threats.

## Two channels

The scanner does two separate jobs. Each has its own model, confidence floor
and verdict TTL.

- **Categorization** labels sites (news, shopping, adult, ...). It never
  blocks. The **AI → Classifications** tab lists these, and you can relabel
  any of them. Blocking an ordinary category (gambling, ads, ...) is a
  setting on a filtering group, not a scanner decision. A group's category
  block acts only on labels at least `ai.category_block_floor` confident
  (default 0.6) and on labels you set by hand. Weaker labels are still
  recorded and shown (down to `ai.category_confidence_floor`, 0.2) but block
  nothing, so a 20% guess that a video server is "adult" cannot cut it off.
  Internet infrastructure never blocks by the model's label, however
  confident: certificate authorities (and any `ocsp`/`crl` host),
  operating-system connectivity, time and update services, Google's
  download servers (`gvt1.com`), location services, browser sync and
  checkout fraud checks (`forter.com`), payment gateways, eSIM
  provisioning, AWS WAF's bot check, SafeSearch enforcement names, browser
  sign-in and security lists, device management and parental controls,
  NAS, firewall and antivirus updates, and Amazon Route 53's name servers
  (`ns-….awsdns-00` to `awsdns-63` under .com, .net, .org and .co.uk). Their labels are still shown, and
  a label you set by hand on one of them still blocks. Threat blocks are
  unaffected.
  Some services the model misreads carry a built-in label instead, which
  is shown and blocks like your own: Netflix's video servers are
  "streaming", as is Disney+ (`bamgrid.com`), Minecraft and Xbox are "gaming", Microsoft's and HP's sites
  and the OneTrust and TrustArc cookie-consent services are "business",
  common advertising and audience-sync hosts are "ads",
  Microsoft Clarity, Adobe and Adjust analytics are "telemetry", Taobao and
  Shop are "shopping", Alipay and Zip are "finance", Bitwarden is
  "security", Wikipedia is "education", OpenAI is "ai", and a few CDN,
  cloud and developer hosts (PyPI's downloads among them) are labelled as
  such. Infrastructure named more
  specifically stays infrastructure: Windows Update and SmartScreen under
  `microsoft.com` still never block. A group blocking "gaming" still
  blocks Minecraft; your own relabel still wins. Retraining learns these
  labels too, so the model stops misreading those names itself, and it never
  trains on its own content label for an infrastructure name.
  The AI never judges this server's own names (the DoT, DoH and DoQ server
  names, the DDR name and the accounts domain) or the domain they sit
  under (`dns.lan.example.net` covers all of `example.net`), nor the hosts
  its blocklist sources, RPZ zones and threat feeds are downloaded from.
  **AI → Outside Evidence → Never Judged** lists them.
  With `ai.fetch_pages` on (the default), the AI also reads the home page
  behind each confident label in a category one of your filtering groups
  blocks, a few per scan. When the page plainly reads as something else
  (a news site the name model called "dating") and carries no cue for the
  label itself, the label stays on screen with the page's reading in its
  evidence but does not block, and it is left out of retraining. Filter
  **Classifications** by **Page Disagrees** to review these: relabel a
  domain (to the same category, to keep the block) and your label stands.
  A page that agrees, says nothing clear, is a placeholder or cannot be
  fetched changes nothing, so ad and tracking hosts, which mostly serve no
  page, keep blocking. Each page is read once per classification, with the
  same safeguards as the threat page reads; known services, infrastructure
  and exempt names are not fetched. The page is written by the site itself,
  so a site could word its home page to slip a block: a cue for the
  blocked category anywhere on the page keeps the block.
  Dating, adult and gambling need more than the name model's word to
  block at all. The model used them, "dating" above all, as a catch-all
  for names it did not know: Disney+'s API, YouTube's channel images and
  ad exchanges' "match" hosts all read as dating. A label in one of them
  blocks only once the domain's own page carries a cue for it ("online
  dating", "casino", "adults only" and the like), the language model or
  the page gave the label, it is a built-in label, or you set it. Until
  then it shows but does not block; filter **Classifications** by
  **Awaiting Confirmation** to see these, and relabel one (to the same
  category) to block it now. Real sites in these categories say what they
  are on their home page; ad and API hosts serve none.
- **Threat detection** is the only channel that can auto-block, and only
  fresh, high-confidence verdicts. The **AI → Threats** tab lists what it
  blocks.
  Your own label wins on both tabs: relabelling a domain with a ticked
  threat label makes it a threat (it blocks in enforce mode whatever the AI
  scored, and never expires), and relabelling it with any other category
  stops the AI's detection from blocking it. Exemptions still win, and
  unticking the label stops your threat labels too. Removing your label
  lets the AI decide again.
  The built-in threat families (`malware`, `phishing`, `scam`) are threats on
  their own: the model decides and the scanner reports them with no box
  ticked. **AI → Threats → Labels Treated as Threats** is an override on top
  of that. Ticking a label adds it; unticking a built-in family turns it off,
  which is stored as `ai.auto_block_removals`; an ordinary category (`ads`,
  `gambling`, ...) is never a threat unless you tick it.

### Labels, scores and decisions

Every label has one of three explicit roles (`label_role` in the threat list
and in `/api/ai/explain`), and a removal wins over a ticked label:

- **threat** - the built-in families you kept and the labels you ticked. A
  verdict carrying one is a threat at any confidence.
- **suppressed** - a label you unticked. The model's verdict on it reports
  nothing at all.
- **classification** - everything else. It describes a domain; it never
  becomes a security verdict. `news` is not a threat however sure the model
  is, and blocking an ordinary category stays a filtering-group policy.

The tab keeps the three outputs of a detection apart:

- **Classification** - what the categorization pass called the domain. It is
  shown under the category when it differs from the assessment.
- **Threat score** - the model's own probability for the threat families,
  before evidence and the threshold. It is not a calibrated probability of
  being malicious, so it is called a score.
- **Decision** - `block`, `override` (your exemption, your *not a threat*
  mark or a removal wins), `monitor` (reported, not blocked) or `allow`.

A domain classified as `news` can still have a threat assessment. In Signal
Fusion Decide mode, an alternate threat reading at the scanner confidence
floor reaches the verifier and evidence assessment. Off and Monitor still
require the alternate reading to reach `ai.block_threshold` before reporting
it as a threat. The content classification stays on its own channel. The
threat row shows the assessed family and explains what evidence confirmed or
disputed it.

Enforcement is unchanged: `ai.block_threshold`, the verifier, disputes,
exemptions and expiry still decide what blocks, and only in enforce mode.

### Binary name model

Set `ai.model_path = "builtin-binary"` and restart to start the binary name
detector without a separate model download or manual training. On first
startup, Daygle-DNS trains and checks a starter using bundled labelled
examples and saves it beside the AI database. Hostnames detected by the
starter appear in the console in monitor mode, even when AI is otherwise in
Enforce. Existing feed, page and operator override policy continues to apply.

Alternatively, point `ai.model_path` at a supervised fastText artifact containing exactly
`binary-threat` and `benign` to score the hostname independently of the
enabled threat families. The content channel uses the built-in categorizer
in this mode. A binary finding appears as **Binary Threat** in Detected
Threats. It uses the regular block score, authority, exemptions, verifier
disputes and refresh cap. An explicit suppression of `binary-threat` also
applies. Binary findings never become filtering-group content categories.

Train the artifact with independently labelled training and evaluation
files, one `threat DOMAIN` or `benign DOMAIN` per line. The two files must
have disjoint registrable domains. For example, to measure a 1% target:

```text
cargo run --release -p daygle-dns-ml --bin train-binary-name-model -- training.txt evaluation.txt binary.bin 0.01
```

The command reports the candidate threshold and writes the artifact only
after the validation split meets the target and both evaluation partitions
contain detections. Its result measures hostname scores. Verify the operating
threshold with the live evidence pipeline in Train mode before using
Enforce. The command also remains available for offline training.

With `ai.auto_retrain` enabled, the scheduler builds binary candidates
from independently labelled feed names, popular sites, and explicit
operator adjudications. Popularity is a benign proxy: a retrain learns four
popular sites as benign for every feed name it learns as a threat, drawn
from outside the popular sample that judges it. Feed entries are mostly bare
registered names, and against only a few hundred popular sites a name-only
model learned that an unfamiliar bare name is a threat (226 of 300 held-out
popular sites flagged on one network's data, against 3 of 300 with four per
feed name, which still caught 163 of 300 held-out feed names). The
candidate's own verdicts supply no labels. With page discovery enabled,
recent exact-host findings that meet the direct corroboration rule can
provide positive training examples even when page enforcement is off.
Weak, redirected, disputed, exempt, and explicitly suppressed findings
are excluded, as are popular and established names. These
automatic page labels are reserved for training and cannot validate a
candidate's promotion.
Training and promotion data are separated by registrable domain. Binary
candidates always run a shadow trial and need validated calibration and a
threshold that meets the false-positive target before they can go live.
The current model stays in force when there is insufficient evidence or a
candidate fails. Promotion and recovery reuse the scheduled model journal.

Existing blocks stay: the stored `ai.auto_block_categories` list is read as
the threat role, so no domain that blocks today stops blocking.

A cycle admits at most 500 new domains to the block snapshot, however many
qualify: the rest wait for the next cycle and the count is reported in the
scanner's alert, so a misbehaving model or feed cannot take the network down
at once.

### Binary threat detector (`ai.binary_threat_detector`)

With `ai.binary_threat_detector = true`, the threat channel runs a binary
threat-or-not model, and the category model keeps naming what sites are.
The category model learns nothing from threat-feed names, because training it
on them made it flag real sites, so it catches few threats nobody has listed
yet. A binary model learns feed names side by side with popular sites. On
one network's data, it caught 163 of 300 held-out feed names, against 12 for
the category model. It also flagged 8 of 300 of that network's own domains,
against 2. Off by default; switching it takes effect without a restart.

* **Starting point.** It runs the built-in binary starter until a retrain
  succeeds. Starter findings are recorded but never block.
* **Its own retraining.** With `ai.auto_retrain` on, it retrains every
  `ai.retrain_interval_secs` from the same independent outcomes as the
  binary name model above: feed names, four popular sites per feed name,
  this network's established domains, the hostnames this network looks up
  under popular registered domains (up to 4,000, e.g.
  `ipv4-c106-syd002-ix.1.oca.nflxvideo.net`; never a customer name on a
  shared hosting platform), directly corroborated page findings and your
  marks. It keeps its own file,
  `learned-detector.bin` beside `ai.db`, with the one it replaced kept as
  `learned-detector.prev.bin`. The category model's retraining, trials and
  candidate versions are unaffected.
* **Its own checks.** A retrain goes live only if, on registrable domains it
  never trained on, it catches no fewer held-out feed names and flags no more
  established and popular sites than the detector in use (2% slack), and
  flags at most 3% of those ordinary names, or at least a quarter fewer of
  them than the detector in use (so a detector over the target can be
  replaced step by step by much better ones, never by one as noisy).
  The ordinary names include up to 1,000 held-out hostnames under popular
  domains, since bare registered names alone do not show how it reads the
  long machine names a network actually looks up.
  A retrain with nothing new to learn is skipped.
* **Shared hosting platforms.** A name under a Public Suffix List private
  suffix (`blob.core.windows.net`, `workers.dev`, `firebaseapp.com`) is a
  customer name on a shared platform. Phishing is hosted there, so these
  names resemble feed names, but so do the machine names of ordinary
  services (OneDrive's storage hosts flagged in bulk on one network). The
  registered-domain check cannot dispute them, since each customer name is
  its own registered domain, so a detector finding there is disputed on the
  name alone. A feed listing still makes it a threat.
* **Re-check and scoring.** The detector's digest is part of the model
  identity, so a new or switched detector re-checks the stored verdicts a
  batch per scan, and authority evidence starts over under the new scoring
  version. Threshold trials are recorded against that combined identity,
  since they are measured on the detector's threat scores. Calibration maps
  are fitted to the category model's threat scores: none is applied, and
  none can be fitted or applied, while the detector scores threats.
* **Findings.** A detector finding is a **Binary Threat**, with the same
  block score, authority, exemptions, verifier disputes and refresh cap as
  any other. The status API lists it in `active_threat_labels`, and the
  **Labels Treated as Threats** list shows it ticked while the detector runs.
  Unticking it stops binary findings blocking and deletes the stored ones,
  as unticking any label does.

### Signals

The **Signals** column (and the explain panel) shows each input scored on its
own, before any of them is combined: the model's own score, the threat-feed
hit, the popular-sites listing, whether the domain is established on this
network, its age, and the name itself (a free host, a public suffix, a
machine-generated name), each marked as threat, benign, neutral or unknown.
None of them decides. The combined confidence and `ai.block_threshold` still
do, so a signal can be inspected, and argued with, without changing a
verdict.

Feed hits are attributed to the exact name or its parent: a parent hit counts
for the parent and for a wildcard entry, and a plain listing of a parent is
recorded against the parent only. It never condemns an unrelated subdomain,
which is what lets a feed list `example.com` without blocking
`trusted.example.com`.

The model reads only the domain name. When it flags a subdomain, the
scanner also scores the registered domain above it (by the Public Suffix
List). If that reads as an ordinary site, the threat came only from the added
labels (`secure.`, `login.`, `verify.` and the like), so the verdict is
recorded as *disputed*: listed for review, never blocked and never used for
retraining. For example, `secure.employmenthero.com` is disputed because
`employmenthero.com` reads as `business`. Phishing names whose registered
domain is itself suspicious (`login.secure-paypal-verify.info`) still block,
and so do user sites on free hosts listed as public suffixes
(`*.github.io`, `*.web.app`). Phishing on a hacked subdomain of an ordinary
site is out of reach for a name-only model; use a threat feed for that. Page
discovery reports some of these cases, monitor only (see
[Possible hacked subdomains](#possible-hacked-subdomains)).

The threat list exports as a plain domain list or CSV, for use as a
blocklist elsewhere. A domain can be marked *not a threat*: its detection
stops blocking but is kept for review. *Not a threat* applies to that exact
name; an **allow** on a parent (for example `doubleverify.com`) also stops
every name under it from blocking, so use it when one vendor shows up under
many subdomains. Either kind of override, on the name or on any parent, keeps
the name out of retraining. Every operator correction can be downloaded as
training data.

## Models

| Setting | What it does |
|---|---|
| `ai.model_path` | The shared model (a supervised fastText `.bin`). Empty uses the zero-model heuristic backend. |
| `[updates] auto_refresh_models` | Keep the release model bundle, including the starter corpus, up to date. |

A release model bundle is tested on a pinned sample of held-out threat names
before it is installed, and again after the restart. If it misses more of
them than the files it replaces, those files are restored and the update
fails, reporting both counts.

A bundle file identical to the one installed is left in place, timestamp and
all. When the AI has retrained a classifier for this network
(`learned.bin` beside `ai.db`), that model stays in use over the shipped
`daygle-starter.bin`, however recently an update refreshed it; its next
retrain learns from the refreshed starter corpus. A model you point
`ai.model_path` at yourself still wins when it is newer than the retrained
one.

## Retraining

With `ai.auto_retrain` on, the scanner periodically rebuilds its model from:

- your corrections,
- its own confident verdicts, but only those a fixed reference or an
  independent source agrees with, so a mistake cannot reinforce itself. The
  fixed reference is the configured model, or the built-in keyword rules
  when no model file is configured (never the model being retrained); the
  independent sources are the verifier, the page and the threat feeds. A
  category one of your filtering groups blocks needs an independent source
  or a built-in label: the fixed reference is a similar model that shares
  the classifier's mistakes (both read ad hosts as "dating" and Microsoft's
  account pages as "remote-access"), so its agreement alone trained those
  back in, surer each time, and
- the shipped starter corpus, so labels this network has not seen lately
  are not forgotten.

Threat-feed names themselves never train the classifier (see below).

A candidate model is refused when it:

- scores worse on held-out corrections than the model in use, or, with 20
  or more of them, gets fewer than half right. Held-out corrections are
  names a model got wrong, so with fewer than 20 the half-right mark
  applies to the training data instead,
- can no longer report a threat label the model in use can report,
- misses more held-out threats than the model in use, even when its overall
  score is fine. Whole word families (grouped by shared words) are held back
  for this check, and each is probed under a word order the store never
  recorded, so a candidate that only misses new names is still caught,
- flags more of the network's established domains as threats (2% slack).
  Until domains have been used for 14 days by 3 devices, this check uses a
  sample of popular sites instead.

A binary name model, which does learn from feed-confirmed names, is also
refused when it detects fewer held-out threat-feed names than the model in
use (2% slack).

With `ai.trial_new_models`, a scheduled retrain's candidate first runs in the
shadow of the live model. It is promoted, without a restart, only if it did
at least as well on held-out threats, on live traffic, on your corrections
during the trial, on independently confirmed labels (threat feeds included),
on the established domains looked up during the trial (and, for a binary name
model, on held-out threat-feed names). The automatic signals mean a trial on an install nobody corrects
still has evidence to judge; before them, a quiet trial promoted its
candidate for lack of evidence. A rejected candidate never answered a query;
the rejection pauses retraining and raises an alert.
From the third rejection in a row, the pause doubles each time, up to a week,
and the alert says so.

A model that goes live on its own (a trial promotion, or a scheduled retrain
with trials off) is then watched for 3 days. It is rolled back to the model
before it, with an alert, when:

- it blocks more than twice the share of scanned domains the live model
  blocked in the week before, and at least 10 domains more (judged once
  both sides have scanned 200 domains), or
- you mark 3 of its new detections *not a threat*.

Retrain Now and Restore Previous Model are your own choices and are not
watched. A threat feed or the popular-sites list that has failed to update
for 2 days raises an alert too.

The verifier's reference is refreshed from your corrections, never from its own verdicts.
A name strung from random letters under a public suffix (`qsxmlczgojkfr.space`,
the kind a domain generation algorithm makes) is not disputed by the verifier:
its word embedding has nothing to read there. The finding stays a threat with
the verifier's reading noted as set aside, so threat feeds that later list it
count toward the AI's record. Names under a platform's shared suffix
(`<id>.cloudfront.net`, `<project>.supabase.co`) are still judged as usual.
The model that was replaced is kept, so one rollback is always available.

### Corrections as negatives (`ai.learn_negatives`)

A domain marked *not a threat* never trains under the label it was denied.
With `ai.learn_negatives` (off by default) those corrections also train as a
`benign` label, so a correction can change the next model. The threat channel
never reports `benign` as a threat, but a negative class can over-generalise,
which is why it is opt-in.

`cargo run -p daygle-dns-ml --example negatives_eval` measures the effect.
On a synthetic corpus where the negatives are domains the model had flagged,
half the held-out threats read as benign; where they are harmless sites, 2 of
30 do. The same command runs the retrain gate on a model trained the way the
retrainer trains one, prints whether it would refuse it, and fails if a
candidate that swallows threats is accepted. In the current run it refuses
both candidates (12 of 12 and 8 of 8 held-out names lost), including the
scenario where 15 of 30 unseen threats are swallowed.

## Threshold trials

The Threshold Trials panel shows how many labelled benign hostnames are
available to tune and validate a candidate. Each set needs at least 20.
Older unsuccessful runs are hidden by default and can be shown in the panel.

Use **Verified domains** to add independently checked hostnames, one per line,
as benign or threat examples. Saving the same hostname again updates its label.
These labels are used only in manual threshold trials and do not change DNS
enforcement or model training. The trial replays the current threat pipeline
with available stored evidence, without fetching or visiting the imported names.

`ai.block_threshold` can be tuned instead of guessed. A trial
(`POST /api/ai/threshold/trial`, or **Run Trial** on the AI → Tuning tab)
replays the scanner's scored verdicts and any verified domains. It picks the
lowest threshold whose false-positive rate on labelled benign names meets
`ai.threshold_fpr_target` (1% by default) with 95% confidence, then checks
that threshold on the held-out set, about one fifth of the evidence.

The confidence is a one-sided Wilson score bound: the upper end of the
interval on the tuning set's false-positive rate has to meet the target, not
the observed rate alone. Without it, no false positives among 20 benign names
counted as 0% and could lower the threshold, although that evidence only rules
out rates above about 12%. With none blocked, the 1% default needs at least
268 benign names in the tuning set and a 5% target needs 52; each one blocked
needs more. The held-out set still needs 20 benign names and an observed rate
within the target. A 0% target cannot be shown with any finite sample, so it
never chooses a threshold. Scheduled retraining uses the same rule before a
candidate's threshold can go live. Hashing the registrable domain
keeps related hostnames on the same side of the split across runs.

The threshold is chosen by false positives, never by overall accuracy: a
threshold that catches more threats by calling more harmless domains threats
is not an improvement. It is fitted on the same confidence the block gate
compares (`ai.block_threshold` against a verdict's confidence, after the
evidence stages), not on the model's raw score, so the measured rate describes
the decision the threshold will actually make. Every stored threat verdict is
counted, including ones the evidence disputed or an override settled; the gate
blocks none of those, so the measured false-positive rate is an upper bound on
what the threshold will do. Four groups are reported separately, as four score
rows: domains established on this network, confirmed threats (a feed or a
correction says so), the operator's corrections, and unseen domains.

A trial is a record, not a change. It stores the threshold it started from,
the candidate, the false-positive target, the outcome, the per-group rows and
the model version it measured (`sha256:<artifact digest>`, or `builtin`) in one row,
because a threshold means nothing apart from the model that produced the
scores. `POST /api/ai/threshold/apply` puts a trial's candidate in force, and
refuses a trial that missed the target on the held-out set or was measured
against a different model. Applying records the model beside the threshold it
replaced. Run a fresh trial to apply a threshold from a file-backed trial
recorded before artifact digests were introduced. `POST /api/ai/threshold/rollback` puts back the threshold
that trial replaced; that moves the threshold alone, so a model promoted
since stays live, and the response names the model the trial was applied
under so the two can be reverted together by hand if that is what is wanted.

## Signals, calibration and versioned scoring

Each threat verdict now carries **structured observations** as well as its
sentence of evidence: one row per input - the model, the MiniLM verifier, the
threat feed, the popular-sites list, this network's usage, the registration
date, the name's shape, the page and the language model - with its direction,
value (where it has one), explanation, timestamp and the hostname or
registrable domain it applies to. `GET /api/ai/signals?domain=` returns them
with the fused view (`/api/ai/explain` includes both too). They are recorded
and explained; they decide nothing by themselves.

**Signal fusion** (`ai.fusion`) is how those inputs are combined: the model
sets the level, the verifier is the same reading of the name and is never
counted twice, independent evidence moves the score by a bounded amount, and
feed corroboration and popular/established disputes stay separate hard
mechanisms exactly as before. `monitor` (the default) records the fused score
beside the verdict without changing what blocks; `decide` makes it the
assessment, so the gate compares it - with or without a calibration map; `off`
records observations only. Changing the mode re-scores the stored verdicts from
their observations before the block snapshot is rebuilt, so enforcement never
compares a score the previous mode produced. It is set on AI -> Settings
(Scoring), or with `ai.fusion` in the config file; either way the same
re-score runs before the new mode is published.

**Calibration** maps the assessment score to a calibrated probability. A map
is fitted with isotonic regression on one part of the labelled evidence and
evaluated on a held-out part split by registrable domain, reporting Brier
score, expected calibration error and a reliability table. A candidate map
that scores worse than the one in force is refused. Nothing is applied until
you apply it (Fit a Map and Apply on the AI status page, or
`POST /api/ai/calibration/fit` then `/apply`), and until then the score is
an assessment score, **not** a real-world probability. The score of record is
the calibrated assessment when a map is in force, else the assessment score (the
fused score under `decide`, the confidence otherwise). The gate, the threshold
trial, the console's explanation and the exported threat list all read that one
number.

Calibration follows the artifact bytes across a restore or restart. On
upgrade, an active map identified only by an older file path and timestamp is
retired at startup. Fit and apply a new map for the live model. Scheduled
classifier promotion does not fit a new calibration map or publish a new
validated threshold.
Scheduled shadow trials also record a hostname-and-network replay report
under the last training result when the candidate passes the existing
shadow checks. It uses explicit reviews filed during the trial and fits a
candidate calibration and threshold when enough independent labels exist.
When too few reviews were filed (a refit needs 60), the candidate is not
rejected: it has already passed the automatic checks, so it goes live under
the calibration and threshold in force, is watched like any other promotion,
and retraining carries on without a pause.
The report is diagnostic. Later page and LLM changes are outside this replay,
and it does not publish a calibration map or threshold.

**Versioned candidates** (`/api/ai/candidates`) hold the whole scoring system
as one version - the model artifact bytes and hash, the threshold, the
calibration map, the signal weights, the scoring configuration and the
validation report. Promoting one activates all of it; one rollback restores
the complete previous version, artifact included, not just a model name.
The version in force, the one a rollback returns to and the 20 most recent
others are kept. Older ones are deleted with their model copies.
The current operator threat labels, authority settings and false-positive
target carry forward when a candidate is promoted or rolled back.
New threshold trials record the fusion mode, calibration map, signal weights
and effective threat labels they measured. Applying one requires that context
to match the running engine. A candidate snapshot attaches a threshold report
only when the passing trial is in force for the same model, scoring context
and threshold, and meets the current false-positive target.
On restart, the scanner restores candidate-specific signal weights only
when the candidate's artifact digest matches the loaded classifier.
Scheduled maintenance defers while an operator operation holds the scoring
lifecycle lock. This includes threshold trials, calibration changes,
candidate publication and rollback, and console AI settings changes.
Learned-model rotation journals the current and previous classifier files
and their records before changing them. If the process stops before the
rotation commits, startup restores those files before selecting a model.

A scoring change that fails partway and cannot be fully undone leaves the
scanner paused, holding the blocks it had. It classifies nothing new, and
"not a threat" marks made since do not take effect until it resumes. After 10
minutes it raises an alert, and the next scan puts the scoring the store
records as in force back exactly as startup would, re-scores the stored
verdicts and resumes, retrying every 15 minutes if that fails. The same step
finishes the other things an interrupted change can leave behind, as startup
does, without waiting: a model-file rotation that did not commit has its files
put back, and a scheduled activation still marked pending has its model
restored or confirmed and loaded into the running scanner before its trial and
watch are completed. A restart is only needed if a model that cannot be loaded
keeps the repair failing; the alert stays up until then.

**Graduated authority** (`ai.authority`, off in the built-in defaults and on for fresh installs) decides which
evidence may block: feed-confirmed findings can be enforced while model-only
findings are only proposed, or the reverse. Findings at `monitor`/`propose`
are recorded and listed but never reach the block snapshot, and a source whose
measured false-positive share passes `demote_fp_rate` is demoted to `monitor`
automatically. The configured stage is the ceiling for each source. Moving
that ceiling to Enforce requires an operator change. Operator labels and overrides are never filtered or demoted by
it. The per-refresh limit on new blocks can be tightened here, never raised
above its 500-domain ceiling. Turn it on under AI -> Settings (Scoring) ->
Enforcement Authority, or with `ai.authority` in the config file.

Enable advancement to start the model and page sources at Monitor and let
them earn Propose and then Enforce, up to the configured ceiling.
Feed-corroborated findings already have an independent source and run at
`feed_stage`. Fresh installs turn advancement on with an Enforce ceiling.

The model earns its steps in either of two ways, and the faster one counts:

- **Reviews.** Each step needs `advance_min_reviews` findings you reviewed
  under the current scoring version, with at most `advance_fp_rate` corrected.
- **Independent outcomes, with no review.** Every model-only finding (no
  feed listed the name when it was flagged) is kept open until something the
  model did not produce settles it. A threat feed listing the name later
  *confirms* it, and so does its registry or registrar taking the domain down
  (see below). The name proving popular, or becoming established on this
  network (14 days, 3 clients), *contradicts* it. Each step needs
  `advance_min_reviews` outcomes from the last 90 days, and the upper end of
  the 95% interval on the contradiction rate must be within
  `advance_fp_rate`. At the defaults (20, 5%), Enforce needs at least 52
  outcomes with none contradicted, and more for each contradiction. Advancement
  uses the active scoring version and counts each registrable domain once.
  A contradiction on any reviewed hostname under that domain counts as a
  contradiction. Rolling outcomes across versions still apply to demotion.

Contradicted outcomes past `demote_fp_rate` (over at least
`demote_min_samples` of them) demote the model to Monitor with no review, as
your corrections do. A finding you reviewed counts as a review, never also as
an outcome. Unreviewed findings and exemptions supply no review credit, and
cached findings from older scoring versions are re-scanned before they block.
Operator decisions still take effect through the existing override rules.
`GET /api/ai/authority` reports each source's `confirmed_outcomes` and
`contradicted_outcomes`.

The Models console also shows a **Skipped Threat Audit**. While autonomy runs,
up to 24 hostnames from fresh queued threat verdicts marked skipped are sampled
per UTC day and held for 30 days. Each completed daily sample is checked
repeatedly against the local threat lists while the feeds are current. The
report keeps the original scoring version and the source and time of each
match. Unlisted names remain unresolved. This sample measures where a list
later corroborated a missed signal. It cannot estimate overall recall or
report client-specific allow decisions. It has no effect on enforcement,
authority or training and makes no outbound lookups for sampled names.

The **Allowed Recursive Traffic Audit** samples a separate set of up to 24
hostnames per UTC day from DNS query log entries that reached recursion and
returned NOERROR or NXDOMAIN. It uses the same 30-day follow-up. This cohort
captures outcomes across client filtering policies and keeps neither client
identifiers nor an inferred AI scoring version. The **Disputed Threat Audit** applies the same daily and retention limits to
fresh findings that the scanner explicitly disputed. Each cohort reports
feed-backed discoveries among its sampled hostnames.

The AI status response exposes recent independently confirmed and
contradicted findings with their evidence, decision time and original scoring
version. Outcomes created before version capture show an unknown version.


### Live shadow policy and category validation

With graduated authority and advancement enabled, the AI plugin observes
a proposed policy beside the enforced policy on each request that reaches
it. The proposed policy applies the current thresholds and expiry, honours
group allow rules and exemptions, and uses Enforce as the inherited default.
Explicit per-group Record Only settings still apply. The shadow counters show
matches before authority and the admission cap, including how many requests
would gain an AI block. They reset on restart or scoring changes. Earlier
DNS policies and downstream response filters can still determine the final
answer.

Set `ai.authority.require_live_shadow = true` to require a current-version
shadow match from each automated threat source before it can enforce.
Independent reviews or outcomes must still pass the source's promotion gate.
The configured source ceiling, automatic demotion and new-block cap continue
to apply. Feed and operator decisions keep their existing rules.

Set `ai.authority.category_validation_path` to a local UTF-8 file with one
`domain<TAB>category` pair per line. Supply independent labels on domains whose
registrable roots were held out of training. Validation rejects repeated
roots and overlap with the starter corpus. Scheduled classifier retrains
exclude the supplied roots. The file may contain up to 2,000 labelled roots.

Informational labels have a separate 20% upper error budget and remain
visible while unvalidated. For each inferred category, the stricter
filtering gate requires `advance_min_reviews` qualifying decisions and a
95% upper error bound at or below `advance_fp_rate`. Only fresh labels
from the validated classifier version can drive these automatic category
matches. Operator labels and threat-authorized categories keep their own
rules. Revalidation can withdraw category eligibility as soon as the evidence
no longer meets the budget. An empty setting keeps the current threshold-only
category filtering.

Outcomes are only settled while every list that settles them is current: threat
feeds on, each threat feed, confirm-only list and the popular-sites list
downloaded within the last two days, and, with a Google Safe Browsing key set,
Safe Browsing's lists updated within the last two days. A stale or missing feed would stop confirmations while
contradictions kept arriving, and a stale popular list would do the opposite,
so either would skew the record. While one is not current, nothing is
settled and the outcomes already settled keep counting, so earned authority
holds steady. New findings still open, so each prediction keeps the time it
was made. A finding the AI can already see is wrong (popular or established)
still stops blocking at once. AI Status says why checking is paused.

**Registry takedowns.** With `ai.domain_age` on (the default), the AI also asks
each open finding's registry about its domain over RDAP, at most 16 a scan and
each finding once a day. A domain put on hold (`server hold` by the registry,
`client hold` by the registrar) has been taken out of the DNS, which is how
abuse is taken down, so it confirms the finding. It counts only when an
earlier check saw the domain active, so the AI flagged it before the takedown;
a domain already on hold at its first check is set aside as no prediction.
Holds that are part of a normal expiry do not count: `auto renew period`,
`redemption period`, `pending delete` or `pending restore` beside the hold, or
an expiration date already passed. Deleted domains do not count either. A registry that cannot be reached
only means fewer confirmations, and takedowns wait while outcomes are held.
Each lookup tells the TLD's registry which domain was asked about, as the
domain-age lookups do.

**Google Safe Browsing.** With `policy.safe_browsing_key` set, the AI also
checks each open finding against Google Safe Browsing, at most 256 a scan and
each finding every 6 hours. It uses the server's one copy of the Safe Browsing
lists, the same the DNS side blocks with (the Update API: hash prefixes kept
locally, so Google is sent a 4-byte hash prefix shared by many names only when
one matches, never the name or who asked). The lists download once the key is
set, whether or not any group blocks with them. A listing confirms the finding
only when an earlier check saw the name unlisted, so the AI flagged it before
Google listed it; a name already listed at its first check is set aside as no
prediction. A check with no answer (lists not yet current, a failed full-hash
request) records nothing and is tried again next scan. A popular or established
name is never checked: it is contradicted instead. Listings wait while
outcomes are held.

**Confirm-only lists.** `ai.threat_feeds` also downloads lists that only ever
confirm findings: a name on one never blocks, is never trained on and is never
evidence for a verdict. A finding one lists after it was flagged is confirmed;
one it already listed is no prediction. A popular or established name is
contradicted even if one lists it.

| List | Why it was chosen |
|---|---|
| [CERT Polska warning list](https://cert.pl/en/warning-list/) | Phishing and fraud domains verified by Poland's national CERT, kept six months. Free for any purpose, commercial included. A listed name covers its subdomains, as CERT Polska asks. |
| [HaGeZi Threat Intelligence Feeds (mini)](https://github.com/hagezi/dns-blocklists) | Malware, phishing, scam and command-and-control domains from many curated feeds, cut to the most important. GPL-3.0. |

**Accuracy.** AI Status shows how often the model's own findings proved right
over the same 90 days: the share of checked findings a threat feed, a
confirm-only list, a registry takedown or Google Safe Browsing later
confirmed, with its 95% range, and how many cannot be checked yet. The
scheduled DNS report carries the same line. It only measures findings some
source could settle: a threat no list ever lists and no registry takes down
is never counted, so the
figure describes the checkable findings, not every finding.

**When the AI needs you.** Two alerts tell you when its own record says so,
each sent once and cleared when it ends:

- *AI accuracy has fallen*: at least 20 findings checked, and even the top of
  the 95% range on the share confirmed is below 80%. Authority demotion still
  happens on its own; the alert is so you can look at what it has been
  flagging.
- *AI has not earned blocking authority*: with earned authority on, the
  model's own findings have stayed at monitor for 28 days, so only
  feed-confirmed threats block. Usually the feeds are not updating, checking
  is paused, or it has too little to check.

The paused-scanning alert is likewise sent once a spell.

AI Status shows why training is waiting, validating or paused, and shows
each source's current authority, configured ceiling and review progress.
The last scheduled training outcome survives restart. Passing model
validation and earning production enforcement authority are separate steps.

### Limits of the scoring stages

- Calibration with few positives gives coarse steps, and a map is accepted
  against the map in force on point estimates of Brier score and ECE, without
  confidence intervals; ECE is measured in ten fixed bins. An install with too
  few labels cannot fit or accept one at all.
- A calibrated score is stored on the verdict, so it is only as current as the
  last re-score. Fusion-mode changes, map changes, model changes and candidate
  promotion or rollback all re-score the stored verdicts.
- Candidate model versions keep their artifacts; nothing prunes them.
- Outcomes are only as independent as their sources. A feed confirms a
  finding only once it lists the name, so a threat the feeds never list never
  confirms; a malicious name many clients keep using for weeks reads as a
  contradiction, which errs toward taking authority away. With no threat
  feeds loaded nothing can be confirmed, and the model earns authority from
  reviews alone. There is no separate proposals queue: `propose` means listed as
  a verdict, not blocking. A feed listing is attributed from the verdict's
  evidence note rather than a stored reference.
- The console's Signals column reads an older six-signal view computed
  separately from the structured observations, so the two can describe the
  same input slightly differently.

## Outside evidence

The classifiers only see a domain's spelling. Two things the server knows
that the spelling does not show give the AI a second opinion that works
without the ONNX verifier, and beside it.

### Threat feeds (`ai.threat_feeds`)

On by default. The server downloads maintained public lists every 12 hours,
through `policy.feed_mirror` when one is set, and keeps the last good copy in
`ai.db`:

| Feed | Label |
|---|---|
| URLhaus (abuse.ch), via malware-filter | `malware` |
| Phishing Army | `phishing` |
| HaGeZi Fake | `scam` |

The downloads name domains and reveal nothing about this network's traffic.
A listed domain is matched against the feed directly. Feed names never train
the classifier: it reads only the name, and most feed entries are bare
registered names (`something.com`), so a model trained on them learns that an
unfamiliar bare name is a threat and flags popular sites. On one network's
data, every mix tried (one feed name per 4 to 40 ordinary examples, popular
sites added as counterweight, a larger model) flagged 17 to 99 of 300 popular
sites against 8 for the shipped model, so every retrain was rejected. A feed
listing still confirms a threat verdict for training, except
one the feed alone made (the AI saw no threat in the name): it blocks, but
its ordinary-looking name never trains the model as a threat. Only the
effective threat labels are used: the built-in families unless you turned
one off, plus the labels you ticked. Your corrections win over a feed.

### Popular sites

`ai.threat_feeds` also downloads Tranco's ranking of the most popular sites
(top 100,000), every 12 hours. A name-only threat detection on a popular
registered domain is disputed and never blocks. The match is on the
registered domain only: `pages.dev` is popular, but `evil.pages.dev` is a
registered domain of its own under the Public Suffix List and is not. A
threat feed listing still wins. Popular sites are also part of the ordinary
probe every candidate model is tested on, so a new install has one from its
first download.

### Domain age (`ai.domain_age`)

On by default. After each scan, up to 16 new threat verdicts have their
registered domain's creation date looked up over RDAP (through
`policy.rdap_bootstrap`):

| Registered | Effect |
|---|---|
| In the last 14 days, flagged at 90% or more | Raised to 99% (blocks at the default threshold) |
| In the last 14 days, flagged below 90% | +10%, never above 95% |
| Over 2 years ago | -5%, unless a threat feed confirmed it |
| In between | Noted only |

Each lookup tells the TLD's registry which domain was asked about, never who
asked.

### Established domains

Each scan records the days a domain was looked up on and the clients that
looked it up. Clients are stored as short hashes, at most 16 per domain, and
a history unused for 90 days is forgotten. A domain at least 3 clients have
looked up on at least 14 days is *established*.

### Checking threat verdicts (`ai.network_evidence`)

On by default. Every threat verdict is checked against that evidence:

| Evidence | Effect |
|---|---|
| A feed lists it under a threat label | Corroborated at 99% (blocks in enforce mode at the default threshold), even over a verifier dispute, and even when the AI saw no threat in the name at all |
| Established on this network | Disputed: kept and shown, never auto-blocks |
| A machine-generated name first seen today | Noted, +5%, never above 95% |

A name reads as machine-generated when its registered label is 12 or more
characters spread over many letters, and either has few vowels, long consonant
runs or many digits, or is mostly letter pairs that words and brand names do
not use (`qsxmlczgojkfr.space`, the kind a domain generation algorithm makes).

Your exemptions and corrections still win over all of it.

The evidence is applied again when it changes, not only when a verdict is
made: a threat-feed or popular-sites download re-checks every verdict whose
listing changed, and the hourly expiry check re-checks the threats on domains
that have since become established. A different model going live (a
promotion, a rollback, or new model files after a restart) brings forward the
re-check of every verdict on a domain still in use, spread over 3 days, so the
better model corrects old verdicts without waiting out their lifetime.

## Page fetching (`ai.fetch_pages`)

On by default. The server fetches the home page of each new threat
candidate, reads its title and text with a small cue classifier, and stores
the result with the verdict. `ai.page_rule` decides what that reading may do:

| `ai.page_rule` | Effect |
|---|---|
| `evidence` | Recorded only. |
| `corroborate` (default) | A page that agrees can raise the confidence. It never lowers it, so a site cannot talk its way out of a block. |
| `decide` | Also caps the confidence when the page reads as an ordinary category and has no threat cue at all. |

The page is written by the site being judged, so a site that shows a fetcher
harmless text can game `decide`. That is why it is opt-in.

Set `ai.monitor_page_discovery = true` to investigate unfamiliar DNS names
and uncertain threat results when `ai.fetch_pages` is on. Discovery runs
after threat-page checks and before content categorization. It uses up to
four workers in the shared page budget. The scanner reserves roughly half
of each discovery batch for names first observed in DNS traffic in the last
seven days, even when the classifier is confident. This route skips
popular and feed-listed names and samples at most one host per registrable
domain per batch. Hosted, local, exempt and disputed names are excluded.
It records outcomes under
`page_discovery` in `GET /api/ai/signals?domain=…` for a day after a readable
response, or an hour after a failed fetch. The remaining slots consider
skipped verdicts or results whose raw confidence or current assessment is
below the confidence floor. A missing threat reading is unknown.
Discovery recognises suspicious password forms, brand sign-in impersonation,
and payment, identity, or verification-code forms paired with coercive
verification demands. It records cross-site hops and HTTPS downgrades and
checks the final page for corroborating evidence. Discovery also follows
short-delay HTML meta-refresh redirects through the same validated hop limit.
Redirects with no strong
destination finding stay unknown. Findings associated with a cross-site hop
or downgrade are capped at the monitor-only score of 0.90. The reported
confidence is a heuristic score.
When there is a threat finding, `page_discovery_fusion` previews its effect as
a single page signal alongside independent evidence. Reward claims paired with
a processing fee and payment-card or identity fields are surfaced as scam
findings for review.

`ai.enforce_page_discovery` defaults to `false`. When enabled alongside
`ai.monitor_page_discovery` and `ai.fetch_pages`, AI Enforce mode can block a
page-led phishing finding on the exact inspected hostname. That requires a
brand sign-in mismatch, a password form, and a password-confirmation demand
under threat of suspension. The heuristic score is capped at 0.95. Findings
must clear both the 0.95 minimum and the configured block threshold, which
defaults to 0.99. Fusion and calibration can lower the score used at the gate.
The next regular block snapshot refresh considers new findings.
`page_discovery_active` shows whether an exact-host finding was published.
`GET /api/ai/authority` reports confirmations, corrections, and unreviewed
findings for the current cache. Its correction share covers only explicit
reviews. A policy allow exemption alone leaves the finding unreviewed.
A missing share means there are no reviewed findings.
On upgrade, cached discoveries are rechecked before they can qualify for
exact-host enforcement under the direct-evidence eligibility flag.
Evidence-only page mode, overrides, popularity and established-domain
disputes, automated finding authority, and the per-refresh cap still apply.
Page-only entries stay out of the category snapshot and threat export, where
downstream consumers may interpret a hostname as covering its subdomains.

Disputed threat candidates are read too, after the undisputed ones. Their
pages are the ordinary examples the page-text model learns from.

Fetching contacts the site from this server, so the site sees the server's
address. Turn `ai.fetch_pages` off if that is not acceptable.

### Possible hacked subdomains

The rest of page discovery skips every hostname under a popular or
established site, because blocking one would break a site the network relies
on. A hacked or taken-over subdomain of such a site is exactly what that hides.
With `ai.fetch_pages` and `ai.monitor_page_discovery` on, the AI also reads the
page of up to two such hostnames a scan, one per site, and records a finding
only when every rule holds:

- the exact hostname, never the site's own name or its `www`;
- the hostname first seen on this network in the last week and not
  established, while its registered domain is popular or established;
- the page passes the strongest page rule: a brand's sign-in title on a site
  that is not the brand's own, a password form, and a demand to confirm the
  password under threat of suspension;
- the page is served from the hostname itself, with no redirect to another
  site.

These findings are **monitor only**. They are listed under AI -> Tuning as
possible hacked subdomains, with whether a threat feed has since listed the
exact hostname, and written to the log. They never block, never count toward
the page source's authority, and never train a model. A later change could let
them earn blocking from feed listings of the exact host and from your reviews,
measured on their own.

### Categories from pages

In the same time budget, the server also reads the page of each domain the
categorizer is unsure of (below 50% confidence, or no category at all), most
looked-up first. If the page's text clearly names an ordinary category
(job listings, recipes, homes for sale and the like) more surely than the
name did, the domain takes that category. These labels are marked as the
page's, are never trained on (a site writes its own page, and the shared
model must not learn from it), and never make or clear a threat. Your own
label always wins.

### Page-text model

The text of each page read (the title and the first 4,000 characters) is kept
in `ai.db`, at most 5,000 pages. When automatic retraining is on, a fastText
model is trained on that text at most once per retrain interval. Only pages
with a known label are used:

- *threat*: a threat feed lists the domain;
- *ordinary*: you marked the domain *not a threat*, or it is established.

Training needs at least 20 pages of each kind. The new model is used only if
it gets at least 70% of held-out pages right, does no worse than the phrase
list and does no worse than the model in use. It can add a threat reading or
raise one. It never makes a page read as ordinary and never hides a threat
phrase, because a learned "looks harmless" would be the easiest thing for a
site to game.

The page stage gets at most 90 seconds per scan cycle. Private, loopback and
link-local addresses are refused, and redirects are checked the same way.

## Language model (`ai.llm_enabled`)

Off by default. An optional local language model, served by
[Ollama](https://ollama.com), reads the pages the page stage already kept,
for the verdicts the AI is least sure of. It never contacts a site itself.

| Verdict | What the language model may do |
|---|---|
| A threat below the block threshold, not on a threat feed | Raise it: to 99% (blocks) when the verdict is at least 50% and the model reads the page as a threat at 85% or more; otherwise by 10%, never above 95%. Never lower it. With `ai.page_rule = "evidence"` it is only recorded. |
| A category below 50% | Replace it with the category the model names, when the model is surer than the name was and the label is an ordinary category the categorizer knows. |

The page is written by the site being judged, and a language model can be
talked into things by what it reads. So the model is told the page is
untrusted, its answer is constrained to a JSON schema with the label list as
an enum, it can only strengthen a threat, and its labels (`backend = llm`)
are never used for retraining. Your own labels and exemptions win.

Each answer takes seconds on a CPU, so at most `ai.llm_candidates_per_scan`
(6) pages are attempted per scan cycle, within 3 minutes and
`ai.llm_timeout_secs` (120) per answer. The scanner starts with untried
verdicts, with threats first. Failed readings wait at least 60 seconds,
then become eligible for retry. An unreachable server is skipped until the
next cycle.

Each question asks Ollama to keep the model loaded for 10 minutes, and scans
run every 5, so a loaded model would never unload and would hold its memory
(several GiB for a 3-4B model on CPU) all the time. With
`ai.llm_release_after_scan` (on by default) the scanner asks Ollama to unload
it as soon as a scan's language-model stage is done, however the stage ended.
A scan with no pages to read never loads it. The cost is one model load per
scan that has pages to read: a few seconds while the model file is still in
the disk cache. Turn it off (Language Model tab, Release the Model After Each
Scan) to keep the model loaded between scans.

The Test button on the Language Model tab gets at least 300 seconds and at
most 600, whatever `ai.llm_timeout_secs` says: a test is usually the model's
first answer, which also loads it into memory, and a shorter limit would
report that first load as a failure. The tab says which limit it uses.

| Setting | Default |
|---|---|
| `ai.llm_enabled` | `false` |
| `ai.llm_url` | `http://127.0.0.1:11434` |
| `ai.llm_model` | `qwen2.5:1.5b` |
| `ai.llm_candidates_per_scan` | `6` (1-32) |
| `ai.llm_timeout_secs` | `120` (5-600) |
| `ai.llm_release_after_scan` | `true` |

### Installing and managing Ollama

- **From the console**: AI > Language Model > Install Ollama. It goes
  through the same root update service as a server update, runs Ollama's
  official installer, keeps the server on `127.0.0.1` (its API has no
  login) at low CPU and disk priority, and downloads the default model. It
  needs about 3.5 GB of memory in total. The same page updates Ollama
  (models are kept) and removes it.
- **From the installer**: `DAYGLE_DNS_OLLAMA=1` installs or updates it,
  `DAYGLE_DNS_OLLAMA_MODEL` picks the model, `DAYGLE_DNS_OLLAMA=0` removes it.
- **Bring your own**: point `ai.llm_url` at an Ollama running elsewhere, for
  example a more powerful machine on your network. Manage that server where
  it runs; the console still lists, downloads, updates and deletes its
  models.

Models are downloaded, updated (pulling the same name again fetches only
what changed) and deleted on the same page, with a progress bar. Smaller
models answer faster: `qwen2.5:0.5b` (about 0.4 GB) on slow or older CPUs,
`qwen2.5:1.5b` (about 1 GB) as the default, `qwen2.5:3b` or `llama3.2:3b`
(about 2 GB) where the CPU is fast enough. Ollama runs on CPUs without AVX2,
more slowly. Test on that page shows how long one answer takes.

The first answer after Ollama starts (or after the model has been idle for
10 minutes) also loads the model into memory, which can take minutes on a
CPU. Test allows 5 minutes for it; scans use the answer time limit. If Test
reports no answer in time, run it again once the model is loaded, raise the
limit, or pick a smaller model. If it reports the server dropped the
request, check `journalctl -u ollama` (often too little memory). The
console installs Ollama as the first process the kernel ends when memory
runs out, so a model that does not fit never takes the DNS server down;
re-run Update on the Language Model tab to apply that to an existing
install.
