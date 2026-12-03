# Module 4 — AI SOC Workflow: one shift at Northvale, from alert to closed ticket

Recorded demo and student lab for the CompTIA SecAI+ (CY0-001) e-learning course: Module 8 · Submodule 8.6 "Hands-On Demo: AI SOC Workflow" ·
Exam objectives 3.1 and 3.3, plus 1.3 (human in the loop) and 4.2 (overreliance).
Module and section numbers in this README (8.x, 4.2, ...) follow that course, not this repository.

Northvale Lending (fictional, the same company as modules 2 and 3) replays one day of its security operations centre:
**alert → detect → triage → investigate → respond → close**. Rules raise alerts, behaviour analytics (UEBA) finds what rules miss,
a classifier scores each incident, a local LLM drafts the report, a policy decides who may act, and analyst feedback retrains the
classifier, including the feedback that should never have been given.

The storyline asks one question at every step: **what does this layer of AI add?** A **detection scorecard** grows after each
stage: rules alone catch 1 of 2 attacks with 3 false alarms; each account's own baseline still misses the slow insider;
comparing people with their colleagues finds her exfiltration; an Isolation Forest sees outliers but not intent; after triage,
both attacks are acted on and one false alarm is left for a human. Along the way students read the **raw log lines** and the
**analyst's notes** for each suspicious account: why it showed up, what to ask, what the evidence says.

Everything runs offline on a CPU laptop (Linux or macOS). All data is synthetic, generated from a fixed seed: people, hosts,
IP addresses (RFC 5737), ASNs (RFC 5398) and domains (`.example`).

```
 data/ (30 days + shift day)
   │
   ├─ 1 detect ─────┐ 5 rules → raw alerts (ATT&CK-mapped)
   ├─ 2a self ──────┤ each account vs its own 30 days
   ├─ 2b peer ──────┤ each account vs its colleagues
   ├─ 2c iforest ───┤ every user-day vs all the others
   ├─ 2d ueba ──────┤ combined risk → risky accounts
   │                ▼
   └──────────── 3 correlate → 4 enrich → 5 score → 6 summarize → 7 respond → 8 feedback → 9 close
                 dedup, group   lookups    P(attack)   LLM + check   policy tiers  retrain     tickets + audit
```

## The shift day

Six cases are hidden among 472 ordinary events:

| Case | Account | Truth | What makes it hard |
|---|---|---|---|
| Hijacked account | `f.greco` (Loans) | **attack** | session token replayed from a new ASN; bulk customer-file access; data staged on the **backup server** and sent out from there |
| Slow-and-low insider | `s.ferri` (Finance) | **attack** | uploads grow a little every day for three weeks: her own baseline drifts with her |
| Role change | `a.costa` | benign | works in IT Ops now, but the HR directory still lists Customer Service |
| Nightly backup | `svc-backup` | benign | 20 GB out every night: huge, but normal for itself |
| VPN exit node | `m.rossi` (Customer Service) | benign | corporate VPN exits in Germany: looks like impossible travel |
| Admin script | `g.bruno` (IT Ops) | benign | weekly maintenance script runs as encoded PowerShell |

`data/ground_truth.csv` is the answer key. A real SOC doesn't have one; here it lets the output show which decisions were right.

## How to run

One-time setup:
```bash
uv sync                          # Python 3.11+, everything else is installed here (CPU only)
ollama pull qwen2.5:1.5b         # only for stage 6; skip it and use --no-llm
```

Then follow **[CHEATSHEET.md](CHEATSHEET.md)**, stage by stage: what each step is for, what to run, what you should see. Or all at once:
```bash
uv run soc.py all                # every stage, in order (starts from a clean out/)
uv run soc.py peer               # any single stage; it reads the previous stage's output from out/
uv run soc.py logs f.greco       # tool: raw log lines (--source signin|process|proxy, --day shift|all|DATE, --n)
uv run soc.py investigate s.ferri  # tool: one account vs its past and its peers, raw lines, analyst's notes
uv run soc.py respond --threshold 0.6
uv run soc.py feedback --broad
uv run soc.py generate           # stage 0: rebuild data/ (same seed, same files)
uv run pytest                    # the teaching outcomes, asserted
```

| Flag | Effect |
|---|---|
| `--pause` | wait for Enter between reveals (recording) |
| `--verbose` | print the detail behind each table |
| `--no-llm` | stage 6 uses `data/summaries/INC-004.json`, real `qwen2.5:1.5b` output saved earlier: no Ollama needed |
| `--threshold X` | stage 7: auto-close incidents below P(attack) X, and show what changed against `policy.yaml` |
| `--broad` | stage 8: suppress everything from the backup server instead of one incident |
| `--yes` / `--no` | answer every human-approval prompt (otherwise you are asked y/N) |

Every stage writes to `out/` (git-ignored). Paths are resolved from the module folder, so `soc.py` works from any directory.

## Expected results per stage

Measured on a CPU laptop. Every number except stage 6's is deterministic (seed 42) and asserted by `uv run pytest`.

| Stage | SecAI+ | Headline | What to point at | Time |
|---|---|---|---|---|
| 0 generate | — | 30 days → 12,628 events → 472 on the shift day | 35 accounts, 4 peer groups + 3 service accounts | 0.5 s |
| 1 detect | 8.1 | 472 events → **31 raw alerts** | raw log lines first; R2 and R3 worked out by hand; scorecard: 1/2 attacks, 3 false alarms | 0.2 s |
| 2a self | 8.2 | 35 accounts → **2 unusual for themselves** | f.greco's z worked out (68 − 7) / 1.5 = 41.1; **s.ferri missed** (z 2.0, her median drifted to 108 MB) | 1.5 s |
| 2b peer | 8.2 | 4 peer groups → **3 unusual for their peers** | Finance bar chart: s.ferri z 74 → **exfiltration to cloudbox.example, 4.0 GB in 21 days**; a.costa looks like IT Ops (stale HR) | 1.5 s |
| 2c iforest | 8.2 | 1,085 user-days → **53 isolated** | f.greco's shift day tops the month, then svc-backup's nights (58%); s.ferri only 0.57 | 1.3 s |
| 2d ueba | 8.2 | 35 accounts → **4 risky** (risk ≥ 45) | risk = 35 self + 35 peer + 30 IF; scorecard: **2/2 attacks**, 4 false alarms | 1.3 s |
| 3 correlate | 8.3 | 35 alerts → **12 after dedup** → **6 incidents** | the hijack incident joins 22 raw alerts and includes `nv-bkp-01` | < 0.1 s |
| 4 enrich | 8.3 | one alert before / after | `files-drop.example` MALICIOUS, `nv-bkp-01` criticality 4/4, technique T1567 | 0.2 s |
| 5 score | 8.4 | 273 past incidents → **F1 0.84** (precision 0.79, recall 0.90) | hijack 0.99 · insider 0.54 · backup 0.52 (a false positive the model has never seen) | 0.2 s |
| 6 summarize | 8.4 / 4.2 | 20 events → 6 claims → **2 verified, 4 unverified** | invented and misplaced event IDs in red | ≈ 80 s |
| 7 respond | 8.5 / 1.3 | 4 automatic · 2 waiting for a human · **0 attacks missed** | the insider needs a y/N; isolating the backup server needs the CISO; final scorecard column | < 0.1 s |
| 7 respond `--threshold 0.6` | | 6 automatic · 0 human · **1 real attack missed** | the insider is closed as benign | < 0.1 s |
| 8 feedback | 8.4 / 4.2 | backup **0.52 → 0.10**, auto-closed | the right label, nothing else moves | 0.5 s |
| 8 feedback `--broad` | | hijack **0.99 → 0.13: REAL ATTACK HIDDEN** | 2 current + 18 past incidents relabelled benign | 0.5 s |
| 9 close | 8.5 | 6 tickets → 7 audit entries | `out/tickets/INC-004.md`, `out/audit_trail.jsonl` | < 0.1 s |

Stage 6 varies: Qwen's output can change between runs even at temperature 0. In our runs it always produced several
unverified citations; the committed `--no-llm` summary is one of those real runs.

## How each stage works

1. **detect:** five pattern rules over the shift day. Each fires once per matching event, so one burst becomes many raw alerts.
2. **ueba**, in four acts. Per account and day: first login hour, distinct hosts, distinct resources, MB sent outside, new ASN.
   *2a self*: robust z-score (median/MAD) against the account's own 30 days. *2b peer*: the same against its HR peer group
   (service accounts have no peers). *2c Isolation Forest*: over every user-day, unsupervised. *2d*: risk = 35 × self +
   35 × peer + 30 × IF (each capped at 1), with the contributing features listed ("MB sent outside vs peers +35").
   Each act shows its mechanism on one account, then investigates the accounts it brings up.
   **investigate** and **logs** are the same views as tools: any account, any day. The analyst's notes for the six seeded
   accounts are in `data/analyst_notes.yaml`, with their numbers filled in from the data.
3. **correlate:** same rule + same account within 30 min = one alert; alerts sharing an account or a host within 4 h = one incident.
4. **enrich:** offline lookups in `data/`: `directory.csv`, `assets.csv`, `threat_intel.csv`, `attack_techniques.csv`.
5. **score:** a logistic regression with sigmoid calibration, trained on `data/history_incidents.csv` (past labelled incidents).
   Precision, recall and F1 on a stratified 25% held-out set.
6. **summarize:** the top incident's activity goes to the LLM, with long runs of identical requests shortened. Ollama constrains
   the reply to a JSON schema (at most 6 claims, 1-3 event IDs each). The validator checks that every cited ID exists in this
   incident, and that every host, IP, domain, ASN or process the claim names appears in a cited event. It cannot check reasoning.
7. **respond:** `policy.yaml` picks an action (playbook) and a tier: *full auto* · *auto with notice* · *human approval* (y/N prompt)
   · *executive approval* (queued). Below `auto_close_below` the incident is closed as benign.
8. **feedback:** the analyst's labels are added to the training data with weight ×10 and the classifier is retrained.
   **Only the classifier learns from feedback. The LLM does not**: nothing in this lab fine-tunes or updates it.
9. **close:** a markdown ticket per incident and `out/audit_trail.jsonl`: time, incident, action, tier, P(attack), threshold,
   classifier version (a hash of its training data), LLM, and who decided (policy, analyst or pending executive).

## ATT&CK techniques

Checked against the MITRE ATT&CK Enterprise STIX data, **version 20.1** (5 November 2026).

| Rule | Technique | Tactic(s) |
|---|---|---|
| R1 brute force | T1110.001 Brute Force: Password Guessing | Credential Access |
| R2 impossible travel | T1078 Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth |
| R3 encoded PowerShell | T1059.001 Command and Scripting Interpreter: PowerShell | Execution |
| R4 threat-intel hit | T1071.001 Application Layer Protocol: Web Protocols | Command and Control |
| R5 large outbound transfer | T1567 Exfiltration Over Web Service | Exfiltration |

UEBA alerts carry no technique: they describe behaviour, not a known attack pattern.

## Parameters worth changing

* `config.yaml`: `ueba.weights`, `flag_z`, `alert_risk`; `correlate.dedup_minutes`, `window_hours`; `score.analyst_label_weight`; `llm.model`.
* `policy.yaml`: `auto_close_below`, the tiers' `min_confidence`, which playbook applies to what.
* `data/directory.csv`: fix `a.costa`'s group and rerun `ueba` (see EXERCISES.md).
* `soc/generate.py`: `INSIDER_RAMP_DAYS`, `ROLE_CHANGE_DAYS`, then `uv run soc.py generate` (and expect `pytest` to tell you what changed).

## Notes and caveats

- **Stage 8 changes later runs.** Feedback is stored in `out/feedback_labels.csv` and used by every later `score`. `uv run soc.py all` starts clean.
- **`respond --threshold` uses the latest scores.** Run it straight after `respond` to compare thresholds before any feedback.
- **The role change happened 18 working days ago, not last week.** With only a week of new behaviour, her own 30-day baseline
  would still flag her; it takes about half the window before "self" accepts the new normal. That is itself a point worth making.
- **The large-transfer rule is new**, so the classifier's history holds no labelled nightly backups. That is why it scores the backup at 0.52.
- **The analyst weight (×10) is a choice, not a necessity.** Here even ×1 is enough (backup 0.52 → 0.16, broad hides the hijack
  at 0.32), because the backup incident is unlike anything in the history: one label decides what the model believes about it.
  That's the risk of feedback in a nutshell. Exercise 3 compares the two.
- **Isolation Forest** is unsupervised and has no idea who is who: it flags the backup account every night.
- **plotext is pinned below 6**: version 6 replaced the classic `plt.plot` API.
