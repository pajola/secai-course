# SOC cheat sheet: follow the shift, then break it

One working day at Northvale Lending, a fictional company, replayed by its security operations centre (SOC):
**alert → detect → triage → investigate → respond → close**. Each stage is one command. This sheet has three parts:

1. **[Follow along](#1-follow-along):** for each stage, what it is for, what to run, what you should see, and what to look at.
2. **[What's simplified here](#2-whats-simplified-here):** every stage is a teaching version. This table says what is toy and what real SOCs use.
3. **[Try it yourself](#3-try-it-yourself):** the exercises, from moving a threshold to catching an invented citation.

All people, hosts, IP addresses, networks and domains are fictional. Every number below is fixed by the random seed, except in stage 6 (the LLM).

**The storyline: what does each layer of AI add?** Rules first, then three ways of learning "normal" (each account's own past,
its colleagues, an unsupervised model), then a classifier, an LLM, a policy and human feedback. After each layer a
**detection scorecard** shows what it caught, what it missed and what new false alarms it brought.

## Setup

Once, from `module-04-ai-soc-workflow/`:

```bash
uv sync
ollama pull qwen2.5:1.5b        # optional: without Ollama, add --no-llm to stage 6
```

Then start from an empty `out/` folder, and run the stages **in order**:

```bash
rm -rf out/
uv run soc.py detect
```

Each stage reads what the previous one wrote in `out/`. Add `--pause` to reveal one table at a time, and `--verbose` to see the detail behind a table.
Use a wide terminal (about 160 columns): at 80 columns some columns are squeezed or dropped.

> **Feedback sticks.** Stage 8 saves the analyst's labels in `out/feedback_labels.csv`, and every later `score` uses them.
> If numbers stop matching this sheet, `rm -rf out/` and start again from `detect`. `uv run soc.py all` always starts clean.

**Two tools you can use at any point:**

```bash
uv run soc.py logs f.greco                         # raw log lines (filters: --source signin|process|proxy, --day shift|all|2026-03-10, --n 50)
uv run soc.py investigate s.ferri                  # one account: today vs own past vs peers, a chart, the raw lines, the analyst's notes
```

**Six things happen on the shift day** that look suspicious. Your job, as you go, is to decide which are real attacks:

| Account | Team (per HR) | What you'll notice |
|---|---|---|
| `f.greco` | Loans | failed sign-ins from abroad, then a successful one; customer files; big uploads from the backup server |
| `s.ferri` | Finance | uploads to a cloud storage site, bigger than her colleagues' |
| `a.costa` | Customer Service | behaves nothing like Customer Service |
| `svc-backup` | service account | 20 GB sent out at 2 a.m. |
| `m.rossi` | Customer Service | signs in from Italy, then from Germany 20 minutes later |
| `g.bruno` | IT Ops | encoded PowerShell on four servers |

The answer is at the [end of part 1](#answer-key). The scorecard shows the answer key as you go: try to guess before you look at it.

## 1. Follow along

### Stage 1 · detect: rules turn logs into alerts

**Goal:** see the raw data a SOC works with, and how its first layer works: simple, explainable rules, each mapped to a MITRE ATT&CK technique.

```bash
uv run soc.py detect
```

**Expect, first:** *What the SOC sees*: three real lines from each log source, with what each field means.
A sign-in has an IP, a network (ASN), a country, a result and an MFA outcome; a process has a full command line; a proxy line has a destination and the bytes sent out.
Everything after this is computed from lines like these.

**Then:** `472 events on the shift day → 31 raw alerts`, and a table with five rules:

| Rule | Looks for | ATT&CK | Alerts |
|---|---|---|---|
| R1 | 5+ failed sign-ins in 10 minutes | T1110.001 Password Guessing | 4 |
| R2 | impossible travel between two sign-ins | T1078 Valid Accounts | 2 |
| R3 | encoded PowerShell | T1059.001 PowerShell | 5 |
| R4 | a known-bad IP or domain (threat intel) | T1071.001 Web Protocols | 13 |
| R5 | 500 MB+ sent outside | T1567 Exfiltration Over Web Service | 7 |

**Then two rules worked out by hand:**
- **R2 on m.rossi:** Italy at 09:19, Germany at 09:40: 575 km in 20 minutes = 1,690 km/h, so it's an alert. The rule knows distances and clocks; it doesn't know that the second network is the company VPN.
- **R3 on g.bruno:** the encoded command, decoded: `Invoke-Maintenance -Cleanup -Patch`. The rule can't tell a maintenance script from malware.

**Scorecard, rules only:** f.greco ● caught · **s.ferri ✗ missed** · 3 false alarms (svc-backup, m.rossi, g.bruno) · a.costa quiet.
Rules only find what someone wrote a rule for, and they fire on anything that matches.

Try: `uv run soc.py logs g.bruno --day all --source process` to see that the same script ran every Tuesday.

### Stage 2a · self: learn each account's normal

**Goal:** see how a behaviour baseline works, on one account, step by step.

```bash
uv run soc.py self
```

For every account and day, five features: first login hour, distinct hosts, distinct resources (files, tickets...), MB sent outside, new network (ASN).
Today is compared with the account's **own last 30 working days** using a **robust z-score**:

> z = (today − median) / spread,   spread = max(1.4826 × MAD, a small floor)

The median and the MAD (median absolute deviation) ignore a few odd days, unlike the mean and standard deviation. z ≥ 3.5 is flagged.

**Expect:** `35 accounts, each with its own baseline → 2 unusual for themselves`.

**Look at:**
- **How it works, on f.greco:** her distinct customer files per day as a chart, her own median as a blue line (7), today in red (68). Worked out: `z = (68 − 7) / 1.5 = 41.1` → flagged.
- **Who is unusual for themselves:** f.greco (MB sent outside, z 99+) and m.rossi (a network she has never used).
- **What self misses: s.ferri.** Her uploads grew a little every day for three weeks, so her own median grew with them, to 108 MB. `z = (386 − 108) / 136.0 = 2.0`: looks normal.
- **Two investigations:** f.greco (the raw lines tell the whole attack: failed sign-ins from the Netherlands, a replayed session token, a burst of customer files, the backup server, `rclone.exe`, 800 MB uploads) and m.rossi (the "travel" is the company VPN). Each ends with the **analyst's notes**: why it showed up, the questions to ask, what the evidence says, the verdict.

**Scorecard after self:** f.greco caught · s.ferri still missed · 1 false alarm (m.rossi). Fewer false alarms than rules, but the insider is still invisible.

### Stage 2b · peer: compare with colleagues

**Goal:** see why comparing someone with their own department finds what their own baseline hides, and how it can go wrong.

```bash
uv run soc.py peer
```

Same z-score, but the baseline is the last 30 days of **everyone else in the same team**, as the HR directory lists it. Service accounts have no peers.

**Expect:** `4 peer groups → 3 unusual for their peers`.

**Look at:**
- **How it works, on Finance:** today's MB sent outside for each of the 8 Finance employees, as bars. s.ferri's bar towers over the others. Worked out: `z = (386 − 16) / 5.0 = 74.0` → flagged. Same data where her own baseline said 2.0.
- **Who is unusual for their peers:** f.greco, s.ferri and a.costa. The last two are unusual for their team but normal for themselves: one is an attack, one isn't.
- **Investigation: s.ferri, where does the data go?** Her biggest upload every day goes to `cloudbox.example`, a personal cloud-storage site, growing every day: 4.0 GB in 21 working days. **Data exfiltration found**, by the peer view only.
- **Investigation: a.costa, who are her real peers?** Side by side with the two teams' medians:

  | | a.costa | Customer Service (HR says) | IT Ops |
  |---|---|---|---|
  | first login | 7.7 | 8.0 | 7.4 |
  | distinct hosts | 4 | 1 | 5 |
  | MB sent outside | 38 | 6 | 23 |

  She works like IT Ops, and she signs in to servers. HR never updated her record: the peer detector is only as good as the data behind it.

**Scorecard after peer:** **2/2 attacks caught** · 1 false alarm (a.costa).

### Stage 2c · Isolation Forest: find oddities with no definition of normal

**Goal:** see what an unsupervised model finds when nobody tells it who is who.

```bash
uv run soc.py iforest
```

An Isolation Forest builds many random trees, each splitting the data on a random feature at a random value.
A user-day that ends up alone after only a few splits is easy to isolate: unusual. It needs no baseline, no peer group, no labels.

**Expect:** `1085 user-days → 53 isolated (score ≥ 0.75) → 17 accounts`.

**Look at:**
- **The most isolated user-days of the month:** f.greco's shift day on top (1.00), then svc-backup's nights, one after another. 58% of the isolated user-days are svc-backup's nightly 20 GB: rare among all user-days, routine for that account.
- **Today's scores:** f.greco 1.00 ●, svc-backup 0.83 ●, s.ferri only 0.57: a slow drift never looks isolated.
- **Investigation: svc-backup, outlier or routine?** More than 10 GB on 31 nights out of 31, always at 02:00, always to the contracted backup provider.

**Scorecard after the Isolation Forest:** f.greco caught · s.ferri missed · 1 false alarm (svc-backup). It sees outliers, not intent.

### Stage 2d · ueba: combine the three

**Goal:** turn three opinions into one risk score with reasons, and decide who becomes an alert.

```bash
uv run soc.py ueba
```

risk = 35 × self + 35 × peer + 30 × Isolation Forest (each scaled to 0–1). Accounts with risk ≥ 45 become UEBA alerts for stage 3.

**Expect:** `35 accounts → 4 risky (risk ≥ 45)`. ● means that detector flags the account:

| Account | self z | peer z | IF | Risk |
|---|---|---|---|---|
| f.greco | 99+ ● | 99+ ● | 1.00 ● | 100 |
| s.ferri | 2.0 · | 74.0 ● | 0.57 · | 64 |
| m.rossi | 6.0 ● | 0.6 · | 0.70 · | 59 |
| a.costa | 1.0 · | 6.4 ● | 0.28 · | 49 |
| svc-backup | 0.0 · | 0.0 · | 0.83 ● | 25 |

**Scorecard, rules + UEBA:** **2/2 attacks caught**, and 4 false alarms. No single layer finds both attacks; together they do.
Sorting out the false alarms is the job of stages 5 and 7.

### Stage 3 · correlate: from alerts to incidents

**Goal:** fight alert fatigue. Duplicates are merged, and alerts that belong together become one incident.

```bash
uv run soc.py correlate
```

- **Deduplication:** same rule + same account within 30 minutes = one alert, with a count.
- **Correlation:** alerts that share an account or a host, less than 4 hours apart, = one incident.

**Expect:** `35 alerts → 12 after dedup → 6 incidents` (the 31 rule alerts plus 4 from UEBA).

**Look at:** INC-004 (f.greco) joins **22 raw alerts** into 6 and five different rules. Its hosts include **nv-bkp-01, the backup server**. Remember that.
INC-001 (svc-backup) also involves nv-bkp-01 but stays separate: it happened 12 hours earlier.

### Stage 4 · enrich: add the context

**Goal:** see what an analyst would otherwise look up by hand: who the user is, what the host is, what threat intelligence says, which technique.

```bash
uv run soc.py enrich
```

**Expect:** one alert before and after enrichment, side by side. The raw "0.8 GB to files-drop.example" becomes:
the destination is **MALICIOUS** in threat intel, the source is the **backup server, criticality 4/4**, and the technique is **T1567**.
Then a table of incident features: exactly what the classifier sees in stage 5.

**Look at:** the lookups are plain files in [`data/`](data/): `directory.csv`, `assets.csv`, `threat_intel.csv`, `attack_techniques.csv`. Open them.

### Stage 5 · score: how confident are we?

**Goal:** give each incident a **confidence score**: the probability that it is a real attack.

```bash
uv run soc.py score
```

A logistic regression, trained on 273 past incidents that analysts labelled ([`data/history_incidents.csv`](data/history_incidents.csv)).
It is **calibrated**: an incident scored 0.5 really is an attack about half the time.

**Expect:** held-out precision **0.79**, recall **0.90**, F1 **0.84**. Then:

| Incident | Account | P(attack) |
|---|---|---|
| INC-004 | f.greco | 0.99 |
| INC-005 | s.ferri | 0.54 |
| INC-001 | svc-backup | 0.52 |
| INC-006 | a.costa | 0.34 |
| INC-002 | m.rossi | 0.12 |
| INC-003 | g.bruno | 0.05 |

**Look at:** two incidents in the middle, at 0.54 and 0.52. The model has never seen a nightly backup before (the large-transfer rule is new),
so it isn't sure. A probability is not a verdict: what happens at 0.5 is decided in stage 7.

### Stage 6 · summarize: an LLM writes the report

**Goal:** see a local LLM draft an incident report, and see why its output must be checked (overreliance on AI).

```bash
uv run soc.py summarize            # with Ollama: 1-2 minutes on a CPU
uv run soc.py summarize --no-llm   # without: a real run of the same model, saved earlier
```

The top incident's activity goes to Qwen 2.5 (1.5B), which must back every claim with **event IDs**.
A validator then checks each claim: does every cited event exist in this incident, and does it contain the host, IP, domain or process the claim names?

**Expect (`--no-llm`):** `20 events → 6 claims → 2 verified → 4 unverified`. The summary reads well. Then the check table:
some claims cite events that aren't part of this incident (the model guessed IDs inside a range), others name a host the cited events never mention.
With Ollama, your report will differ, and it can change between runs even with the temperature at 0.

**Look at:** the last two lines. The validator checks **citations**, not **reasoning**: a claim can be "verified" and still wrong.

### Stage 7 · respond: who may act?

**Goal:** see how a policy decides who acts on each incident: the machine alone, the machine with a notice, a human analyst, or an executive.

```bash
uv run soc.py respond
```

[`policy.yaml`](policy.yaml) picks an action for each incident and a **tier**, from the action's impact and the confidence score:
*full auto* · *auto with notice* · *human approval* · *executive approval*. Below 0.4, the incident is closed as benign.

**Expect:** `4 handled automatically → 2 waiting for a human → 0 real attacks missed`.
- INC-004: revoke sessions, reset password, block the destination → **auto with notice**.
- INC-005: suspend the account → **human approval**. You'll be asked: answer `y` or `n`.
- INC-001: isolate the backup server → **executive approval**, queued for the CISO.
- The other three are closed automatically.

The *answer key* column shows the truth. A real SOC only learns it later, if ever.

The **scorecard** gets its last column, *after triage*: both attacks are acted on, three false alarms are closed automatically
(a.costa, m.rossi, g.bruno), and one (the backup) still waits for the CISO. From 3 false alarms with rules alone, to 1 that needs a person.

Now raise the bar for acting:

```bash
uv run soc.py respond --threshold 0.6 --no
```

**Expect:** `6 handled automatically → 0 waiting for a human → 1 real attacks missed`, and a table of what changed.
An empty human queue, and a real attack closed as benign. Who in a company should decide that trade-off?

Put the policy's threshold back before moving on (stage 9 writes the tickets from the last `respond`), and answer `y` again:

```bash
uv run soc.py respond
```

### Stage 8 · feedback: the analyst teaches the model

**Goal:** see how an analyst's verdict becomes training data, and how a careless verdict can teach the model to miss an attack.

```bash
uv run soc.py feedback
```

The analyst marks the backup incident (INC-001) as a false positive. That label is added to the training data (counting ×10) and the classifier is retrained.

**Expect:** INC-001 **0.52 → 0.10**, now closed automatically. Nothing else moves much. That's feedback working.

Now the shortcut a busy analyst might take: *"the backup server alerts every night, suppress everything from it"*:

```bash
uv run soc.py feedback --broad
```

**Expect:** 2 current and **18 past** incidents labelled benign. INC-004 **0.99 → 0.13: REAL ATTACK HIDDEN**.
The hijacked account sent its stolen data *through the backup server*, so the broad rule taught the model that this attack is normal.

Only the classifier learns from feedback; the LLM in stage 6 does not change. Before moving on, undo the damage:

```bash
uv run soc.py feedback
```

### Stage 9 · close: tickets and an audit trail

**Goal:** see the paper trail: what was decided, by whom or by what, and with which model.

```bash
uv run soc.py close
cat out/tickets/INC-004.md
```

**Expect:** `6 tickets → 9 audit entries → 4 human decisions` if you followed this sheet: one entry per incident from `respond`,
plus one per feedback run (three), and the human decisions are your `y` and the three feedback runs.
Each ticket lists the ATT&CK techniques, the alerts and the decision; INC-004's includes the LLM's draft with ✔/✘ on each claim.
[`out/audit_trail.jsonl`](out/audit_trail.jsonl) has one line per decision: time, action, tier, confidence, threshold, classifier version, LLM, and who decided.

### Answer key

<details>
<summary>Which of the six were real attacks? (open after stage 7)</summary>

| Incident | Account | Truth | What really happened |
|---|---|---|---|
| INC-004 | f.greco | **attack** | password guessing, then her session token replayed from the Netherlands; 60 customer files pulled; copied to the backup server and uploaded from there to a known data-theft site |
| INC-005 | s.ferri | **attack** | slow-and-low insider: her uploads grew a little every day for three weeks |
| INC-001 | svc-backup | benign | the nightly off-site backup, 20 GB every night |
| INC-006 | a.costa | benign | she moved to IT Ops weeks ago; HR still lists her in Customer Service, so she is compared with the wrong peers |
| INC-002 | m.rossi | benign | the corporate VPN exits in Frankfurt: "impossible travel" that isn't |
| INC-003 | g.bruno | benign | the weekly maintenance script, which happens to use encoded PowerShell |

The file is [`data/ground_truth.csv`](data/ground_truth.csv).
</details>

## 2. What's simplified here

| Stage | In this lab (toy) | In a real SOC |
|---|---|---|
| **Data** | 35 accounts, 3 log sources, one day, generated from a seed. | Thousands of accounts, dozens of sources (EDR, firewall, cloud, email, identity provider) in a SIEM, in real time. |
| **Rules** | Five hand-written Python rules. | Hundreds of tuned detection rules (Sigma, vendor content), tested and versioned. |
| **UEBA** | Five features, a 30-day baseline, fixed weights. | Many more features, seasonality (weekends, month-end), peer groups learned from behaviour as well as from HR. |
| **Correlation** | Same account or host within 4 hours. | Entity graphs, kill-chain stages, longer windows for slow attacks. |
| **Threat intel** | Five lines in a CSV. | Feeds and platforms with confidence and expiry, updated continuously. |
| **Classifier** | Logistic regression on 273 generated incidents. | Larger models on real labelled history, monitored for drift and retrained under change control. |
| **LLM report** | A 1.5B model on a laptop; one citation check. | Larger models with retrieval from the SIEM, structured outputs, and an analyst who reviews every report. |
| **Response** | Prints the action; a y/N prompt. | SOAR playbooks that really act (disable accounts, isolate hosts), with approvals in the ticketing tool. |
| **Feedback** | Labels in a CSV, retraining on the spot. | Suppressions and labels reviewed and approved like code changes, with an expiry date. |
| **Audit trail** | A local JSON-lines file. | Append-only, tamper-evident storage, kept for the retention period. |

## 3. Try it yourself

The exercises are in [EXERCISES.md](EXERCISES.md):

1. **Pick a threshold:** find the highest one that still misses no attack.
2. **Fix the HR record:** move a.costa to IT Ops and watch her disappear from the risky list.
3. **Try the broad suppression:** count the labels one rule creates, and write a narrower rule that still silences the backup.
4. **Catch an invented citation:** add a claim with a fake event ID and watch the validator.
5. **Make the insider louder or quieter:** change how slowly her uploads grow, and see when *self* starts to catch her.

`uv run pytest` checks the outcomes this sheet relies on (the UEBA verdicts, the counts, the threshold and feedback effects).
If you change the data or the code, run it to see which outcomes you changed.
