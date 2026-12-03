# Recording run sheet (≈ 30 min)

Terminal at 1080p, font large enough for about 160 columns × 45 rows. Run every command from `module-04-ai-soc-workflow/`
with `--pause`, so each table appears when you press Enter. Before recording:

```bash
uv sync && ollama pull qwen2.5:1.5b
uv run soc.py all --no-llm --yes > /dev/null      # warm caches; also checks everything works
rm -rf out/
```

Stage 6 takes about 80 seconds with the real model. Either cut the wait in editing, or record it with `--no-llm` (the same
model's real output, saved earlier) and say so on screen.

| # | Time | Command | Point at | Pause and predict |
|---|---|---|---|---|
| 0 | 0:00–1:30 | *(slides)* | The SOC loop: alert → detect → triage → investigate → respond → close. Northvale again. Six cases hidden in one day; two are real. The question for the whole video: **what does each layer of AI add?** | "Which do you think is easier to catch: a stolen account or a slow insider?" |
| 1 | 1:30–4:30 | `uv run soc.py detect --pause` | First the raw logs: read one sign-in line field by field (IP, ASN, country, MFA). Then **472 events → 31 raw alerts**. R2 worked out (1,690 km/h for a VPN switch), R3 decoded (a maintenance script). Scorecard: **1/2 attacks, 3 false alarms**, s.ferri missed. | "31 alerts for one analyst: how many real problems are in there?" |
| 2a | 4:30–8:30 | `uv run soc.py self --pause` | The formula on f.greco: her median 7 files a day, today 68, z 41. Then **s.ferri missed**: her median drifted to 108 MB, z 2.0. Investigate f.greco: read the raw lines as a story (failures from NL → token replay → file burst → backup server → rclone → uploads), then the analyst's notes. m.rossi: the VPN. | Before s.ferri's chart: "Her uploads went up 30 times in three weeks. Why doesn't her own baseline mind?" |
| 2b | 8:30–13:30 | `uv run soc.py peer --pause` | The Finance bar chart: s.ferri towers over 7 colleagues, z 74. Investigate: every day's biggest upload goes to `cloudbox.example`, growing, **4.0 GB in 21 days: exfiltration found**. Then a.costa next to Customer Service and IT Ops: she is IT Ops, HR is stale. Scorecard: **2/2 attacks**. | Before a.costa's table: "Why would peers flag someone who does her job well?" |
| 2c | 13:30–15:30 | `uv run soc.py iforest --pause` | The month's most isolated user-days: f.greco on top, then svc-backup's nights, one after another. s.ferri only 0.57. "Outliers, not intent." | "Would you let this model alone page the on-call analyst?" |
| 2d | 15:30–16:30 | `uv run soc.py ueba --pause` | One risk score with reasons. Scorecard, all layers together: **2/2 attacks, 4 false alarms**. The rest of the video is about the false alarms. | — |
| 3 | 16:30–18:00 | `uv run soc.py correlate --pause` | **35 alerts → 12 → 6 incidents.** INC-004 joins 22 raw alerts and includes `nv-bkp-01`: remember that host. | "If we merged everything per account only, what would we lose?" |
| 4 | 18:00–19:00 | `uv run soc.py enrich --pause` | Before/after card: the same alert becomes "MALICIOUS destination, criticality 4/4 server, T1567". | — |
| 5 | 19:00–21:00 | `uv run soc.py score --pause` | F1 0.84 on held-out past incidents. Hijack 0.99. Insider 0.54. Backup 0.52: a false positive it has never seen. | "Is 0.54 high or low? What should we do with it?" |
| 6 | 21:00–24:00 | `uv run soc.py summarize --pause` | The draft reads well. Then the check table: red rows cite events that aren't in this incident, or don't contain the host they talk about. **4.2 overreliance.** | Before the check table: "How many of these six claims would you paste into a report to your CISO?" |
| 7 | 24:00–27:00 | `uv run soc.py respond --pause` then `uv run soc.py respond --threshold 0.6 --pause --no`, then off camera `uv run soc.py respond --yes` (so the tickets in step 9 use the policy threshold) | Tiers. Answer the y/N prompt live. Backup isolation goes to the CISO. Final scorecard column: both attacks acted on, 1 false alarm left for a human. At 0.6: **1 real attack missed** (the insider). | "We raise the threshold to cut the human queue. What do we pay for it?" |
| 8 | 27:00–30:00 | `uv run soc.py feedback --pause` then `uv run soc.py feedback --broad --pause` | Narrow: backup 0.52 → 0.10, nothing else moves. Broad: **INC-004 0.99 → 0.13, REAL ATTACK HIDDEN**. Say it twice: only the classifier learns; the LLM does not. | Before `--broad`: "The backup server keeps alerting. What's the harm in suppressing it?" |
| 9 | 30:00–30:30 | `uv run soc.py close --pause` | Tickets and the audit trail: who decided, under which tier, with which model version. | — |
| 10 | 30:30–31:30 | *(slides)* | Take-aways: rules miss what they weren't written for; peers catch what self misses, if HR is right; outliers aren't intent; confidence is not a verdict; AI drafts need checking; feedback needs review. | — |

About 31 minutes. To get back to 30: skip the m.rossi card in 2a (it repeats stage 1's R2 point) and the 2d table (show only its scorecard).

## Talking points that are easy to forget

- The answer-key column (scorecard, stages 7–8) comes from the generator. Say it: a real SOC learns the truth late, if ever.
- s.ferri is missed by *self* because three weeks of slow growth became her normal. That is the point of having peers.
- a.costa is the other side of the same coin: peer groups are only as good as the HR data behind them.
- The validator checks citations, not reasoning. A claim can be "verified" and still wrong.
- Feedback is training data. A broad suppression rule is a change to the model, and deserves the same review as code.
- Read raw log lines out loud at least once per act: everything on screen is computed from lines like these.
- The analyst's notes are reasoning, not magic: why it showed up → the questions → the evidence → the verdict.
