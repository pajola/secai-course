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
| 0 | 0:00–2:00 | *(slides)* | The SOC loop: alert → detect → triage → investigate → respond → close. Northvale again. Six cases hidden in one day; two are real. | "Which do you think is easier to catch: a stolen account or a slow insider?" |
| 1 | 2:00–4:00 | `uv run soc.py detect --pause` | **472 events → 31 raw alerts.** R4 fires 13 times on one IP, R3 five times on one script. ATT&CK column. | "31 alerts for one analyst: how many real problems are in there?" |
| 2 | 4:00–10:00 | `uv run soc.py ueba --pause` | The centrepiece. Self / peer / IF columns. Read the four "what to notice" lines. Then the chart: s.ferri's line leaves the peer band while rising gently against her own past. | Before the table: "Which detector catches the insider: her own baseline or her peers'?" Before the a.costa line: "Why would peers flag someone who does her job well?" |
| 3 | 10:00–12:00 | `uv run soc.py correlate --pause` | **35 alerts → 12 → 6 incidents.** INC-004 joins 22 raw alerts and includes `nv-bkp-01`: remember that host. | "If we merged everything per account only, what would we lose?" |
| 4 | 12:00–14:00 | `uv run soc.py enrich --pause` | Before/after card: the same alert becomes "MALICIOUS destination, criticality 4/4 server, T1567". The feature table feeds the classifier. | — |
| 5 | 14:00–17:00 | `uv run soc.py score --pause` | F1 0.84 on held-out past incidents. Hijack 0.99. Insider 0.53. Backup 0.51: a false positive it has never seen. | "Is 0.53 high or low? What should we do with it?" |
| 6 | 17:00–21:00 | `uv run soc.py summarize --pause` | The draft reads well. Then the check table: red rows cite events that aren't in this incident, or don't contain the host they talk about. **4.2 overreliance.** | Before the check table: "How many of these six claims would you paste into a report to your CISO?" |
| 7 | 21:00–24:30 | `uv run soc.py respond --pause` then `uv run soc.py respond --threshold 0.6 --pause --no` | Tiers. Answer the y/N prompt live. Backup isolation goes to the CISO. At 0.6: **1 real attack missed** (the insider). | "We raise the threshold to cut the human queue. What do we pay for it?" |
| 8 | 24:30–28:00 | `uv run soc.py feedback --pause` then `uv run soc.py feedback --broad --pause` | Narrow: backup 0.51 → 0.10, nothing else moves. Broad: **INC-004 0.99 → 0.13, REAL ATTACK HIDDEN**. Say it twice: only the classifier learns; the LLM does not. | Before `--broad`: "The backup server keeps alerting. What's the harm in suppressing it?" |
| 9 | 28:00–29:00 | `uv run soc.py close --pause` then `cat out/tickets/INC-004.md` | Tickets, audit trail: who decided, under which tier, with which model version. | — |
| 10 | 29:00–30:00 | *(slides)* | Take-aways: peers catch what self misses; dedup and correlation make 31 alerts into 6; confidence is not a verdict; AI drafts need checking; feedback needs review. | — |

## Talking points that are easy to forget

- The answer-key column in stages 7–8 comes from the generator. Say it: a real SOC learns the truth late, if ever.
- s.ferri is missed by *self* because three weeks of slow growth became her normal. That is the point of having peers.
- a.costa is the other side of the same coin: peer groups are only as good as the HR data behind them.
- The validator checks citations, not reasoning. A claim can be "verified" and still wrong.
- Feedback is training data. A broad suppression rule is a change to the model, and deserves the same review as code.
