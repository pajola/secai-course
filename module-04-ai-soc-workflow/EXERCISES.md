# Exercises

Run `uv run soc.py all --no-llm` once first (or without `--no-llm` if Ollama is installed). Each exercise starts from there.
`uv run soc.py all` resets `out/`. If you change a file in `data/`, put it back with `git checkout data/` when you are done.

## 1. Pick a threshold

```bash
uv run soc.py respond --threshold 0.6
```

1. How many incidents are now handled automatically? Which real attack is closed as benign?
2. Try 0.3, 0.5, 0.55 and 0.7. Find the highest threshold that still misses no real attack.
3. In `policy.yaml`, lower `min_confidence` for *auto with notice* to 0.5. What happens to the insider (INC-005)? Is that acceptable for an action whose impact is *high*?

*Think:* a threshold trades analyst time for missed attacks. Who in the organisation should own that trade-off?

## 2. Fix the HR record

`a.costa` moved to IT Ops weeks ago, but `data/directory.csv` still lists her in Customer Service.

1. Run `uv run soc.py ueba` and note her peer z and risk.
2. In `data/directory.csv`, change her row to `a.costa,IT Ops,IT Ops staff,j.serra,WS-CS-01`.
3. Rerun `uv run soc.py ueba`. What happened to her peer z, her risk, and the number of risky accounts?
4. Rerun `uv run soc.py correlate`. How many incidents now?

*Think:* which detector depends on data owned by another department? How would you keep it fresh?

## 3. Try the broad suppression

```bash
uv run soc.py feedback
uv run soc.py feedback --broad
```

1. Compare the two tables. Why does the hijacked account (INC-004) drop only in the second?
2. Open `out/feedback_labels.csv` after `--broad`. How many labels did one "rule" create? How many were about past incidents?
3. In `config.yaml`, set `analyst_label_weight: 1` and repeat both commands. What changes, and why?
4. Write a narrower rule than "everything from `nv-bkp-01`" that would still silence the nightly backup. (Hint: which account runs it, and when?)

*Think:* feedback changes the model. Who should review it, and what should they look at?

## 4. Catch an invented citation

1. Open `data/summaries/INC-004.json`. Add a claim to the `claims` list:
   ```json
   {"text": "f.greco copied files with rclone.exe on nv-bkp-01", "entity": "f.greco", "event_ids": ["EV-000042"]}
   ```
2. Run `uv run soc.py summarize --no-llm`. What does the validator say about your claim?
3. Change the ID to `EV-012552` and rerun. Now?
4. Change the text to say `nv-files-01` instead of `nv-bkp-01`. Now?
5. With Ollama installed, run `uv run soc.py summarize` three times. Do you get the same report each time?

*Think:* which kinds of LLM mistakes can a citation check catch, and which can it never catch?

## 5. Investigate someone nobody flagged

`r.marchetti` (IT Ops) has risk 40: just under the alert line of 45.

1. `uv run soc.py investigate r.marchetti`. Which feature pushes his risk up? Is it unusual for him, for his peers, or both?
2. `uv run soc.py logs r.marchetti` and `uv run soc.py logs r.marchetti --day all --source proxy --n 60`. Where does his data go?
3. Write his analyst's notes in `data/analyst_notes.yaml`, copying the shape of another entry (why, questions, evidence, verdict, conclusion).
   Use `{placeholders}` such as `{today_mb_out}` and `{peer_mb_out}` (the full list is in `facts()` in `soc/investigate.py`).
4. Rerun `investigate`. Would you lower the alert line to 40 to catch accounts like his? What would that cost?

## 6. (Optional) Make the insider louder or quieter

In `soc/generate.py`, change `INSIDER_RAMP_DAYS` from 21 to 5, then run `uv run soc.py generate` and `uv run soc.py ueba`.
Does *self* catch her now? Then try 30. Run `uv run pytest` and read which teaching outcomes broke.
Put the data back with `git checkout data/` when you are done.
