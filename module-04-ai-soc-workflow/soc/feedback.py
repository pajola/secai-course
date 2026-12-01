"""Stage 8 · feedback: an analyst's verdict becomes a training label, and the classifier is retrained.

Default: the analyst marks the nightly-backup incident as a false positive (one incident).
--broad: the analyst instead suppresses "everything from the backup server": every incident that touches
nv-bkp-01, past and present, is labelled benign. That includes the hijacked account's exfiltration.

Only the classifier learns from feedback. The LLM in stage 6 is not retrained by anything here."""
import getpass
import json
from datetime import datetime, timezone

import pandas as pd
from rich.table import Table
from rich.text import Text

from soc.common import CONFIG, DATA, OUT, POLICY, console, headline, out, read_out, reveal, stage_header
from soc.enrich import FEATURES
from soc.score import score_incidents

BACKUP_SERVER = "nv-bkp-01"


def labels(incidents: pd.DataFrame, broad: bool) -> pd.DataFrame:
    if broad:
        current = incidents[incidents.backup_server == 1]
        history = pd.read_csv(DATA / "history_incidents.csv")
        past = history[history.backup_server == 1][["incident_id"]]
        rule = f"suppress everything from {BACKUP_SERVER}"
    else:
        current = incidents[incidents.users == "svc-backup"]
        past = pd.DataFrame(columns=["incident_id"])
        rule = "this incident is a false positive (nightly backup)"
    new = current[["incident_id"] + FEATURES].assign(is_attack=0)
    return pd.concat([new, past.assign(is_attack=0)], ignore_index=True).assign(reason=rule)


def run(opts) -> None:
    broad = getattr(opts, "broad", False)
    stage_header(8, "feedback", "The analyst's verdict becomes a training label and the classifier is retrained. "
                                + ("BROAD: suppress everything from the backup server." if broad else
                                   "The analyst marks the backup incident as a false positive."), "8.4 · 4.2 overreliance")
    path = OUT / "feedback_labels.csv"
    path.unlink(missing_ok=True)                        # start from the model before any feedback
    before, _ = score_incidents()
    incidents = read_out("incidents_enriched.csv", "enrich")
    fb = labels(incidents, broad)
    fb.to_csv(path, index=False)
    after, model = score_incidents()
    after.to_csv(out("scored.csv"), index=False)        # later stages use the retrained model
    threshold = POLICY["auto_close_below"]
    truth = set(pd.read_csv(DATA / "ground_truth.csv").query("is_attack == 1").entity)
    n_current = (~fb.incident_id.str.startswith("H-")).sum()
    headline((n_current, "incident(s) labelled benign"), (len(fb) - n_current, "past incidents relabelled"),
             (f"×{CONFIG['score']['analyst_label_weight']}", "weight per analyst label"))
    reveal(opts)

    table = Table(title=f"Re-scored after feedback (auto-close below {threshold})", title_justify="left")
    for col in ("incident", "accounts", "before", "after", "now", "answer key"):
        table.add_column(col)
    hidden = []
    for b, a in zip(before.itertuples(), after.itertuples()):
        real = bool(set(a.users.split(";")) & truth)
        dropped = b.p_attack >= threshold > a.p_attack
        if dropped and real:
            now, style = "REAL ATTACK HIDDEN", "attack"
            hidden.append(a.incident_id)
        elif dropped:
            now, style = "auto-closed (correct)", "auto"
        else:
            now, style = "unchanged" if abs(a.p_attack - b.p_attack) < 0.05 else "moved", "dim"
        table.add_row(a.incident_id, a.users, f"{b.p_attack:.2f}", Text(f"{a.p_attack:.2f}", style=style if dropped else ""),
                      Text(now, style=style), Text("ATTACK", style="attack") if real else Text("benign", style="dim"))
    console.print(table)
    if hidden:
        console.print(f"[attack]  {', '.join(hidden)}: the hijacked account's exfiltration went through {BACKUP_SERVER}, "
                      "so the broad rule taught the model that it is benign. It would now be closed automatically.[/]")
        console.print("[attack]  Feedback is training data: review it like code (scope, who approved it, what it suppresses).[/]")
    console.print("[dim]  Only the classifier learned from this feedback. The LLM (stage 6) did not change.[/]")
    with out("approvals.jsonl").open("a") as f:
        f.write(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(timespec="seconds"), incident_id="feedback",
                                action=fb.reason.iloc[0], labels=len(fb), decided_by=f"analyst:{getpass.getuser()}",
                                model=model.version, decision="retrained")) + "\n")
    if opts.verbose:
        console.print(fb.to_string(index=False))
