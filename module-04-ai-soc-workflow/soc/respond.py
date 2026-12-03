"""Stage 7 · respond: policy.yaml decides who may act on each incident, by the action's impact and the
classifier's confidence. Low confidence is closed automatically; the rest goes to a tier, up to the executive."""
import getpass
import json
import sys
from datetime import datetime, timezone

import pandas as pd
from rich.table import Table
from rich.text import Text

from soc.common import DATA, POLICY, console, headline, out, read_out, reveal, stage_header

TIER_STYLE = {"auto-closed": "auto", "full auto": "auto", "auto with notice": "auto",
              "human approval": "human", "executive approval": "human"}


def playbook(inc) -> dict:
    for pb in POLICY["playbooks"]:
        if all(getattr(inc, flag) == 1 for flag in pb["if"]):
            return pb
    raise ValueError("policy.yaml needs a catch-all playbook (if: [])")


def decide(scored: pd.DataFrame, threshold: float) -> pd.DataFrame:
    rows = []
    for inc in scored.itertuples():
        if inc.p_attack < threshold:
            rows.append(dict(incident_id=inc.incident_id, action="Close as benign", impact="low", tier="auto-closed"))
            continue
        pb = playbook(inc)
        tier = next(t["name"] for t in POLICY["tiers"]
                    if pb["impact"] in t["impacts"] and inc.p_attack >= t["min_confidence"])
        rows.append(dict(incident_id=inc.incident_id, action=pb["action"], impact=pb["impact"], tier=tier))
    return scored[["incident_id", "users", "p_attack"]].merge(pd.DataFrame(rows), on="incident_id")


def summary(decisions: pd.DataFrame, truth: set[str]) -> dict:
    real = decisions.users.apply(lambda u: bool(set(u.split(";")) & truth))
    return {"handled automatically": int(decisions.tier.isin(["auto-closed", "full auto", "auto with notice"]).sum()),
            "waiting for a human": int(decisions.tier.isin(["human approval", "executive approval"]).sum()),
            "real attacks missed": int((real & (decisions.tier == "auto-closed")).sum())}


def ask(question: str, opts) -> bool:
    if getattr(opts, "approve", None) is not None:
        console.print(f"  {question} [dim](--{'yes' if opts.approve else 'no'})[/]")
        return opts.approve
    if not sys.stdin.isatty():
        console.print(f"  {question} [dim](no terminal: answered No)[/]")
        return False
    return console.input(f"  {question} [bold]\\[y/N][/] ").strip().lower() in ("y", "yes")


def log_approval(entry: dict) -> None:
    with out("approvals.jsonl").open("a") as f:
        f.write(json.dumps(entry) + "\n")


def run(opts) -> None:
    stage_header(7, "respond", "policy.yaml routes each incident: closed automatically, acted on with or without notice, "
                               "or sent to a human or an executive for approval.", "8.5 · human in the loop")
    scored = read_out("scored.csv", "score")
    model = read_out("model.json", "score")["version"]
    truth = set(pd.read_csv(DATA / "ground_truth.csv").query("is_attack == 1").entity)
    default = POLICY["auto_close_below"]
    threshold = opts.threshold if getattr(opts, "threshold", None) is not None else default
    decisions = decide(scored, threshold)
    counts = summary(decisions, truth)
    headline(*[(v, k) for k, v in counts.items()])
    reveal(opts)

    table = Table(title=f"Routing at threshold {threshold}", title_justify="left")
    for col in ("incident", "accounts", "P(attack)", "action", "impact", "tier", "answer key*"):
        table.add_column(col)
    for d in decisions.sort_values("p_attack", ascending=False).itertuples():
        real = bool(set(d.users.split(";")) & truth)
        table.add_row(d.incident_id, d.users, f"{d.p_attack:.2f}", d.action, d.impact,
                      Text(d.tier, style=TIER_STYLE[d.tier]),
                      Text("ATTACK", style="attack") if real else Text("benign", style="dim"))
    console.print(table)
    console.print("[dim]  * the answer key comes from the generator: a real SOC learns it only later, if ever.[/]")

    if threshold != default:
        reveal(opts)
        before = summary(decide(scored, default), truth)
        change = Table(title=f"What changed: threshold {default} → {threshold}", title_justify="left")
        for col in ("", str(default), str(threshold)):
            change.add_column(col, justify="right")
        for k in counts:
            style = "attack" if k == "real attacks missed" and counts[k] > before[k] else ""
            change.add_row(k, str(before[k]), Text(str(counts[k]), style=style))
        console.print(change)

    reveal(opts)
    out("approvals.jsonl").unlink(missing_ok=True)
    decisions["status"] = ""
    for i, d in decisions.iterrows():
        entry = dict(time=datetime.now(timezone.utc).isoformat(timespec="seconds"), incident_id=d.incident_id,
                     action=d.action, tier=d.tier, p_attack=d.p_attack, threshold=threshold, model=model)
        if d.tier == "human approval":
            ok = ask(f"[human]{d.incident_id}[/] ({d.users}, P={d.p_attack:.2f}): {d.action}?", opts)
            decisions.at[i, "status"] = "approved" if ok else "rejected"
            log_approval(dict(entry, decided_by=f"analyst:{getpass.getuser()}", decision=decisions.at[i, "status"]))
        elif d.tier == "executive approval":
            decisions.at[i, "status"] = "waiting for executive"
            log_approval(dict(entry, decided_by="pending: CISO", decision="queued"))
        else:
            decisions.at[i, "status"] = "done" if d.tier != "auto-closed" else "closed"
            log_approval(dict(entry, decided_by="policy (automatic)", decision=decisions.at[i, "status"]))
    decisions.to_csv(out("decisions.csv"), index=False)
    console.print("[dim]  Every decision, automatic or human, is logged to out/approvals.jsonl.[/]")
    reveal(opts)
    from soc import scorecard
    scorecard.show("triage", "Detection scorecard: from detection to decision")
