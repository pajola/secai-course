"""Stage 9 · close: one markdown ticket per incident, and an audit trail of every decision:
who or what decided, when, under which policy tier, with which model version."""
import json

import pandas as pd
from rich.table import Table
from rich.text import Text

from soc.common import CONFIG, DATA, OUT, console, headline, out, read_out, reveal, stage_header
from soc.respond import TIER_STYLE


def ticket(inc, decision, alerts: pd.DataFrame, model: dict, summary: dict | None, feedback: pd.DataFrame | None) -> str:
    techniques = pd.read_csv(DATA / "attack_techniques.csv").set_index("technique_id")
    lines = [
        f"# {inc.incident_id}: {inc.users.replace(';', ', ')}",
        "",
        f"- **Status:** {decision.status} ({decision.tier})",
        f"- **Action:** {decision.action} (impact: {decision.impact})",
        f"- **Confidence:** P(attack) = {decision.p_attack:.2f}, model `{model['version']}`",
        f"- **Window:** {inc.start} to {inc.end}",
        f"- **Accounts / hosts:** {inc.users.replace(';', ', ')} / {str(inc.hosts).replace(';', ', ') if pd.notna(inc.hosts) else '—'}",
        f"- **Severity:** {inc.severity}",
        "",
        "## ATT&CK",
    ]
    tids = [t for t in str(inc.techniques).split(";") if t in techniques.index]
    lines += [f"- {t} {techniques.name[t]} ({techniques.tactic[t]})" for t in tids] or ["- none (behaviour anomaly only)"]
    lines += ["", "## Alerts", "| alert | rule | count | detail |", "|---|---|---|---|"]
    for a in alerts[alerts.incident_id == inc.incident_id].itertuples():
        lines.append(f"| {a.alert_id} | {a.rule} | {a.count} | {a.detail} |")
    if summary and summary["incident_id"] == inc.incident_id:
        ok = sum(c["verdict"] == "verified" for c in summary["checks"])
        lines += ["", f"## Draft report ({summary['model']}, {ok}/{len(summary['checks'])} claims verified)",
                  "", summary["report"].get("summary", ""), ""]
        lines += [f"- {'✔' if c['verdict'] == 'verified' else '✘'} {c['text']} ({', '.join(c['event_ids'])})"
                  + ("" if c["verdict"] == "verified" else f" — **{c['verdict']}**") for c in summary["checks"]]
    if feedback is not None and inc.incident_id in set(feedback.incident_id):
        lines += ["", f"## Analyst feedback", f"Labelled benign: {feedback.reason.iloc[0]}."]
    return "\n".join(lines) + "\n"


def run(opts) -> None:
    stage_header(9, "close", "Write one ticket per incident and an audit trail: who or what decided, when, "
                             "under which policy tier, with which model.", "8.5")
    incidents = read_out("incidents.csv", "correlate")
    decisions = read_out("decisions.csv", "respond").set_index("incident_id")
    alerts = read_out("alerts.csv", "correlate")
    model = read_out("model.json", "score")
    summary = json.loads((OUT / "summary.json").read_text()) if (OUT / "summary.json").exists() else None
    feedback = pd.read_csv(OUT / "feedback_labels.csv") if (OUT / "feedback_labels.csv").exists() else None
    tickets = OUT / "tickets"
    tickets.mkdir(parents=True, exist_ok=True)
    for inc in incidents.itertuples():
        (tickets / f"{inc.incident_id}.md").write_text(ticket(inc, decisions.loc[inc.incident_id], alerts, model, summary, feedback))

    approvals = [json.loads(l) for l in (OUT / "approvals.jsonl").read_text().splitlines()] if (OUT / "approvals.jsonl").exists() else []
    trail = [dict(e, llm=CONFIG["llm"]["model"]) for e in approvals]
    with out("audit_trail.jsonl").open("w") as f:
        f.writelines(json.dumps(e) + "\n" for e in trail)
    humans = sum(e.get("decided_by", "").startswith("analyst") for e in trail)
    headline((len(incidents), "tickets"), (len(trail), "audit entries"), (humans, "human decisions"))
    reveal(opts)

    table = Table(title="Closed out", title_justify="left")
    for col in ("incident", "accounts", "tier", "status", "decided by", "ticket"):
        table.add_column(col)
    last = {e["incident_id"]: e for e in trail}
    for inc in incidents.itertuples():
        d = decisions.loc[inc.incident_id]
        table.add_row(inc.incident_id, inc.users, Text(d.tier, style=TIER_STYLE[d.tier]), d.status,
                      last.get(inc.incident_id, {}).get("decided_by", "—"), f"out/tickets/{inc.incident_id}.md")
    console.print(table)
    console.print("[dim]  Audit trail: out/audit_trail.jsonl (time, incident, action, tier, P(attack), threshold, "
                  "model version, LLM, who decided).[/]")
