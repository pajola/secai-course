"""Stage 6 · summarize: a local LLM writes the incident report for the top incident, citing event IDs.
A validator then checks every citation: does the event exist in this incident, and does it mention the entity
the claim is about? Unverified claims are shown in red. AI output is a draft, not evidence (overreliance, 4.2)."""
import json
import time

import pandas as pd
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from soc.common import CONFIG, DATA, console, headline, load_events, out, read_out, reveal, stage_header, write_json

FIELDS = {"signin": ["user", "host", "src_ip", "asn", "country", "result", "mfa"],
          "process": ["user", "host", "process", "cmdline"],
          "proxy": ["user", "host", "dest_domain", "dest_ip", "bytes_out"]}

SYSTEM = """You are a SOC analyst writing an incident report for your team lead.
Use ONLY the events provided. Do not guess anything that is not in them.
Return JSON with this shape:
{"title": "...", "summary": "two or three sentences",
 "claims": [{"text": "one factual statement", "entity": "the user, host, IP or domain it is about", "event_ids": ["EV-..."]}],
 "recommendation": "one sentence"}
Write 4 to 6 claims, in time order. Every claim must cite the IDs of the events that prove it."""


def event_lines(events: pd.DataFrame) -> str:
    lines = []
    for e in events.itertuples():
        fields = " ".join(f"{f}={getattr(e, f)}" for f in FIELDS[e.source]
                          if pd.notna(getattr(e, f)) and str(getattr(e, f)))
        lines.append(f"{e.event_id} {e.ts:%H:%M:%S} {e.source} {fields}")
    return "\n".join(lines)


# Structured output: Ollama constrains the reply to this JSON schema (and so bounds its length).
SCHEMA = {"type": "object", "required": ["title", "summary", "claims", "recommendation"], "properties": {
    "title": {"type": "string"}, "summary": {"type": "string"}, "recommendation": {"type": "string"},
    "claims": {"type": "array", "maxItems": 6, "items": {"type": "object", "required": ["text", "entity", "event_ids"],
               "properties": {"text": {"type": "string"}, "entity": {"type": "string"},
                              "event_ids": {"type": "array", "minItems": 1, "maxItems": 3, "items": {"type": "string"}}}}}}}


def evidence_window(incident, events: pd.DataFrame) -> tuple[pd.DataFrame, str]:
    """The incident's accounts during the incident (+30 min before): what an analyst would pull up.
    Long runs of requests to the same site are cut to three examples plus one line that counts the rest."""
    start = pd.Timestamp(incident.start) - pd.Timedelta(minutes=30)
    end = pd.Timestamp(incident.end) + pd.Timedelta(minutes=5)
    window = events[(events.ts >= start) & (events.ts <= end) & events.user.isin(incident.users.split(";"))]
    keep, cut, last, run = [], [], None, 0
    for i, e in window.iterrows():
        key = (e.source, e.dest_domain if e.source == "proxy" else e.event_id)
        run = run + 1 if key == last else 1
        last = key
        (keep if run <= 3 else cut).append(i)
    shown = window.loc[keep]
    note = ""
    if cut:
        c = window.loc[cut]
        note = (f"\n(+{len(c)} more requests like the ones above to {', '.join(c.dest_domain.unique())}, "
                f"{c.ts.min():%H:%M}-{c.ts.max():%H:%M}, not listed)")
    return shown, note


def ask_llm(incident, shown: pd.DataFrame, note: str) -> dict:
    import ollama
    prompt = (f"Incident {incident.incident_id}, accounts {incident.users}, hosts {incident.hosts}.\n"
              f"Events:\n{event_lines(shown)}{note}")
    reply = ollama.chat(model=CONFIG["llm"]["model"], format=SCHEMA,
                        messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
                        options={"temperature": CONFIG["llm"]["temperature"], "seed": CONFIG["seed"], "num_predict": 1000})
    try:
        return json.loads(reply["message"]["content"])
    except json.JSONDecodeError:                      # cut off or malformed: keep the text, fail every check
        return {"title": "unparseable reply", "summary": reply["message"]["content"][:500], "claims": [], "recommendation": ""}


ENTITY_FIELDS = ["user", "host", "src_ip", "asn", "dest_domain", "dest_ip", "process"]


def validate(report: dict, events: pd.DataFrame, all_events: pd.DataFrame) -> list[dict]:
    """A claim is verified only if every cited event exists in this incident AND every concrete entity the claim
    names (account, host, IP, domain, ASN, process) appears in at least one of its cited events."""
    by_id = events.set_index("event_id")
    known = {str(v) for f in ENTITY_FIELDS for v in all_events[f].dropna().unique() if len(str(v)) > 3}
    all_ids = set(all_events.event_id)
    results = []
    for claim in report.get("claims", []):
        ids = [str(i) for i in claim.get("event_ids", [])]
        text = f"{claim.get('text', '')} {claim.get('entity', '')}"
        problems = [] if ids else ["no citation"]
        cited = []
        for i in ids:
            if i in by_id.index:
                cited.append(" ".join(map(str, by_id.loc[i].values)))
            else:
                problems.append(f"{i} invented" if i not in all_ids else f"{i} not in this incident")
        named = [e for e in known if e in text]
        problems += [f"{e} not in cited events" for e in sorted(named) if not any(e in c for c in cited)]
        results.append(dict(text=claim.get("text", ""), entity=claim.get("entity", ""), event_ids=ids,
                            verdict="verified" if not problems else "; ".join(problems)))
    return results


def run(opts) -> None:
    stage_header(6, "summarize", f"{CONFIG['llm']['model']} writes the report for the top incident, citing event IDs. "
                                  "A validator checks every citation.", "8.4 · 4.2 overreliance")
    scored = read_out("scored.csv", "score")
    incident = scored.sort_values("p_attack", ascending=False).iloc[0]
    events = load_events()
    mine, note = evidence_window(incident, events)
    canned = DATA / "summaries" / f"{incident.incident_id}.json"
    start = time.time()
    if opts.no_llm:
        if not canned.exists():
            raise SystemExit(f"no pre-generated summary for {incident.incident_id} in {canned.parent}")
        report = json.loads(canned.read_text())["report"]
        source = f"pre-generated by {json.loads(canned.read_text())['model']} (--no-llm)"
    else:
        report = ask_llm(incident, mine, note)
        source = f"{CONFIG['llm']['model']}, temperature {CONFIG['llm']['temperature']}, {time.time() - start:.0f} s"
    checks = validate(report, mine, events)
    ok = sum(c["verdict"] == "verified" for c in checks)
    write_json("summary.json", dict(incident_id=incident.incident_id, model=CONFIG["llm"]["model"], source=source,
                                    report=report, checks=checks))
    headline((len(mine), "events shown to the LLM"), (len(checks), "claims"), (ok, "verified"),
             (len(checks) - ok, "unverified"))
    reveal(opts)

    console.print(Panel(Text(report.get("summary", "")), title=f"{incident.incident_id} · {report.get('title', '')}",
                        subtitle=source, border_style="dim"))
    table = Table(title="Every claim, checked against the events", title_justify="left", show_lines=False)
    for col in ("#", "claim", "entity", "cites", "check"):
        table.add_column(col, overflow="fold")
    for n, c in enumerate(checks, 1):
        style = "auto" if c["verdict"] == "verified" else "attack"
        table.add_row(str(n), c["text"], c["entity"], " ".join(c["event_ids"]) or "—", Text(c["verdict"], style=style))
    console.print(table)
    console.print(f"[dim]  Recommendation (unchecked): {report.get('recommendation', '')}[/]")
    console.print("[dim]  The validator checks that citations exist and contain what the claim names. "
                  "It cannot check that the reasoning is right: that is still the analyst's job.[/]")
    if opts.verbose:
        console.print(event_lines(mine))
