"""Stage 1 · detect: five pattern-matching rules over the shift day's events, each mapped to MITRE ATT&CK.
Rules fire once per matching event, so one burst of activity produces many raw alerts (stage 3 merges them)."""
import base64
import math

import pandas as pd
from rich.table import Table

from soc.common import DATA, SEVERITY_STYLE, console, headline, load_events, out, reveal, stage_header
from soc.generate import SHIFT_DAY
from soc.logs import LEGEND, log_table

# rule id: (name, ATT&CK technique id, severity) — the technique names are in data/attack_techniques.csv
RULES = {
    "R1": ("Brute force: 5+ failed sign-ins in 10 min", "T1110.001", "medium"),
    "R2": ("Impossible travel between two sign-ins", "T1078", "medium"),
    "R3": ("Encoded PowerShell command line", "T1059.001", "high"),
    "R4": ("Known-bad indicator (threat intel)", "T1071.001", "high"),
    "R5": ("Large outbound transfer (500 MB+)", "T1567", "high"),
}
CITY = {"IT": (45.41, 11.88), "DE": (50.11, 8.68), "NL": (52.37, 4.90)}   # Padova, Frankfurt, Amsterdam
INTERNAL = "northvale.example"


def km(a: str, b: str) -> float:
    (la1, lo1), (la2, lo2) = (map(math.radians, CITY[c]) for c in (a, b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def alert(rule: str, row, detail: str, event_ids: list[str], dest: str = "") -> dict:
    name, technique, severity = RULES[rule]
    return dict(ts=row.ts, rule=rule, name=name, technique=technique, severity=severity, user=row.user,
                host=row.host, src_ip=getattr(row, "src_ip", "") or "", dest=dest, detail=detail,
                event_ids=";".join(event_ids))


def detect(events: pd.DataFrame, intel: pd.DataFrame) -> pd.DataFrame:
    day = events[events.ts.dt.normalize() == SHIFT_DAY]
    signins, procs, web = (day[day.source == s] for s in ("signin", "process", "proxy"))
    bad = set(intel[intel.verdict.isin(["malicious", "suspicious"])].indicator)
    alerts = []

    failed = signins[signins.result == "failure"]                        # R1 brute force
    for _, row in failed.iterrows():
        window = failed[(failed.user == row.user) & (failed.ts > row.ts - pd.Timedelta(minutes=10)) & (failed.ts <= row.ts)]
        if len(window) >= 5:
            alerts.append(alert("R1", row, f"{len(window)} failures in 10 min from {row.src_ip}", list(window.event_id)))

    for user, rows in signins[signins.result == "success"].groupby("user"):   # R2 impossible travel
        rows = rows.sort_values("ts")
        for prev, cur in zip(rows.itertuples(), rows.iloc[1:].itertuples()):
            if prev.country != cur.country:
                hours = max((cur.ts - prev.ts).total_seconds() / 3600, 1 / 60)
                speed = km(prev.country, cur.country) / hours
                if speed > 900:
                    alerts.append(alert("R2", cur, f"{prev.country}→{cur.country} at {speed:,.0f} km/h ({cur.asn})",
                                        [prev.event_id, cur.event_id]))

    enc = procs[procs.cmdline.str.contains(r"-enc(?:odedcommand)?\s", case=False, regex=True)]   # R3
    for _, row in enc.iterrows():
        alerts.append(alert("R3", row, row.cmdline[:60] + "…", [row.event_id]))

    for _, row in signins[signins.src_ip.isin(bad)].iterrows():                                 # R4 threat intel
        alerts.append(alert("R4", row, f"sign-in from listed IP {row.src_ip}", [row.event_id]))
    for _, row in web[web.dest_domain.isin(bad) | web.dest_ip.isin(bad)].iterrows():
        alerts.append(alert("R4", row, f"connection to listed {row.dest_domain}", [row.event_id], row.dest_domain))

    big = web[(web.bytes_out >= 500e6) & ~web.dest_domain.str.endswith(INTERNAL)]               # R5 large transfer
    for _, row in big.iterrows():
        alerts.append(alert("R5", row, f"{row.bytes_out / 1e9:.1f} GB to {row.dest_domain}", [row.event_id], row.dest_domain))

    df = pd.DataFrame(alerts).sort_values("ts").reset_index(drop=True)
    df.insert(0, "alert_id", [f"AL-{i:03d}" for i in range(1, len(df) + 1)])
    return df


def what_the_soc_sees(events: pd.DataFrame) -> None:
    """Three real lines from each log source, so everything after this is grounded in raw data."""
    day = events[events.ts.dt.normalize() == SHIFT_DAY]
    console.print("[bold]What the SOC sees[/]: three log sources, one line per event. A few lines from this morning:")
    for source in ("signin", "process", "proxy"):
        rows = day[(day.source == source) & ~day.user.str.startswith("svc-")]
        sample = rows.iloc[[len(rows) // 8, len(rows) // 4, len(rows) // 3]]
        console.print(log_table(sample, title=f"{source}: {LEGEND[source]}"))


def mechanics(alerts: pd.DataFrame, events: pd.DataFrame) -> None:
    """Two rules worked out by hand: what a rule really checks."""
    by_id = events.set_index("event_id")
    travel = alerts[(alerts.rule == "R2") & (alerts.user == "m.rossi")].iloc[0]
    a, b = (by_id.loc[i] for i in travel.event_ids.split(";"))
    minutes = (b.ts - a.ts).total_seconds() / 60
    dist = km(a.country, b.country)
    console.print(f"[bold]R2 by hand[/] (m.rossi): {a.ts:%H:%M} from {a.country} ({a.asn}), {b.ts:%H:%M} from {b.country} ({b.asn}) "
                  f"→ {dist:,.0f} km in {minutes:.0f} min = [num]{dist / (minutes / 60):,.0f} km/h[/] > 900 → alert. "
                  "[dim]The rule knows distances and clocks, not that AS64505 is the company VPN.[/]")
    enc = alerts[alerts.rule == "R3"].iloc[0]
    cmd = by_id.loc[enc.event_ids.split(";")[0]].cmdline
    decoded = base64.b64decode(cmd.split()[-1]).decode("utf-16-le")
    console.print(f"[bold]R3 by hand[/] (g.bruno): the rule matches '-EncodedCommand'. Decoded (base64, UTF-16): "
                  f"[num]{decoded}[/]. [dim]The rule can't tell a maintenance script from malware; an analyst can.[/]")


def run(opts) -> None:
    from soc import scorecard
    stage_header(1, "detect", "Five pattern-matching rules scan the shift day; every hit is a raw alert, mapped to ATT&CK.", "8.1")
    events = load_events()
    intel = pd.read_csv(DATA / "threat_intel.csv")
    alerts = detect(events, intel)
    alerts.to_csv(out("alerts_raw.csv"), index=False)
    n_day = (events.ts.dt.normalize() == SHIFT_DAY).sum()
    what_the_soc_sees(events)
    reveal(opts)
    headline((n_day, "events on the shift day"), (len(alerts), "raw alerts"))

    names = pd.read_csv(DATA / "attack_techniques.csv").set_index("technique_id").name
    table = Table(title="Raw alerts by rule", title_justify="left")
    for col in ("rule", "what it looks for", "ATT&CK", "severity", "alerts", "accounts"):
        table.add_column(col, justify="right" if col == "alerts" else "left")
    for rule, (name, tech, sev) in RULES.items():
        hits = alerts[alerts.rule == rule]
        table.add_row(rule, name, f"{tech} {names[tech]}", f"[{SEVERITY_STYLE[sev]}]{sev}[/]", str(len(hits)),
                      ", ".join(sorted(hits.user.unique())))
    console.print(table)
    if opts.verbose:
        console.print(alerts[["alert_id", "ts", "rule", "user", "host", "detail"]].to_string(index=False))
    console.print("[dim]  Rules fire on every matching event: the same burst shows up many times. Stage 3 merges them.[/]")
    reveal(opts)
    mechanics(alerts, events)
    reveal(opts)
    scorecard.show("rules", "Detection scorecard: rules only")
