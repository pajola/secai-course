"""Stage 3 · correlate: merge duplicate alerts, then group what belongs together into incidents.

Deduplication: the same rule for the same account within `dedup_minutes` is one alert (with a count).
Correlation: alerts that share an account or a host, less than `window_hours` apart, are one incident."""
import pandas as pd
from rich.table import Table

from soc.common import CONFIG, SEVERITY_STYLE, console, headline, out, read_out, reveal, stage_header

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def deduplicate(alerts: pd.DataFrame) -> pd.DataFrame:
    window = pd.Timedelta(minutes=CONFIG["correlate"]["dedup_minutes"])
    merged = []
    for _, group in alerts.sort_values("ts").groupby(["rule", "user"], sort=False):
        start, bucket = None, []
        for row in group.itertuples():
            if start is not None and row.ts - start > window:
                merged.append(bucket)
                bucket = []
            if not bucket:
                start = row.ts
            bucket.append(row)
        merged.append(bucket)
    rows = []
    for bucket in merged:
        first = bucket[0]
        rows.append(dict(
            ts=first.ts, last_ts=bucket[-1].ts, rule=first.rule, name=first.name, technique=first.technique,
            severity=first.severity, user=first.user,
            host=";".join(sorted({b.host for b in bucket if isinstance(b.host, str) and b.host})),
            dest=";".join(sorted({b.dest for b in bucket if isinstance(b.dest, str) and b.dest})),
            detail=first.detail if len(bucket) == 1 else f"{first.detail} (×{len(bucket)})",
            count=len(bucket), raw_ids=";".join(b.alert_id for b in bucket),
            event_ids=";".join(dict.fromkeys(e for b in bucket for e in b.event_ids.split(";")))))
    return pd.DataFrame(rows).sort_values("ts").reset_index(drop=True)


def group_incidents(alerts: pd.DataFrame) -> pd.Series:
    """Union-find: link two alerts if they share an account or a host and are close enough in time."""
    window = pd.Timedelta(hours=CONFIG["correlate"]["window_hours"])
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    entities = [({a.user} | set(filter(None, str(a.host).split(";")))) - {"", "nan"} for a in alerts.itertuples()]
    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            near = abs(alerts.ts[j] - alerts.ts[i]) <= window
            if near and entities[i] & entities[j]:
                parent[find(i)] = find(j)
    roots = [find(i) for i in range(len(alerts))]
    order = {r: n for n, r in enumerate(dict.fromkeys(roots), 1)}       # number incidents by first alert time
    return pd.Series([f"INC-{order[r]:03d}" for r in roots], index=alerts.index)


def incidents_table(alerts: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for inc, a in alerts.groupby("incident_id"):
        rows.append(dict(
            incident_id=inc, start=a.ts.min(), end=a.last_ts.max(), alerts=len(a), raw_alerts=int(a["count"].sum()),
            severity=max(a.severity, key=SEVERITY_RANK.get),
            users=";".join(sorted(set(a.user))), hosts=";".join(sorted({h for hs in a.host for h in str(hs).split(";") if h and h != "nan"})),
            rules=";".join(sorted(set(a.rule))), techniques=";".join(sorted({t for t in a.technique if isinstance(t, str) and t})),
            event_ids=";".join(dict.fromkeys(e for ids in a.event_ids for e in ids.split(";")))))
    return pd.DataFrame(rows)


def run(opts) -> None:
    stage_header(3, "correlate", "Merge duplicate alerts, then group alerts that share an account or a host into incidents.", "8.3")
    raw = pd.concat([read_out("alerts_raw.csv", "detect"), read_out("alerts_ueba.csv", "ueba")], ignore_index=True)
    raw["ts"] = pd.to_datetime(raw.ts)
    alerts = deduplicate(raw)
    alerts.insert(0, "incident_id", group_incidents(alerts))
    alerts.insert(1, "alert_id", [f"A-{i:03d}" for i in range(1, len(alerts) + 1)])
    incidents = incidents_table(alerts)
    alerts.to_csv(out("alerts.csv"), index=False)
    incidents.to_csv(out("incidents.csv"), index=False)
    headline((len(raw), "alerts"), (len(alerts), "after dedup"), (len(incidents), "incidents"))
    reveal(opts)

    table = Table(title="Incidents", title_justify="left")
    for col in ("incident", "time", "accounts", "hosts", "alerts (raw)", "rules", "severity"):
        table.add_column(col)
    for x in incidents.itertuples():
        table.add_row(x.incident_id, f"{x.start:%H:%M}–{x.end:%H:%M}", x.users.replace(";", ", "),
                      x.hosts.replace(";", ", ") or "—", f"{x.alerts} ({x.raw_alerts})", x.rules.replace(";", " "),
                      f"[{SEVERITY_STYLE[x.severity]}]{x.severity}[/]")
    console.print(table)
    if opts.verbose:
        console.print(alerts[["incident_id", "alert_id", "ts", "rule", "user", "host", "count", "detail"]].to_string(index=False))
