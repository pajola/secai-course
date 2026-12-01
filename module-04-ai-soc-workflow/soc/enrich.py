"""Stage 4 · enrich: add context from offline lookups (user directory, asset inventory, threat intel, ATT&CK).
The same lookups turn each incident into the features the classifier scores in stage 5."""
import pandas as pd
from rich.columns import Columns
from rich.panel import Panel
from rich.table import Table

from soc.common import DATA, console, headline, load_events, out, read_out, reveal, stage_header

INTERNAL = "northvale.example"
FEATURES = ["ueba_risk", "n_alerts", "n_techniques", "ti_hit", "new_asn", "known_vpn", "off_hours",
            "service_account", "backup_server", "max_criticality", "gb_out"]


def lookups() -> dict[str, pd.DataFrame]:
    return {name: pd.read_csv(DATA / f"{name}.csv") for name in ("directory", "assets", "threat_intel", "attack_techniques")}


def enrich_alert(a, lk) -> dict:
    """The context an analyst would otherwise look up by hand, one tab at a time."""
    user = lk["directory"].set_index("user").reindex([a.user]).iloc[0]
    assets = lk["assets"].set_index("host")
    intel = lk["threat_intel"].set_index("indicator")
    techniques = lk["attack_techniques"].set_index("technique_id")
    hosts = [h for h in str(a.host).split(";") if h in assets.index]
    indicators = [i for i in str(a.dest).split(";") + str(a.detail).split() if i in intel.index]
    return {
        "user role": f"{user.title}, {user.group} (manager {user.manager})",
        "asset": "; ".join(f"{h}: {assets.type[h]}, criticality {assets.criticality[h]}/4" for h in hosts) or "workstation",
        "threat intel": "; ".join(f"{i}: {intel.verdict[i].upper()} ({intel.note[i]})" for i in dict.fromkeys(indicators)) or "no match",
        "ATT&CK": (f"{a.technique} {techniques.name[a.technique]} [{techniques.tactic[a.technique]}]"
                   if isinstance(a.technique, str) and a.technique in techniques.index else "— (behaviour, no technique)"),
    }


def incident_features(inc, alerts: pd.DataFrame, ueba: pd.DataFrame, events: pd.DataFrame, lk) -> dict:
    a = alerts[alerts.incident_id == inc.incident_id]
    users = inc.users.split(";")
    hosts = [h for h in str(inc.hosts).split(";") if h and h != "nan"]
    ev = events[events.event_id.isin(inc.event_ids.split(";"))]
    intel = lk["threat_intel"]
    vpn_asns = set(intel[(intel.type == "asn") & (intel.verdict == "benign")].indicator)
    external = ev[(ev.source == "proxy") & ~ev.dest_domain.fillna("").str.endswith(INTERNAL)]
    risk = ueba.set_index("user").reindex(users)
    service = lk["directory"].set_index("user").group.reindex(users) == "Service accounts"
    crit = lk["assets"].set_index("host").criticality.reindex(hosts).dropna()
    return dict(
        incident_id=inc.incident_id,
        ueba_risk=float(risk.risk.max()),
        n_alerts=len(a),
        n_techniques=a.technique.dropna().nunique(),
        ti_hit=int("R4" in set(a.rule)),
        new_asn=int((risk.z_self_new_asn > 0).any()),
        known_vpn=int(ev.asn.isin(vpn_asns).any()),
        off_hours=int(any(t.hour < 6 or t.hour >= 22 for t in pd.to_datetime(a.ts))),
        service_account=int(service.any()),
        backup_server=int("nv-bkp-01" in hosts),
        max_criticality=int(crit.max()) if len(crit) else 1,
        gb_out=round(external.bytes_out.sum() / 1e9, 2),
    )


def run(opts) -> None:
    stage_header(4, "enrich", "Add context from offline lookups: who the user is, what the host is, "
                               "what threat intel says, which ATT&CK technique.", "8.3")
    lk = lookups()
    alerts = read_out("alerts.csv", "correlate")
    incidents = read_out("incidents.csv", "correlate")
    ueba = read_out("ueba.csv", "ueba")
    events = load_events()
    context = pd.DataFrame([dict(alert_id=a.alert_id, **enrich_alert(a, lk)) for a in alerts.itertuples()])
    alerts.merge(context, on="alert_id").to_csv(out("alerts_enriched.csv"), index=False)
    feats = pd.DataFrame([incident_features(i, alerts, ueba, events, lk) for i in incidents.itertuples()])
    incidents.merge(feats, on="incident_id").to_csv(out("incidents_enriched.csv"), index=False)
    filled = (context != "no match").sum().sum() - len(context)
    headline((len(alerts), "alerts"), (filled, "context fields added"), (len(lk), "offline sources"))
    reveal(opts)

    # one alert, before and after: the exfiltration from the backup server
    pick = alerts[(alerts.rule == "R5") & alerts.dest.fillna("").str.contains("files-drop")].iloc[0]
    before = Table.grid(padding=(0, 1))
    for k in ("alert_id", "ts", "rule", "user", "host", "dest", "detail"):
        before.add_row(f"[dim]{k}[/]", str(pick[k]))
    after = Table.grid(padding=(0, 1))
    for k in ("ts", "user", "host", "dest"):
        after.add_row(f"[dim]{k}[/]", str(pick[k]))
    for k, v in enrich_alert(pick, lk).items():
        style = "attack" if "MALICIOUS" in v or "criticality 4" in v else ""
        after.add_row(f"[bold]{k}[/]", f"[{style}]{v}[/]" if style else v)
    console.print(Columns([Panel(before, title="before: raw alert", width=48),
                           Panel(after, title="after: enriched", width=96)]))
    reveal(opts)

    table = Table(title="Incident features for the classifier (stage 5)", title_justify="left")
    for col in ["incident"] + FEATURES:
        table.add_column(col.replace("_", " "), justify="right")
    for x in feats.itertuples():
        table.add_row(x.incident_id, *(f"{getattr(x, f):g}" for f in FEATURES))
    console.print(table)
