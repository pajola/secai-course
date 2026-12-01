"""Stage 2 · ueba: user and entity behaviour analytics.

Three detectors look at each account's shift day:
  self    - robust z-score (median / MAD) against the account's own last 30 days
  peer    - the same, against everyone in the account's peer group (as the HR directory lists it)
  iforest - an Isolation Forest over every user-day, with no notion of who is who
They are combined into one 0-100 risk score, and every point of risk is traced back to a feature."""
import numpy as np
import pandas as pd
import plotext as plt
from rich.table import Table
from rich.text import Text
from sklearn.ensemble import IsolationForest

from soc.common import CONFIG, DATA, console, headline, load_events, out, reveal, risk_bar, stage_header

FEATURES = {  # name: (label on screen, MAD floor, two-sided?)
    "login_hour": ("first login hour", 0.25, True),
    "distinct_hosts": ("distinct hosts", 0.5, False),
    "distinct_resources": ("distinct resources", 1.0, False),
    "mb_out": ("MB sent outside", 5.0, False),
}
INTERNAL = "northvale.example"


def daily_features(events: pd.DataFrame, directory: pd.DataFrame) -> pd.DataFrame:
    """One row per account per day: the four numeric features plus two 'new ASN' flags."""
    events = events.assign(day=events.ts.dt.normalize())
    ok = events[(events.source == "signin") & (events.result == "success")]
    web = events[events.source == "proxy"]
    external = web[~web.dest_domain.str.endswith(INTERNAL)]
    feats = pd.DataFrame({
        "login_hour": ok.groupby(["user", "day"]).ts.min().pipe(lambda s: s.dt.hour + s.dt.minute / 60),
        "distinct_hosts": ok.groupby(["user", "day"]).host.nunique(),
        "distinct_resources": web.groupby(["user", "day"]).url.nunique(),
        "mb_out": external.groupby(["user", "day"]).bytes_out.sum() / 1e6,
    }).fillna(0).reset_index()

    # new ASN: never seen before for this account (self), or for anyone in its peer group (peer)
    group = directory.set_index("user").group
    seen_self, seen_peer, new_self, new_peer = {}, {}, {}, {}
    for (user, day), asns in ok.groupby(["user", "day"]).asn.agg(set).sort_index(level=1).items():
        g = group.get(user, "?")
        new_self[user, day] = int(bool(asns - seen_self.get(user, set())))
        new_peer[user, day] = int(bool(asns - seen_peer.get(g, set())))
        seen_self.setdefault(user, set()).update(asns)
        seen_peer.setdefault(g, set()).update(asns)
    key = list(zip(feats.user, feats.day))
    feats["new_asn_self"] = [new_self.get(k, 0) for k in key]
    feats["new_asn_peer"] = [new_peer.get(k, 0) for k in key]
    feats["group"] = feats.user.map(group)
    return feats


def robust_z(x: float, baseline: pd.Series, floor: float, two_sided: bool) -> float:
    med = baseline.median()
    spread = max(1.4826 * (baseline - med).abs().median(), floor)
    z = (x - med) / spread
    return abs(z) if two_sided else max(z, 0.0)


def score(feats: pd.DataFrame, shift_day: pd.Timestamp) -> pd.DataFrame:
    cfg = CONFIG["ueba"]
    history = feats[feats.day < shift_day]
    today = feats[feats.day == shift_day].set_index("user")

    # Isolation Forest over every user-day (history and shift day), unsupervised
    X = np.column_stack([feats.login_hour, np.log1p(feats.distinct_hosts), np.log1p(feats.distinct_resources),
                         np.log1p(feats.mb_out), feats.new_asn_self])
    forest = IsolationForest(n_estimators=300, random_state=CONFIG["seed"]).fit(X)
    raw = -forest.score_samples(X)
    feats = feats.assign(iforest=(raw - raw.min()) / (raw.max() - raw.min()))
    if_today = feats[feats.day == shift_day].set_index("user").iforest

    rows = []
    for user, x in today.iterrows():
        own = history[history.user == user]
        peers = history[(history.group == x.group) & (history.user != user)]
        z_self, z_peer = {}, {}
        for f, (_, floor, two) in FEATURES.items():
            z_self[f] = robust_z(x[f], own[f], floor, two)
            z_peer[f] = robust_z(x[f], peers[f], floor, two)
        z_self["new_asn"] = cfg["z_cap"] * x.new_asn_self
        z_peer["new_asn"] = cfg["z_cap"] * x.new_asn_peer
        if x.group == "Service accounts":       # each service account does its own job: it has no peers
            z_peer = dict.fromkeys(z_peer, 0.0)
        top_self, top_peer = max(z_self, key=z_self.get), max(z_peer, key=z_peer.get)
        s_self = min(z_self[top_self] / cfg["z_cap"], 1)
        s_peer = min(z_peer[top_peer] / cfg["z_cap"], 1)
        s_if = if_today[user]
        w = cfg["weights"]
        contributors = sorted([(w["self"] * s_self, f"{label(top_self)} vs own baseline"),
                               (w["peer"] * s_peer, f"{label(top_peer)} vs peers"),
                               (w["iforest"] * s_if, "Isolation Forest")], reverse=True)
        rows.append(dict(
            user=user, group=x.group,
            self_z=round(z_self[top_self], 1), self_feature=top_self, self_flag=z_self[top_self] >= cfg["flag_z"],
            peer_z=round(z_peer[top_peer], 1), peer_feature=top_peer, peer_flag=z_peer[top_peer] >= cfg["flag_z"],
            iforest=round(s_if, 2), iforest_flag=s_if >= cfg["flag_if"],
            risk=round(w["self"] * s_self + w["peer"] * s_peer + w["iforest"] * s_if, 1),
            contributors="; ".join(f"{name} +{pts:.0f}" for pts, name in contributors if pts >= 1),
            **{f"z_self_{k}": round(v, 1) for k, v in z_self.items()},
            **{f"z_peer_{k}": round(v, 1) for k, v in z_peer.items()},
        ))
    return pd.DataFrame(rows).sort_values("risk", ascending=False).reset_index(drop=True)


def label(feature: str) -> str:
    return FEATURES[feature][0] if feature in FEATURES else "new ASN"


def evidence(events: pd.DataFrame, user: str, feature: str, day: pd.Timestamp, limit: int = 12) -> list[str]:
    """The shift-day events behind a feature, most telling first: what an analyst would open first."""
    mine = events[events.user == user]
    today = mine[mine.ts.dt.normalize() == day]
    if feature == "mb_out":
        rows = today[(today.source == "proxy") & ~today.dest_domain.fillna("").str.endswith(INTERNAL)]
        rows = rows.sort_values("bytes_out", ascending=False)
    elif feature == "distinct_resources":
        rows = today[today.source == "proxy"]
    elif feature == "new_asn":
        known = set(mine[(mine.ts.dt.normalize() < day) & (mine.source == "signin")].asn)
        rows = today[(today.source == "signin") & (today.result == "success") & ~today.asn.isin(known)]
    else:                                                   # hosts, login hour
        rows = today[(today.source == "signin") & (today.result == "success")]
    return list(rows.event_id[:limit])


def ueba_alerts(scores: pd.DataFrame, events: pd.DataFrame, day: pd.Timestamp) -> pd.DataFrame:
    by_id = events.set_index("event_id").ts
    rows = []
    for x in scores[scores.risk >= CONFIG["ueba"]["alert_risk"]].itertuples():
        top = x.peer_feature if x.peer_z >= x.self_z else x.self_feature
        ids = evidence(events, x.user, top, day)
        rows.append(dict(ts=by_id[ids[0]], rule="UEBA", name=f"Behaviour anomaly (risk {x.risk:.0f})", technique="",
                         severity="high" if x.risk >= 70 else "medium", user=x.user, host="", src_ip="", dest="",
                         detail=x.contributors, event_ids=";".join(ids)))
    df = pd.DataFrame(rows)
    df.insert(0, "alert_id", [f"UB-{i:03d}" for i in range(1, len(df) + 1)])
    return df


def mark(z: float, flagged: bool) -> Text:
    shown = "  99+" if z > 99 else f"{z:5.1f}"
    return Text(f"{shown} ●", style="attack") if flagged else Text(f"{shown} ·", style="dim")


def insider_chart(feats: pd.DataFrame, user: str) -> str:
    """The user's daily MB sent outside against the band of their peers (10th-90th percentile)."""
    group = feats[feats.user == user].group.iloc[0]
    days = sorted(feats.day.unique())
    peers = feats[(feats.group == group) & (feats.user != user)].groupby("day").mb_out
    lo, hi = peers.quantile(0.1).reindex(days).values, peers.quantile(0.9).reindex(days).values
    mine = feats[feats.user == user].set_index("day").mb_out.reindex(days).values
    x = list(range(1, len(days) + 1))
    plt.clf()
    plt.plot_size(78, 14)
    plt.theme("clear")
    plt.plot(x, hi, color="gray", label=f"{group} peers, 90th pct")
    plt.plot(x, lo, color="gray", label="10th pct")
    plt.plot(x, mine, color="red", marker="dot", label=user)
    plt.title(f"{user}: MB sent outside per day, last {len(days)} working days")
    plt.xlabel("day (31 = shift day)")
    return plt.build()


def run(opts) -> None:
    from soc.generate import SHIFT_DAY
    stage_header(2, "ueba", "Three detectors judge every account's shift day: against itself, against its peers, "
                             "and with an Isolation Forest. One 0-100 risk score, with the reasons.", "8.2")
    events = load_events()
    directory = pd.read_csv(DATA / "directory.csv")
    feats = daily_features(events, directory)
    scores = score(feats, SHIFT_DAY)
    alerts = ueba_alerts(scores, events, SHIFT_DAY)
    scores.to_csv(out("ueba.csv"), index=False)
    alerts.to_csv(out("alerts_ueba.csv"), index=False)
    headline((len(scores), "accounts"), (len(alerts), f"risky (risk ≥ {CONFIG['ueba']['alert_risk']})"))
    reveal(opts)

    truth = pd.read_csv(DATA / "ground_truth.csv").set_index("entity")
    show = scores[(scores.risk >= CONFIG["ueba"]["alert_risk"]) | scores.user.isin(truth.index)]
    table = Table(title="Risky accounts, plus the other seeded cases   ● = detector flags it (z ≥ "
                        f"{CONFIG['ueba']['flag_z']}, IF ≥ {CONFIG['ueba']['flag_if']})", title_justify="left")
    for col in ("account", "peer group (HR)", "self z", "peer z", "IF", "risk", "top reasons"):
        table.add_column(col, no_wrap=col != "top reasons")
    for x in show.itertuples():
        table.add_row(x.user, x.group, mark(x.self_z, x.self_flag), mark(x.peer_z, x.peer_flag),
                      Text(f"{x.iforest:.2f} {'●' if x.iforest_flag else '·'}", style="attack" if x.iforest_flag else "dim"),
                      risk_bar(x.risk, 8), "; ".join(x.contributors.split("; ")[:2]))
    console.print(table)
    reveal(opts)

    s = scores.set_index("user")
    notes = [
        ("f.greco", "flagged by SELF and PEER: a new network (ASN), "
                    f"{s.z_self_distinct_resources['f.greco']:.0f}σ more customer files than usual, gigabytes sent out"),
        ("s.ferri", f"caught by PEER (z {s.peer_z['s.ferri']:.0f}), MISSED by SELF (z {s.self_z['s.ferri']:.1f}): "
                    "three weeks of slow growth became her own 'normal'"),
        ("a.costa", f"flagged by PEER only (z {s.peer_z['a.costa']:.1f}): she now works in IT Ops, "
                    "but HR still compares her with Customer Service"),
        ("svc-backup", f"NORMAL for itself (self z {s.self_z['svc-backup']:.1f}): 20 GB every night is what it always does"),
    ]
    console.print("[bold]What to notice[/]")
    for user, note in notes:
        console.print(f"  [bold]{user:11s}[/] {note}")
    reveal(opts)
    console.print(Text.from_ansi(insider_chart(feats, "s.ferri")))
    if opts.verbose:
        console.print(scores.drop(columns=["contributors"]).to_string(index=False))
