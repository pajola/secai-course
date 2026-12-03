"""investigate: look at one account the way an analyst would.

    uv run soc.py investigate s.ferri

Who the account is, how today compares with its own past and with its peers, the raw log lines behind it,
and the analyst's notes: why it showed up, the questions to ask, and what the evidence says.
Notes for the six seeded accounts are in data/analyst_notes.yaml; their numbers are filled in from the data."""
import base64
import re

import pandas as pd
import plotext as plt
import yaml
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from soc.common import CONFIG, DATA, OUT, console, load_events
from soc.logs import log_table
from soc.ueba import FEATURES, INTERNAL, compute, evidence, label


def facts(account: str, events: pd.DataFrame, feats: pd.DataFrame, scores: pd.DataFrame) -> dict[str, str]:
    """Everything a note may quote, as ready-to-print strings."""
    from soc.detect import km
    from soc.generate import SHIFT_DAY
    mine = events[events.user == account]
    today = mine[mine.ts.dt.normalize() == SHIFT_DAY]
    ext = mine[(mine.source == "proxy") & ~mine.dest_domain.fillna("").str.endswith(INTERNAL)]
    ext_today = ext[ext.ts.dt.normalize() == SHIFT_DAY]
    top_dest = ext_today.groupby("dest_domain").bytes_out.sum().idxmax() if len(ext_today) else "-"
    to_top = ext[ext.dest_domain == top_dest]
    me = feats[feats.user == account]
    group = me.group.iloc[0]
    hist = feats[feats.day < SHIFT_DAY]
    own, peers = hist[hist.user == account], hist[(hist.group == group) & (hist.user != account)]
    x = me[me.day == SHIFT_DAY].iloc[0]
    s = scores.set_index("user").loc[account]
    f = {"account": account, "group": group, "risk": f"{s.risk:.0f}", "self_z": f"{s.self_z:.1f}",
         "peer_z": f"{s.peer_z:.1f}", "iforest": f"{s.iforest:.2f}",
         "self_z_shown": zfmt(f"{s.self_z:.1f}"), "peer_z_shown": zfmt(f"{s.peer_z:.1f}"),
         "self_feature": label(s.self_feature), "peer_feature": label(s.peer_feature)}
    for feat in FEATURES:
        f[f"today_{feat}"] = f"{x[feat]:.0f}" if feat != "login_hour" else f"{x[feat]:.1f}"
        f[f"own_{feat}"] = f"{own[feat].median():.0f}" if feat != "login_hour" else f"{own[feat].median():.1f}"
        f[f"peer_{feat}"] = f"{peers[feat].median():.0f}" if feat != "login_hour" else f"{peers[feat].median():.1f}"
        f[f"zself_{feat}"] = f"{s[f'z_self_{feat}']:.1f}"
        f[f"zpeer_{feat}"] = f"{s[f'z_peer_{feat}']:.1f}"
    ok = today[(today.source == "signin") & (today.result == "success")].sort_values("ts")
    speeds = [km(a.country, b.country) / max((b.ts - a.ts).total_seconds() / 3600, 1 / 60)
              for a, b in zip(ok.itertuples(), ok.iloc[1:].itertuples()) if a.country != b.country]
    enc = today[today.cmdline.fillna("").str.contains("-EncodedCommand")]
    decoded = base64.b64decode(enc.cmdline.iloc[0].split()[-1]).decode("utf-16-le") if len(enc) else "-"
    same_cmd_days = mine[mine.cmdline.isin(enc.cmdline)].ts.dt.normalize().nunique() if len(enc) else 0
    f.update(
        n_failed=str(int(((today.source == "signin") & (today.result == "failure")).sum())),
        failed_from=", ".join(today[today.result == "failure"].src_ip.dropna().unique()) or "-",
        asns_today=", ".join(sorted(ok.asn.unique())),
        countries_today=" → ".join(dict.fromkeys(ok.country)),
        max_speed=f"{max(speeds):,.0f}" if speeds else "-",
        gb_out=f"{ext_today.bytes_out.sum() / 1e9:.2f}",
        top_dest=top_dest,
        gb_to_top_dest=f"{to_top.bytes_out.sum() / 1e9:.1f}",
        days_to_top_dest=str(to_top.ts.dt.normalize().nunique()),
        nights_over_10gb=str(int((ext.groupby(ext.ts.dt.normalize()).bytes_out.sum() > 10e9).sum())),
        decoded=decoded, same_cmd_days=str(same_cmd_days),
        servers_today=", ".join(sorted(h for h in ok.host.unique() if h.startswith("nv-"))) or "none",
    )
    for g in ("Customer Service", "IT Ops"):
        key = g.split()[0].lower()
        for feat in ("distinct_hosts", "login_hour", "mb_out"):
            v = hist[hist.group == g][feat].median()
            f[f"{key}_{feat}"] = f"{v:.1f}" if feat == "login_hour" else f"{v:.0f}"
    return f


def zfmt(z: str) -> str:
    return "99+" if float(z) > 99 else z


def diverse(rows: pd.DataFrame, per_run: int = 2) -> pd.DataFrame:
    """Keep at most `per_run` consecutive look-alike events (same source and destination / result)."""
    keep, last, run = [], None, 0
    for i, e in rows.iterrows():
        key = (e.source, e.host, e.dest_domain if e.source == "proxy" else e.result if e.source == "signin" else e.process)
        run = run + 1 if key == last else 1
        last = key
        if run <= per_run:
            keep.append(i)
    return rows.loc[keep]


def evidence_rows(account: str, events: pd.DataFrame, scores: pd.DataFrame, limit: int) -> pd.DataFrame:
    """The shift-day lines an analyst would open: the events behind the account's rule alerts, behind every UEBA
    feature that is flagged, and anything it ran on a server. With nothing flagged: its day, in order."""
    from soc.generate import SHIFT_DAY
    today = events[(events.user == account) & (events.ts.dt.normalize() == SHIFT_DAY)]
    ids = []
    if (OUT / "alerts_raw.csv").exists():
        raw = pd.read_csv(OUT / "alerts_raw.csv")
        ids += [i for e in raw[raw.user == account].event_ids for i in e.split(";")]
    s = scores.set_index("user").loc[account]
    flag = CONFIG["ueba"]["flag_z"]
    for feat in list(FEATURES) + ["new_asn"]:
        if max(s[f"z_self_{feat}"], s[f"z_peer_{feat}"]) >= flag:
            ids += evidence(events, account, feat, SHIFT_DAY)[:3]
    ids += list(today[(today.source == "process") & today.host.str.startswith("nv-")].event_id)
    rows = events[events.event_id.isin(ids)].sort_values("ts") if ids else today
    return diverse(rows).head(limit)


def history_rows(account: str, events: pd.DataFrame, days: int = 10) -> pd.DataFrame:
    """The biggest upload outside on each of the last `days` days: shows a trend that a single day hides."""
    ext = events[(events.user == account) & (events.source == "proxy") & ~events.dest_domain.fillna("").str.endswith(INTERNAL)]
    top = ext.loc[ext.groupby(ext.ts.dt.normalize()).bytes_out.idxmax()]
    return top.tail(days)


def notes_panel(account: str, f: dict[str, str]) -> Panel:
    notes = yaml.safe_load((DATA / "analyst_notes.yaml").read_text())
    n = notes.get(account)
    body = Text()
    if n is None:
        body.append("No notes yet for this account. Questions to start from:\n", style="dim")
        for q in notes["_default"]["questions"]:
            body.append(f"  ? {q}\n")
        body.append("Write your own verdict: attack, benign, or need more data?", style="dim")
        return Panel(body, title=f"Analyst's notes · {account}", border_style="dim")
    fill = lambda t: t.format_map(f)
    body.append("Why it showed up\n", style="bold")
    body.append(f"  {fill(n['why'])}\n")
    body.append("Questions to ask\n", style="bold")
    for q in n["questions"]:
        body.append(f"  ? {fill(q)}\n")
    body.append("What the evidence says\n", style="bold")
    for e in n["evidence"]:
        body.append(f"  • {fill(e)}\n")
    style = "attack" if n["verdict"] == "attack" else "auto"
    body.append("Verdict: ", style="bold")
    body.append(f"{n['verdict'].upper()}", style=style)
    body.append(f"  {fill(n['conclusion'])}")
    return Panel(body, title=f"Analyst's notes · {account}", border_style="red" if n["verdict"] == "attack" else "green")


def feature_table(account: str, f: dict[str, str]) -> Table:
    table = Table(title=f"{account} today vs own past vs peers ({f['group']})", title_justify="left")
    for col in ("feature", "today", "own median", "self z", "peers' median", "peer z"):
        table.add_column(col, justify="right" if col != "feature" else "left")
    for feat, (name, _, _) in FEATURES.items():
        zs, zp = float(f[f"zself_{feat}"]), float(f[f"zpeer_{feat}"])
        table.add_row(name, f[f"today_{feat}"], f[f"own_{feat}"], Text(f"{zs:.1f}", style="attack" if zs >= 3.5 else ""),
                      f[f"peer_{feat}"], Text(f"{zp:.1f}", style="attack" if zp >= 3.5 else ""))
    return table


def chart(account: str, feats: pd.DataFrame, feature: str) -> str:
    """The account's daily values of one feature against its peers' 10th-90th percentile band."""
    group = feats[feats.user == account].group.iloc[0]
    days = sorted(feats.day.unique())
    peers = feats[(feats.group == group) & (feats.user != account)].groupby("day")[feature]
    lo, hi = peers.quantile(0.1).reindex(days).values, peers.quantile(0.9).reindex(days).values
    mine = feats[feats.user == account].set_index("day")[feature].reindex(days).values
    x = list(range(1, len(days) + 1))
    plt.clf()
    plt.plot_size(78, 13)
    plt.theme("clear")
    if group != "Service accounts":
        plt.plot(x, hi, color="gray", label=f"{group} peers, 90th pct")
        plt.plot(x, lo, color="gray", label="10th pct")
    plt.plot(x, mine, color="red", marker="dot", label=account)
    plt.title(f"{account}: {label(feature)} per day (day {len(days)} = shift day)")
    return plt.build()


def card(account: str, opts, data=None, compact: bool = True) -> None:
    """Raw evidence + analyst's notes. compact=True is the short version used inside the UEBA acts."""
    events, directory, feats, scores = data or compute()
    f = facts(account, events, feats, scores)
    if not compact:
        d = directory.set_index("user").loc[account]
        console.print(f"[bold]{account}[/] · {d.title} (HR directory) · manager {d.manager} · workstation {d.workstation}   "
                      f"risk [num]{f['risk']}[/] (self z {zfmt(f['self_z'])}, peer z {zfmt(f['peer_z'])}, IF {f['iforest']})")
        console.print(feature_table(account, f))
        s = scores.set_index("user").loc[account]
        top = s.peer_feature if s.peer_z >= s.self_z else s.self_feature
        if top in FEATURES:
            console.print(Text.from_ansi(chart(account, feats, top)))
    rows = evidence_rows(account, events, scores, limit=14 if compact else 22)
    console.print(log_table(rows, title=f"Raw log lines behind {account} (shift day)"))
    s = scores.set_index("user").loc[account]
    if "mb_out" in (s.self_feature, s.peer_feature) and float(f["today_mb_out"]) > 100:
        console.print(log_table(history_rows(account, events), title=f"{account}: biggest upload outside, last 10 days", dates=True))
    console.print(notes_panel(account, f))


def run(opts) -> None:
    account = getattr(opts, "target", None)
    if not account:
        raise SystemExit("usage: uv run soc.py investigate <account>   (e.g. s.ferri)")
    data = compute()
    if account not in set(data[3].user):
        raise SystemExit(f"unknown account {account!r}; try one of: {', '.join(sorted(data[3].user))}")
    console.rule(f"[bold]INVESTIGATE · {account}")
    card(account, opts, data, compact=False)
