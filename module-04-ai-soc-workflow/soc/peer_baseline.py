"""Stage 2b · peer: compare each account with its colleagues in the same department.

Same robust z-score as stage 2a, but the baseline is the last 30 days of everyone else in the account's
peer group, as the HR directory lists it. A slow drift that became someone's own "normal" still stands out
next to their colleagues. The flip side: the peer group is only as good as the HR data."""
import pandas as pd
import plotext as plt
from rich.table import Table
from rich.text import Text

from soc import investigate, scorecard
from soc.common import CONFIG, console, headline, reveal, stage_header
from soc.self_baseline import baseline_parts
from soc.ueba import FEATURES, compute, label


def team_chart(feats: pd.DataFrame, group: str, feature: str, highlight: str) -> str:
    """Today's value for every member of a team, as bars."""
    from soc.generate import SHIFT_DAY
    today = feats[(feats.group == group) & (feats.day == SHIFT_DAY)].sort_values(feature)
    plt.clf()
    plt.plot_size(78, 12)
    plt.theme("clear")
    colors = ["red" if u == highlight else "gray" for u in today.user]
    plt.bar(list(today.user), list(today[feature].round(0)), orientation="horizontal", color=colors, width=0.5)
    plt.title(f"{group} today: {label(feature)} per person")
    return plt.build()


def peer_formula(feats: pd.DataFrame, account: str, feature: str) -> None:
    from soc.generate import SHIFT_DAY
    me = feats[(feats.user == account) & (feats.day == SHIFT_DAY)].iloc[0]
    peers = feats[(feats.group == me.group) & (feats.user != account) & (feats.day < SHIFT_DAY)][feature]
    floor = FEATURES[feature][1]
    med, mad, spread = baseline_parts(peers, floor)
    z = (me[feature] - med) / spread
    console.print(Text.assemble(
        f"  baseline = {peers.size} days of her {me.group} colleagues · z = ({me[feature]:.0f} − {med:.0f}) / {spread:.1f} = ",
        (f"{z:.1f}", "num"), "   → ", Text("FLAGGED", style="attack") if z >= CONFIG["ueba"]["flag_z"] else Text("normal", style="auto")))


def run(opts) -> None:
    stage_header("2b", "peer baseline", "Compare each account with its colleagues in the same department "
                                       "(as HR lists them): unusual for the team?", "8.2")
    data = compute()
    events, directory, feats, scores = data
    flagged = scores[scores.peer_flag]
    headline((directory.group.nunique() - 1, "peer groups"), (len(flagged), "unusual for their peers"))
    reveal(opts)

    console.print("[bold]How it works[/], on MB sent outside today by every Finance employee:")
    console.print(Text.from_ansi(team_chart(feats, "Finance", "mb_out", "s.ferri")))
    peer_formula(feats, "s.ferri", "mb_out")
    own_z = scores.set_index("user").self_z["s.ferri"]
    console.print(f"[dim]  Same data as stage 2a, where her own baseline said z {own_z:.1f}. "
                  "Against her colleagues it's another story.[/]")
    reveal(opts)

    from soc.generate import SHIFT_DAY
    hist = feats[feats.day < SHIFT_DAY]
    table = Table(title="Who is unusual for their peers today", title_justify="left")
    for col in ("account", "peer group (HR)", "most unusual feature", "today", "peers' median", "peer z", "self z"):
        table.add_column(col, justify="right" if col in ("today", "peers' median", "peer z", "self z") else "left")
    for x in flagged.itertuples():
        f = x.peer_feature
        today = feats[(feats.user == x.user) & (feats.day == SHIFT_DAY)].iloc[0]
        peers = hist[(hist.group == x.group) & (hist.user != x.user)]
        table.add_row(x.user, x.group, label(f), "new" if f == "new_asn" else f"{today[f]:.0f}",
                      "—" if f == "new_asn" else f"{peers[f].median():.0f}",
                      Text("99+" if x.peer_z > 99 else f"{x.peer_z:.1f}", style="attack"),
                      Text("99+" if x.self_z > 99 else f"{x.self_z:.1f}", style="attack" if x.self_flag else "dim"))
    console.print(table)
    console.print("[dim]  s.ferri and a.costa: unusual for their team, normal for themselves. One is an attack, one isn't.[/]")
    reveal(opts)

    console.rule("[bold]Investigate · s.ferri: where does the data go?")
    investigate.card("s.ferri", opts, data)
    reveal(opts)

    console.rule("[bold]Investigate · a.costa: who are her real peers?")
    today = feats[(feats.user == "a.costa") & (feats.day == SHIFT_DAY)].iloc[0]
    side = Table(title="a.costa today, next to the two teams' medians", title_justify="left")
    for col in ("feature", "a.costa", "Customer Service (HR says)", "IT Ops"):
        side.add_column(col, justify="left" if col == "feature" else "right")
    for f in FEATURES:
        cs, it = (hist[(hist.group == g) & (hist.user != "a.costa")][f].median() for g in ("Customer Service", "IT Ops"))
        closer = "IT Ops" if abs(today[f] - it) < abs(today[f] - cs) else "Customer Service"
        fmt = "{:.1f}" if f == "login_hour" else "{:.0f}"
        side.add_row(label(f), fmt.format(today[f]), Text(fmt.format(cs), style="" if closer == "IT Ops" else "auto"),
                     Text(fmt.format(it), style="auto" if closer == "IT Ops" else ""))
    console.print(side)
    console.print("[dim]  Green = the team she is closer to.[/]")
    investigate.card("a.costa", opts, data)
    reveal(opts)
    scorecard.show("peer", "Detection scorecard after peer baselines")
