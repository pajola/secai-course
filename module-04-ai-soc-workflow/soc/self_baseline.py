"""Stage 2a · self: learn each account's normal from its own last 30 days, and compare today with it.

The mechanism is a robust z-score: how many "typical deviations" today is from the account's usual value.
    z = (today - median) / spread,   spread = max(1.4826 × MAD, a small floor)
Median and MAD (median absolute deviation) ignore a few odd days, unlike mean and standard deviation."""
import pandas as pd
import plotext as plt
from rich.table import Table
from rich.text import Text

from soc import investigate, scorecard
from soc.common import CONFIG, console, headline, reveal, stage_header
from soc.ueba import FEATURES, compute, label


def baseline_parts(series: pd.Series, floor: float) -> tuple[float, float, float]:
    med = series.median()
    mad = (series - med).abs().median()
    return med, mad, max(1.4826 * mad, floor)


def own_chart(feats: pd.DataFrame, account: str, feature: str) -> str:
    """The account's daily values, its own 30-day median, and today in red."""
    from soc.generate import SHIFT_DAY
    me = feats[feats.user == account].sort_values("day")
    hist = me[me.day < SHIFT_DAY][feature]
    x = list(range(1, len(me) + 1))
    plt.clf()
    plt.plot_size(78, 12)
    plt.theme("clear")
    plt.plot(x[:-1], list(hist), color="gray", marker="dot", label="last 30 working days")
    plt.hline(hist.median(), color="blue")
    plt.scatter([x[-1]], [me[feature].iloc[-1]], color="red", marker="●", label="today")
    plt.title(f"{account}: {label(feature)} per day · blue line = own median ({hist.median():.0f})")
    return plt.build()


def formula(feats: pd.DataFrame, account: str, feature: str) -> None:
    from soc.generate import SHIFT_DAY
    me = feats[feats.user == account]
    hist, today = me[me.day < SHIFT_DAY][feature], me[me.day == SHIFT_DAY][feature].iloc[0]
    floor = FEATURES[feature][1]
    med, mad, spread = baseline_parts(hist, floor)
    z = (today - med) / spread
    verdict = Text(f"z ≥ {CONFIG['ueba']['flag_z']}: FLAGGED", style="attack") if z >= CONFIG["ueba"]["flag_z"] \
        else Text(f"z < {CONFIG['ueba']['flag_z']}: looks normal", style="auto")
    console.print(Text.assemble(f"  z = (today − median) / spread = ({today:.0f} − {med:.0f}) / {spread:.1f} = ",
                                (f"{z:.1f}", "num"), "   → ", verdict))
    console.print(f"[dim]  spread = max(1.4826 × MAD, floor) = max(1.4826 × {mad:.1f}, {floor}) = {spread:.1f}[/]")


def run(opts) -> None:
    stage_header("2a", "self baseline", "Learn each account's own normal from its last 30 working days, "
                                       "then ask: is today unusual for this account?", "8.2")
    data = compute()
    events, directory, feats, scores = data
    flagged = scores[scores.self_flag]
    headline((len(scores), "accounts, each with its own baseline"), (len(flagged), "unusual for themselves"))
    reveal(opts)

    console.print("[bold]How it works[/], on f.greco's number of distinct customer files opened per day:")
    console.print(Text.from_ansi(own_chart(feats, "f.greco", "distinct_resources")))
    formula(feats, "f.greco", "distinct_resources")
    reveal(opts)

    table = Table(title="Who is unusual for themselves today", title_justify="left")
    for col in ("account", "most unusual feature", "today", "own median", "self z"):
        table.add_column(col, justify="right" if col in ("today", "own median", "self z") else "left")
    from soc.generate import SHIFT_DAY
    hist = feats[feats.day < SHIFT_DAY]
    for x in scores[scores.self_flag | scores.user.isin(["s.ferri"])].itertuples():
        f = x.self_feature
        today = feats[(feats.user == x.user) & (feats.day == SHIFT_DAY)].iloc[0]
        shown = "new" if f == "new_asn" else f"{today[f]:.0f}"
        med = "never seen" if f == "new_asn" else f"{hist[hist.user == x.user][f].median():.0f}"
        z = Text("99+" if x.self_z > 99 else f"{x.self_z:.1f}", style="attack" if x.self_flag else "dim")
        table.add_row(x.user, label(f), shown, med, z)
    console.print(table)
    reveal(opts)

    console.print("[bold]What self misses:[/] s.ferri, MB sent outside per day. Her uploads grew a little every day, "
                  "so her own median grew with them.")
    console.print(Text.from_ansi(own_chart(feats, "s.ferri", "mb_out")))
    formula(feats, "s.ferri", "mb_out")
    reveal(opts)

    for account in ("f.greco", "m.rossi"):
        console.rule(f"[bold]Investigate · {account}")
        investigate.card(account, opts, data)
        reveal(opts)
    scorecard.show("self", "Detection scorecard after self baselines")
