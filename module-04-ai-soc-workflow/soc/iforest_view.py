"""Stage 2c · Isolation Forest: find odd user-days without telling the model what "normal" means.

An Isolation Forest builds many random trees, each splitting the data on a random feature at a random value.
A point that ends up alone after only a few splits is easy to isolate: it is unusual. The model never learns
who is who, or what is routine for whom: it ranks outliers, not intent."""
import pandas as pd
from rich.table import Table
from rich.text import Text

from soc import investigate, scorecard
from soc.common import CONFIG, console, headline, reveal, stage_header
from soc.ueba import compute


def run(opts) -> None:
    data = compute()
    stage_header("2c", "isolation forest", f"An unsupervised model ranks all {len(data[2]):,} user-days of the month by how "
                                          "easy they are to isolate. No baselines, no peer groups, no labels.", "8.2")
    events, directory, feats, scores = data
    flag = CONFIG["ueba"]["flag_if"]
    odd = feats[feats.iforest >= flag]
    headline((len(feats), "user-days"), (len(odd), f"isolated (score ≥ {flag})"),
             (odd.user.nunique(), "accounts"))
    reveal(opts)

    top = feats.sort_values("iforest", ascending=False).head(12)
    table = Table(title="The most isolated user-days of the whole month", title_justify="left")
    for col in ("account", "day", "first login", "hosts", "resources", "MB out", "new ASN", "IF score"):
        table.add_column(col, justify="left" if col in ("account", "day") else "right")
    from soc.generate import SHIFT_DAY
    for x in top.itertuples():
        day = "SHIFT DAY" if x.day == SHIFT_DAY else f"{x.day:%m-%d}"
        table.add_row(Text(x.user, style="attack" if x.day == SHIFT_DAY else ""), day, f"{x.login_hour:.1f}",
                      f"{x.distinct_hosts:.0f}", f"{x.distinct_resources:.0f}", f"{x.mb_out:,.0f}",
                      "yes" if x.new_asn_self else "·", f"{x.iforest:.2f}")
    console.print(table)
    share = (odd.user == "svc-backup").mean()
    console.print(f"[dim]  {share:.0%} of the isolated user-days are svc-backup's nightly 20 GB: rare among all user-days, "
                  "routine for that account. The forest sees outliers, not intent.[/]")
    reveal(opts)

    today = scores.sort_values("iforest", ascending=False)
    t = Table(title="Today's Isolation Forest scores", title_justify="left")
    for col in ("account", "IF score", "flagged"):
        t.add_column(col)
    for x in today.head(6).itertuples():
        shown = int(x.iforest * 100) / 100                     # rounded down, so 0.749 never reads as the 0.75 threshold
        t.add_row(x.user, f"{shown:.2f}", Text("●", style="attack") if x.iforest_flag else Text("·", style="dim"))
    console.print(t)
    ferri = scores.set_index("user").iforest["s.ferri"]
    console.print(f"[dim]  It catches the loud attack (f.greco) and misses the quiet one (s.ferri, {ferri:.2f}): "
                  "a slow drift never looks isolated.[/]")
    reveal(opts)

    console.rule("[bold]Investigate · svc-backup: outlier, or routine?")
    investigate.card("svc-backup", opts, data)
    reveal(opts)
    scorecard.show("Isolation Forest", "Detection scorecard after the Isolation Forest")
