"""logs: look at the raw events, the way an analyst would in a SIEM.

    uv run soc.py logs f.greco                     # one account, shift day
    uv run soc.py logs f.greco --source signin     # only sign-ins
    uv run soc.py logs --day 2026-03-10 --n 30     # any day, everyone
    uv run soc.py logs s.ferri --day all --source proxy"""
import pandas as pd
from rich.table import Table
from rich.text import Text

from soc.common import console, load_events

LEGEND = {
    "signin": "who signed in, to which host, from which IP and network (ASN, country), result, MFA, session",
    "process": "a program started on a host, with its full command line",
    "proxy": "a web request leaving a host: destination domain and IP, bytes sent out",
}


def details(e) -> Text:
    """One readable line per event, whatever its source."""
    if e.source == "signin":
        style = "attack" if e.result == "failure" else ""
        mfa = "" if pd.isna(e.mfa) else f" mfa={e.mfa}"
        return Text(f"{e.result:7s} from {e.src_ip} {e.asn} {e.country}{mfa}", style=style)
    if e.source == "process":
        return Text(str(e.cmdline))
    mb = e.bytes_out / 1e6
    size = f"{mb / 1000:.1f} GB" if mb >= 1000 else f"{mb:.1f} MB"
    return Text(f"→ {e.dest_domain} ({e.dest_ip})  {size} out", style="attack" if mb >= 500 else "")


def log_table(events: pd.DataFrame, title: str = "", dates: bool = False) -> Table:
    table = Table(title=title, title_justify="left", show_edge=False, pad_edge=False, box=None, header_style="dim")
    for col in ("event", "time", "source", "account", "host", "details"):
        table.add_column(col, no_wrap=col != "details", overflow="fold")
    for e in events.itertuples():
        table.add_row(e.event_id, e.ts.strftime("%m-%d %H:%M:%S" if dates else "%H:%M:%S"), e.source, e.user,
                      str(e.host), details(e))
    return table


def select(events: pd.DataFrame, user=None, source=None, day="shift") -> pd.DataFrame:
    from soc.generate import SHIFT_DAY
    if user:
        events = events[events.user == user]
    if source:
        events = events[events.source == source]
    if day == "shift":
        events = events[events.ts.dt.normalize() == SHIFT_DAY]
    elif day != "all":
        events = events[events.ts.dt.normalize() == pd.Timestamp(day)]
    return events


def run(opts) -> None:
    events = select(load_events(), getattr(opts, "target", None), getattr(opts, "source", None), getattr(opts, "day", "shift"))
    n = getattr(opts, "n", None) or 25
    who = opts.target or "everyone"
    console.print(f"[bold]{len(events)} events[/] · {who} · day: {opts.day} · source: {opts.source or 'all'} "
                  f"[dim](showing {min(n, len(events))}; use --n)[/]")
    console.print(log_table(events.head(n), dates=opts.day == "all"))
