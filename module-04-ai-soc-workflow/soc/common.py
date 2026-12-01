"""Shared by every stage: paths, config, the colour scheme and the on-screen building blocks."""
import json
import os
from pathlib import Path

import pandas as pd
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.theme import Theme

ROOT = Path(__file__).resolve().parent.parent       # paths work from any working directory
DATA = ROOT / "data"
OUT = Path(os.environ.get("SOC_OUT", ROOT / "out"))
CONFIG = yaml.safe_load((ROOT / "config.yaml").read_text())
POLICY = yaml.safe_load((ROOT / "policy.yaml").read_text())

# One colour scheme for every stage:
#   red = real attack · amber = needs a human · green = handled automatically · grey = suppressed
console = Console(theme=Theme({
    "attack": "bold red", "human": "bold dark_orange", "auto": "bold green", "suppressed": "grey50",
    "num": "bold cyan", "dim": "grey50",
}))

SEVERITY_STYLE = {"critical": "attack", "high": "attack", "medium": "human", "low": "auto", "info": "suppressed"}


def stage_header(n: int, name: str, what: str, submodule: str) -> None:
    title = Text.assemble((f"STAGE {n} · {name.upper()}", "bold"), ("   ", ""), (f"SecAI+ {submodule}", "dim"))
    console.print(Panel(Text(what), title=title, title_align="left", border_style="cyan", padding=(0, 1)))


def headline(*parts: tuple[object, str]) -> None:
    """The stage's key number, big and early: headline((412, "events"), (38, "alerts"))."""
    text = Text("  ")
    for i, (value, label) in enumerate(parts):
        if i:
            text.append("  →  ", style="dim")
        text.append(f"{value}", style="num")
        text.append(f" {label}", style="bold")
    console.print(Panel(text, border_style="cyan", padding=(0, 1), expand=False))


def reveal(opts) -> None:
    """With --pause, wait for Enter before the next reveal (for recording)."""
    if getattr(opts, "pause", False):
        console.input("[dim]   ⏎ [/]")


def risk_bar(value: float, width: int = 12) -> Text:
    """0-100 as a bar, coloured by how worrying it is."""
    filled = round(value / 100 * width)
    style = "attack" if value >= 70 else "human" if value >= 40 else "auto"
    return Text("█" * filled, style=style) + Text("░" * (width - filled), style="dim") + Text(f" {value:3.0f}")


def out(name: str) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    return OUT / name


def read_out(name: str, stage: str) -> pd.DataFrame | dict:
    path = OUT / name
    if not path.exists():
        raise SystemExit(f"missing {path}: run `uv run soc.py {stage}` first")
    return json.loads(path.read_text()) if path.suffix == ".json" else pd.read_csv(path)


def write_json(name: str, obj) -> None:
    out(name).write_text(json.dumps(obj, indent=2, default=str))


def load_events() -> pd.DataFrame:
    """All three log sources in one frame (id, ts, source, user, host, ...)."""
    frames = [pd.read_csv(DATA / f"{s}.csv") for s in ("signins", "processes", "proxy")]
    events = pd.concat(frames, ignore_index=True)
    events["ts"] = pd.to_datetime(events["ts"])
    return events.sort_values("ts").reset_index(drop=True)
