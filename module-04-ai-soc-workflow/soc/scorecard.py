"""The detection scorecard: for each of the six seeded cases, what does each layer see?
It grows stage by stage, so the video can show what every layer of AI adds, and what new mistakes it brings.

The answer key (data/ground_truth.csv) comes from the generator: a real SOC would not have it."""
import pandas as pd
from rich.table import Table
from rich.text import Text

from soc.common import CONFIG, DATA, OUT, console


def layers() -> dict[str, set[str]]:
    """Accounts each layer flags, computed from whatever stages have already run."""
    found = {}
    if (OUT / "alerts_raw.csv").exists():
        found["rules"] = set(pd.read_csv(OUT / "alerts_raw.csv").user)
    if (OUT / "ueba.csv").exists():
        u = pd.read_csv(OUT / "ueba.csv")
        found["self"] = set(u[u.self_flag].user)
        found["peer"] = set(u[u.peer_flag].user)
        found["Isolation Forest"] = set(u[u.iforest_flag].user)
        found["rules + UEBA"] = found.get("rules", set()) | set(u[u.risk >= CONFIG["ueba"]["alert_risk"]].user)
    return found


def cell(attack: bool, flagged: bool) -> Text:
    if attack:
        return Text("● caught", style="attack") if flagged else Text("✗ MISSED", style="bold red reverse")
    return Text("⚠ false alarm", style="human") if flagged else Text("· quiet", style="dim")


def triage_cell(attack: bool, tier: str | None) -> Text:
    if tier is None:
        return Text("—", style="dim")
    closed = tier == "auto-closed"
    if attack:
        return Text("✗ CLOSED AS BENIGN", style="bold red reverse") if closed else Text(f"● {tier}", style="attack")
    return Text("✓ auto-closed", style="auto") if closed else Text(f"⚠ {tier}", style="human")


def show(upto: str, title: str = "Detection scorecard") -> None:
    """Print the scorecard with every layer up to (and including) `upto`."""
    truth = pd.read_csv(DATA / "ground_truth.csv")
    found = layers()
    order = ["rules", "self", "peer", "Isolation Forest", "rules + UEBA"]
    cols = order[:order.index(upto) + 1] if upto in order else order
    cols = [c for c in cols if c in found]
    tiers = None
    if upto == "triage" and (OUT / "decisions.csv").exists():
        d = pd.read_csv(OUT / "decisions.csv")
        tiers = {u: t for users, t in zip(d.users, d.tier) for u in users.split(";")}

    table = Table(title=title, title_justify="left", caption="truth = answer key from the generator; a real SOC learns it late, if ever",
                  caption_justify="left")
    table.add_column("account")
    table.add_column("truth")
    for c in cols:
        table.add_column(c)
    if tiers is not None:
        table.add_column("after triage")
    for t in truth.itertuples():
        attack = bool(t.is_attack)
        row = [t.entity, Text("attack", style="attack") if attack else Text("benign", style="dim")]
        row += [cell(attack, t.entity in found[c]) for c in cols]
        if tiers is not None:
            row.append(triage_cell(attack, tiers.get(t.entity)))
        table.add_row(*row)
    attacks = set(truth[truth.is_attack == 1].entity)
    benign = set(truth[truth.is_attack == 0].entity)
    summary = [f"{len(found[c] & attacks)}/{len(attacks)} caught · {len(found[c] & benign)} false" for c in cols]
    if tiers is not None:
        missed = sum(tiers.get(a) == "auto-closed" for a in attacks)
        left = sum(tiers.get(b) not in (None, "auto-closed") for b in benign)
        summary.append(f"{len(attacks) - missed}/{len(attacks)} acted on · {left} false")
    table.add_row("", "", *[Text(s, style="bold") for s in summary])
    console.print(table)
