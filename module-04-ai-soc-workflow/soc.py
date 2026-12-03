"""Northvale SOC, one shift: alert → detect → triage → investigate → respond → close.

    uv run soc.py all                      # every stage, in order
    uv run soc.py peer                     # any single stage (it reads the previous stage's output from out/)
    uv run soc.py respond --threshold 0.6  # rerun with another auto-close threshold
    uv run soc.py feedback --broad         # the twist: suppress everything from the backup server
    uv run soc.py logs f.greco             # tools: raw log lines (--source, --day, --n) ...
    uv run soc.py investigate s.ferri      # ... and one account, with the analyst's notes
"""
import argparse
import shutil
import time

from soc import (close, correlate, detect, enrich, feedback, generate, iforest_view, investigate, logs, peer_baseline,
                 respond, score, self_baseline, summarize, ueba)
from soc.common import OUT, console

STAGES = {"generate": generate, "detect": detect, "self": self_baseline, "peer": peer_baseline, "iforest": iforest_view,
          "ueba": ueba, "correlate": correlate, "enrich": enrich, "score": score, "summarize": summarize,
          "respond": respond, "feedback": feedback, "close": close}
TOOLS = {"logs": logs, "investigate": investigate}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("stage", choices=[*STAGES, "all", *TOOLS])
    p.add_argument("target", nargs="?", help="logs / investigate: the account to look at")
    p.add_argument("--source", choices=["signin", "process", "proxy"], help="logs: only this source")
    p.add_argument("--day", default="shift", help="logs: 'shift' (default), 'all', or a date like 2026-03-10")
    p.add_argument("--n", type=int, help="logs: how many lines to show (default 25)")
    p.add_argument("--pause", action="store_true", help="wait for Enter between reveals (for recording)")
    p.add_argument("--verbose", action="store_true", help="print the detail behind each table")
    p.add_argument("--no-llm", action="store_true", help="use the committed, pre-generated LLM summary (no Ollama needed)")
    p.add_argument("--threshold", type=float, help="respond: auto-close incidents below this P(attack)")
    p.add_argument("--broad", action="store_true", help="feedback: suppress everything from the backup server")
    answer = p.add_mutually_exclusive_group()
    answer.add_argument("--yes", dest="approve", action="store_const", const=True, help="approve every human-approval prompt")
    answer.add_argument("--no", dest="approve", action="store_const", const=False, help="reject every human-approval prompt")
    opts = p.parse_args()

    if opts.stage in TOOLS:
        TOOLS[opts.stage].run(opts)
        return
    if opts.stage == "all":
        shutil.rmtree(OUT, ignore_errors=True)            # a full run starts clean (no feedback from earlier runs)
        names = [s for s in STAGES if s != "generate"]
    else:
        names = [opts.stage]
    for name in names:
        start = time.time()
        STAGES[name].run(opts)
        console.print(f"[dim]  ({name}: {time.time() - start:.1f} s)[/]\n")


if __name__ == "__main__":
    main()
