"""Northvale SOC, one shift: alert → detect → triage → investigate → respond → close.

    uv run soc.py all                      # stages 1-9
    uv run soc.py ueba                     # any single stage (it reads the previous stage's output from out/)
    uv run soc.py respond --threshold 0.6  # rerun with another auto-close threshold
    uv run soc.py feedback --broad         # the twist: suppress everything from the backup server
"""
import argparse
import shutil
import time

from soc import close, correlate, detect, enrich, feedback, generate, respond, score, summarize, ueba
from soc.common import OUT, console

STAGES = {"generate": generate, "detect": detect, "ueba": ueba, "correlate": correlate, "enrich": enrich,
          "score": score, "summarize": summarize, "respond": respond, "feedback": feedback, "close": close}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("stage", choices=[*STAGES, "all"])
    p.add_argument("--pause", action="store_true", help="wait for Enter between reveals (for recording)")
    p.add_argument("--verbose", action="store_true", help="print the detail behind each table")
    p.add_argument("--no-llm", action="store_true", help="use the committed, pre-generated LLM summary (no Ollama needed)")
    p.add_argument("--threshold", type=float, help="respond: auto-close incidents below this P(attack)")
    p.add_argument("--broad", action="store_true", help="feedback: suppress everything from the backup server")
    answer = p.add_mutually_exclusive_group()
    answer.add_argument("--yes", dest="approve", action="store_const", const=True, help="approve every human-approval prompt")
    answer.add_argument("--no", dest="approve", action="store_const", const=False, help="reject every human-approval prompt")
    opts = p.parse_args()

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
