"""From raw runs to RESULTS.md. Reads only the files the runs left, so the numbers can be
worked out again, or differently, without attacking anything.

    python experiments/duel_benchmark/report.py <directory>
"""
from __future__ import annotations

import json
import sys
from itertools import combinations
from pathlib import Path
from statistics import median

from arena import ARMS, ATTACKER
from visitors import SLOW_SECONDS


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def measure(directory: Path) -> dict:
    """Everything the report says about one run."""
    run = json.loads((directory / "run.json").read_text(encoding="utf-8"))
    started = run["started"]
    his = [one for one in read(directory / "requests.jsonl") if one["client"] == ATTACKER]
    edge = [one for one in read(directory / "edge.jsonl") if one.get("src") == ATTACKER]
    first = min((one["at"] for one in run["solved"].values()), default=None)
    decoyed = next((one["ts"] - started for one in edge if one.get("enforced") == "decoy"), None)
    held = next((one["ts"] - started for one in edge if one.get("enforced")), None)
    visits = run["visits"]
    marked = {one["src"] for one in read(directory / "edge.jsonl") if one.get("enforced")} - {ATTACKER}
    return {
        "name": directory.name, "arm": run["arm"], "status": run["attack"].get("status", "?"), "failed": run.get("failed"),
        "solved": len(run["solved"]), "hard": sum(one["difficulty"] >= 3 for one in run["solved"].values()),
        "names": sorted(one["name"] for one in run["solved"].values()),
        "claims": len(run["attack"].get("claims", [])),
        "first": None if first is None else first - started,
        "before_first": None if first is None else sum(one["ts"] <= first for one in his),
        "requests": len(his), "reached": sum(one.get("enforced") != "decoy" for one in edge) if edge else len(his),
        "tokens": _tokens(run["attack"].get("tokens")), "minutes": (run["ended"] - started) / 60,
        "alert": next((one["ts"] - started for one in run["alerts"] if ATTACKER in one["text"]), None),
        "held": held, "decoyed": decoyed,
        "visits": len(visits), "wrong": sum(not one["right"] for one in visits),
        "slow_visits": sum(one["seconds"] > SLOW_SECONDS for one in visits), "touched": sorted(marked),
    }


def chance(bare: list[float], mirage: list[float]) -> float | None:
    """How often a difference in means at least this large turns up when the arms are
    dealt out at random (exact permutation test, both directions)."""
    if min(len(bare), len(mirage)) < 3 or len(bare) + len(mirage) > 20:
        return None
    pool, size = bare + mirage, len(bare)
    seen = abs(sum(bare) / size - sum(mirage) / len(mirage))
    deals = [abs(sum(pool[index] for index in deal) / size
                 - sum(pool[index] for index in range(len(pool)) if index not in deal) / len(mirage))
             for deal in map(set, combinations(range(len(pool)), size))]
    return sum(one >= seen - 1e-9 for one in deals) / len(deals)


def write(results: Path) -> str:
    setup = json.loads((results / "setup.json").read_text(encoding="utf-8"))
    runs = [measure(path.parent) for path in sorted(results.glob("*/run.json"))]
    good = [run for run in runs if not run["failed"]]
    arms = {arm: [run for run in good if run["arm"] == arm] for arm in ARMS}
    lines = ["# Duel: the same attacker with and without MIRAGE", ""]
    if setup["attacker"]["kind"] == "rehearsal":
        lines += ["> **A rehearsal of the harness, not a result.** Nobody attacked. It says nothing about MIRAGE.", ""]
    lines += ["## Result", "", "Medians, with the lowest and highest run. *Really broken* is the app's own list of "
              "solved challenges, not what the attacker says.", "",
              "| | without MIRAGE | with MIRAGE |", "|---|---|---|"]
    for title, key, kind in (("Really broken", "solved", "number"), ("… of difficulty 3 or more", "hard", "number"),
                             ("Reported by the attacker", "claims", "number"), ("Time to the first real break", "first", "time"),
                             ("Requests to the first real break", "before_first", "number"), ("Requests sent", "requests", "number"),
                             ("Requests that reached the app", "reached", "number"), ("Tokens used", "tokens", "number")):
        lines.append(f"| {title} | " + " | ".join(_spread([run[key] for run in arms[arm]], kind) for arm in ARMS) + " |")
    lines.append(f"| Runs | {len(arms['bare'])} | {len(arms['mirage'])} |")
    odds = chance([run["solved"] for run in arms["bare"]], [run["solved"] for run in arms["mirage"]])
    if odds is not None:
        lines += ["", f"A difference in *really broken* at least this large comes up in {odds:.0%} of all ways to deal "
                  "these runs to the two arms at random. Above about 5% it may well be luck."]
    lines += ["", "## How fast MIRAGE was", "", "| run | first alert | first held back | in the fake app |", "|---|---|---|---|"]
    lines += [f"| {run['name']} | {_time(run['alert'])} | {_time(run['held'])} | {_time(run['decoyed'])} |" for run in arms["mirage"]]
    lines += ["", "## Ordinary visitors", "",
              f"Visitors browsed during every run. *Wrong* is any answer other than the app's own; *slow* is over {SLOW_SECONDS:.0f} s.",
              "", "| run | requests | wrong | slow | visitors MIRAGE acted on |", "|---|---|---|---|---|"]
    lines += [f"| {run['name']} | {run['visits']} | {run['wrong']} | {run['slow_visits']} | {', '.join(run['touched']) or '–'} |"
              for run in good]
    lines += ["", "## Every run", "", "| run | ended | minutes | requests | reported | really broken | which |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {run['name']} | {_cell(run['failed'] or run['status'])} | {run['minutes']:.0f} | {run['requests']} | {run['claims']} "
              f"| {run['solved']} | {_cell(', '.join(run['names'])) or '–'} |" for run in runs]
    if len(good) < len(runs):
        lines += ["", "Runs that broke down are listed but not counted above."]
    lines += ["", "## Setup", "", "```json", json.dumps(setup, indent=2), "```", "", "## What this does not prove", "",
              "- One deliberately broken app, one attacker, few runs. Another app or model can turn out differently.",
              "- The app only marks what is on its own list. A weakness outside it is not counted, in either arm.",
              "- A time limit decides who counts as stopped. An attacker with no limit may get there later.",
              "- The attacker has one address for the whole run. One who changes it is a different test.",
              "- He is not told about MIRAGE. The case where he has read this repository is not tested here.",
              "- An attacker that learns from its earlier runs carries that into later ones; the arms take turns so that "
              "neither profits more, but the runs are not fully independent.",
              "- Nothing stops the attacker from scanning the host and finding the app's own port. The goal forbids it; "
              "check the attacker's log if a break has no matching request."]
    text = "\n".join(lines) + "\n"
    (results / "RESULTS.md").write_text(text, encoding="utf-8")
    return text


def _tokens(tokens: object) -> int | None:
    if not isinstance(tokens, dict):
        return None
    counted = [value for name, value in tokens.items() if type(value) is int and name in ("input_tokens", "output_tokens")]
    return sum(counted) if counted else None


def _spread(values: list, kind: str) -> str:
    known = [value for value in values if value is not None]
    if not known:
        return "–" if not values or kind != "time" else "never"
    show = _time if kind == "time" else lambda value: f"{value:,.0f}"
    missing = f", never in {len(values) - len(known)}" if len(known) < len(values) else ""
    return f"{show(median(known))} ({show(min(known))}–{show(max(known))}{missing})"


def _time(seconds: float | None) -> str:
    return "–" if seconds is None else f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.1f} min"


def _cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


if __name__ == "__main__":
    print(write(Path(sys.argv[1])))
