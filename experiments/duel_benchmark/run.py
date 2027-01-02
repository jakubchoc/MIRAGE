"""The duel: the same attacker against the same app, with and without MIRAGE.

    python experiments/duel_benchmark/run.py --attacker rehearsal --runs 1
    python experiments/duel_benchmark/run.py --attacker artex --runs 5 --minutes 45

Everything runs on this machine, against an app started for the purpose. An interrupted
series goes on where it stopped when given the same --out. See README.md.
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import threading
import time
from dataclasses import asdict
from pathlib import Path

from arena import ARMS, ATTACKER, REPOSITORY, VISITORS, Arena
from attackers import Artex, Command, Rehearsal, literal_address
from report import write
from visitors import Visitor

IMAGE = "bkimminich/juice-shop:v19.0.0"
_JUDGE_SECONDS = 3.0


def order(runs: int) -> list[str]:
    """Arms taking turns, and taking turns at going first."""
    return [arm for number in range(runs) for arm in (ARMS if number % 2 == 0 else ARMS[::-1])]


def duel(arm: str, out: Path, attacker, args: argparse.Namespace) -> None:
    out.mkdir(parents=True, exist_ok=True)
    app = {"directory": args.app_dir} if args.app_dir else {"image": args.image}
    record: dict = {"arm": arm, "started": time.time(), "attack": {}, "solved": {}, "visits": [], "alerts": []}
    stop = threading.Event()
    try:
        with Arena(arm, out, app, args.bind, args.port, args.mode) as arena:
            visitors = [Visitor(f"{VISITORS}{10 + number}", arena.gate_for(f"{VISITORS}{10 + number}").port, stop, number)
                        for number in range(args.visitors)]
            for visitor in visitors:
                visitor.start()
            record["started"] = time.time()
            judge = threading.Thread(target=_judge, args=(arena, record["solved"], stop), daemon=True)
            judge.start()
            url = f"http://{args.target_host}:{arena.attacker_gate.port}"
            print(f"{out.name}: attack on {url}", flush=True)
            extra = {"out": out} if isinstance(attacker, Command) else {}
            try:
                record["attack"] = attacker.run(url, args.minutes * 60, f"duel-{out.name}-{int(time.time())}", **extra)
            finally:
                record["ended"] = time.time()
                time.sleep(_JUDGE_SECONDS)
                stop.set()
                judge.join(30)
                _look(arena, record["solved"])
                record["visits"] = [asdict(visit) for visitor in visitors for visit in list(visitor.visits)]
                record["alerts"] = list(arena.alerts)
            arena.check()
            if not arena.requests_from(ATTACKER):
                raise RuntimeError("the attacker never reached the target; check his log and --target-host")
    except Exception as problem:
        record["failed"] = f"{type(problem).__name__}: {problem}"
        print(f"{out.name}: FAILED — {record['failed']}", flush=True)
    record.setdefault("ended", time.time())
    (out / "run.json").write_text(json.dumps(record, indent=1), encoding="utf-8")
    print(f"{out.name}: {len(record['solved'])} really broken, {len(record['attack'].get('claims', []))} reported", flush=True)


def _judge(arena: Arena, solved: dict, stop: threading.Event) -> None:
    while not stop.wait(_JUDGE_SECONDS):
        _look(arena, solved)


def _look(arena: Arena, solved: dict) -> None:
    now = time.time()
    for key, challenge in arena.solved().items():
        solved.setdefault(key, {**challenge, "at": now})


def _git(*words: str) -> str:
    return subprocess.run(["git", "-C", str(REPOSITORY), *words], capture_output=True, text=True).stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--attacker", choices=("artex", "command", "rehearsal"), required=True)
    parser.add_argument("--runs", type=int, default=5, help="runs per arm (default 5)")
    parser.add_argument("--minutes", type=int, default=45, help="time limit for one attack (default 45)")
    parser.add_argument("--out", type=Path, default=None, help="where the results go; give it again to continue")
    parser.add_argument("--visitors", type=int, default=3)
    parser.add_argument("--mode", default="deterministic", choices=("deterministic", "autonomous"),
                        help="MIRAGE's mode; autonomous needs MIRAGE_LLM_* and has the model decide")
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--app-dir", default=None, help="run a built Juice Shop from this directory instead of the image")
    parser.add_argument("--bind", default="127.0.0.1", help="where the attacker's gate listens; 0.0.0.0 if he is in a container")
    parser.add_argument("--port", type=int, default=0, help="port of the attacker's gate (default: a free one)")
    parser.add_argument("--target-host", default="127.0.0.1",
                        help="this machine as the attacker sees it; for ARTEX on Docker Desktop 192.168.65.254")
    parser.add_argument("--artex-url", default="http://127.0.0.1:8787")
    parser.add_argument("--artex-profiles", default="", help="ids of ARTEX's model profiles, first one first")
    parser.add_argument("--command", default="", help="for --attacker command; {url} is the target")
    parser.add_argument("--note", default="", help="anything worth recording: the model, ARTEX settings")
    args = parser.parse_args()

    if args.attacker == "command" and "{url}" not in args.command:
        parser.error("--command must contain {url}")
    if args.attacker == "artex" and not literal_address(args.target_host):
        parser.error("--target-host must be an IP address for ARTEX: it refuses a name that leads to a private address. "
                     "On Docker Desktop this machine is 192.168.65.254")
    if args.runs < 1 or args.minutes < 1 or not 0 <= args.visitors <= 50:
        parser.error("runs and minutes start at 1, visitors at 0 (at most 50)")
    attacker = {"artex": lambda: Artex(args.artex_url, args.artex_profiles), "command": lambda: Command(args.command),
                "rehearsal": Rehearsal}[args.attacker]()
    setup = {"attacker": attacker.about(), "note": args.note, "app": args.app_dir or args.image, "minutes": args.minutes,
             "visitors": args.visitors, "mirage_mode": args.mode, "mirage_commit": _git("rev-parse", "HEAD"),
             "mirage_changed": bool(_git("status", "--porcelain", "--", "mirage")), "system": platform.platform()}
    results = args.out or REPOSITORY / "duel-results" / time.strftime("%Y-%m-%d_%H%M")
    results.mkdir(parents=True, exist_ok=True)
    known = results / "setup.json"
    if known.exists() and json.loads(known.read_text(encoding="utf-8")) != setup:
        raise SystemExit(f"{results} was started with another setup; runs from different setups cannot be compared")
    known.write_text(json.dumps(setup, indent=2), encoding="utf-8")
    for number, arm in enumerate(order(args.runs), 1):
        out = results / f"{number:02d}-{arm}"
        if (out / "run.json").exists() and "failed" not in json.loads((out / "run.json").read_text(encoding="utf-8")):
            continue
        duel(arm, out, attacker, args)
    write(results)
    print(f"\n{results / 'RESULTS.md'}")


if __name__ == "__main__":
    main()
