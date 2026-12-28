"""Command line: demo, attack, serve, verify-log."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import task_report as tr
from .agents import build_world
from .attacks import ATTACKS
from .audit import verify_file

LOG_DIR = Path("logs")


def line(title: str) -> None:
    print(f"\n--- {title} " + "-" * max(4, 70 - len(title)))


def print_table(world) -> None:
    reps = world.net.reputations()
    print(f"   {'agent':<10}{'owner':<18}{'score':>5}  {'tier':<20}{'anchored':<9}status")
    for aid, p in world.net.profiles.items():
        r = reps[aid]
        status = "SUSPENDED" if aid in world.net.suspended else ("busy" if not world.net.available[aid] else "ok")
        print(f"   {p['name']:<10}{p['owner_name']:<18}{r.score:>5}  {r.tier:<20}{str(r.anchored):<9}{status}")


def cmd_demo(args) -> None:
    LOG_DIR.mkdir(exist_ok=True)
    log = LOG_DIR / "demo_audit.jsonl"
    world = build_world(audit_path=log, warm=args.warm, on_event=lambda k, m: print(f"   [{k:<8}] {m}"))
    net, token = world.net, world.token

    line("1. Agent profiles: who they are, who owns them, what they may do")
    for aid, p in net.profiles.items():
        print(f"   {p['name']:<6} id={aid}  owner={p['owner_name']}"
              f"{' (verified)' if p['owner_id'] in net.owners_verified else ''}")
        print(f"          can: {', '.join(c['name'] for c in p['capabilities'])}   allowed data scopes: {', '.join(p['scopes'])}")
    line(f"2. Reputation after {args.warm} honest warm-up jobs")
    print_table(world)

    line("3. Discovery + teamwork: three agents, one task, nobody picks partners by hand")
    out = world.run_task()
    print(f"\n   REPORT: {out.text}")

    line("4. Policy: Atlas tries to send RAW student scores to the writer")
    try:
        world.atlas.call(world.quill.agent_id, "text.report", {"rows": world.next_rows()}, data_class="raw")
    except Exception as e:  # noqa: BLE001
        print(f"   blocked by the network -> {e}")

    line("5. Human control: operator stops the chosen analyst mid-task")
    top = net.discover(world.atlas.agent_id, "data.analyze", required_scopes=["read:class_scores"])[0]
    state = {"done": False}
    def stop_hook(kind, msg):
        print(f"   [{kind:<8}] {msg}")
        if kind == "discover" and not state["done"] and "analysis" in msg:
            state["done"] = True
            print(f"   >>> OPERATOR presses STOP on {top['name']} <<<")
            net.suspend(top["agent_id"], token, "operator pressed stop during a live task")
    world.atlas.on_event = stop_hook
    out = world.run_task()
    print(f"\n   task still finished: {out.ok}")
    net.resume(top["agent_id"], token)
    line("6. Why did that happen? Last audit entries (each carries its reason)")
    for e in net.audit.tail(8):
        print(f"   #{e['seq']:<3}{e['actor'][:11]:<12}{e['action']:<18}{e['why'][:90]}")
    line("7. Reputation now")
    print_table(world)
    ok, msg = verify_file(log)
    print(f"\n   audit log tamper check: {'OK' if ok else 'FAILED'} - {msg}   ({log})")
    print("\n   Next: python -m agentnet attack all")


def cmd_attack(args) -> None:
    names = list(ATTACKS) if args.name == "all" else [args.name]
    for n in names:
        print(ATTACKS[n]().render())
        print()


def cmd_serve(args) -> None:
    from .dashboard import serve
    serve(args.port, args.slow)


def cmd_verify(args) -> None:
    ok, msg = verify_file(args.path)
    print(("OK: " if ok else "TAMPERED: ") + msg)
    sys.exit(0 if ok else 1)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="agentnet", description="A small social network for AI agents")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="agents cooperate on one task, with a live stop")
    d.add_argument("--warm", type=int, default=8, help="honest jobs to run first so reputations mean something")
    d.set_defaults(fn=cmd_demo)
    a = sub.add_parser("attack", help="run an attack against a fresh network")
    a.add_argument("name", choices=[*ATTACKS, "all"])
    a.set_defaults(fn=cmd_attack)
    s = sub.add_parser("serve", help="dashboard with stop buttons and attack buttons")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--slow", type=float, default=1.0, help="seconds between steps so you can watch/stop")
    s.set_defaults(fn=cmd_serve)
    v = sub.add_parser("verify-log", help="check an audit log for tampering")
    v.add_argument("path")
    v.set_defaults(fn=cmd_verify)
    args = ap.parse_args()
    args.fn(args)
