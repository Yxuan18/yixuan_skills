#!/usr/bin/env python3
"""Validate hunt plan coverage and attack-surface completion.

Checks:
  * hunt/scope.json is valid and authorized;
  * hunt/attack-surface.md has AS-###/FP-### rows with a terminal status
    (done/blocked/not-applicable), a result, an assigned worker, and no
    pending/in-progress rows;
  * hunt/plan.json assigns every inventory item exactly once, has no unknown
    IDs/duplicates, does not exceed the effective worker limit, and each
    worker's isolated report file exists under hunt/agents/.

CLI: hunt_plan_check.py [--root DIR]
Exit codes: 0 PASS, 1 failure, 2 usage, 3 config/environment.
Sentinel: HUNT_PLAN: PASS items=N workers=W  or  HUNT_PLAN: FAIL
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import hunt_scope  # noqa: E402
import vul_config  # noqa: E402

ITEM_ID_RE = re.compile(r"^(?:AS|FP)-\d+$")
TERMINAL_STATUSES = {"done", "blocked", "not-applicable"}
WORKER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REPORT_REL_RE = re.compile(r"^hunt/agents/[A-Za-z0-9._-]+\.md$")


class PlanError(Exception):
    pass


def _parse_surface(path: Path) -> tuple[list[dict], list[str]]:
    errors: list[str] = []
    if not path.is_file():
        raise PlanError(f"attack surface file not found: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    header: list[str] | None = None
    idx_id = idx_status = idx_worker = idx_result = -1
    rows: list[dict] = []
    seen: set[str] = set()

    for raw in lines:
        line = raw.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if header is None:
            if "ID" in cells and "状态" in cells:
                header = cells
                idx_id = cells.index("ID")
                idx_status = cells.index("状态")
                idx_worker = next(
                    (i for i, c in enumerate(cells) if "Worker" in c), -1
                )
                idx_result = next(
                    (i for i, c in enumerate(cells) if "结果" in c), -1
                )
                missing = [
                    name
                    for name, idx in (
                        ("ID", idx_id),
                        ("状态", idx_status),
                        ("分配 Worker", idx_worker),
                        ("结果 / 发现", idx_result),
                    )
                    if idx < 0
                ]
                if missing:
                    errors.append("attack-surface table missing column(s): " + ", ".join(missing))
            continue
        if all(re.fullmatch(r":?-{3,}:?", c) for c in cells if c):
            continue
        if len(cells) <= max(idx_id, idx_status, idx_worker, idx_result):
            continue
        item_id = cells[idx_id]
        if not ITEM_ID_RE.match(item_id):
            continue
        if item_id in seen:
            errors.append(f"duplicate inventory ID: {item_id}")
            continue
        seen.add(item_id)
        row = {
            "id": item_id,
            "status": cells[idx_status].strip().lower(),
            "worker": cells[idx_worker].strip(),
            "result": cells[idx_result].strip(),
        }
        rows.append(row)
        if row["status"] in ("pending", "in-progress"):
            errors.append(f"{item_id}: non-terminal status {row['status']!r}")
        elif row["status"] not in TERMINAL_STATUSES:
            errors.append(
                f"{item_id}: invalid status {row['status']!r} "
                "(expected done/blocked/not-applicable)"
            )
        if not row["result"] or row["result"].lower() in ("pending", "tbd"):
            errors.append(f"{item_id}: missing result / finding reference")
        if not row["worker"]:
            errors.append(f"{item_id}: missing assigned worker in attack-surface table")

    if header is None:
        errors.append("attack-surface table header not found (need ID and 状态 columns)")
    if not rows:
        errors.append("attack-surface table has no AS-###/FP-### rows")
    return rows, errors


def check(root: Path) -> tuple[list[str], int, int]:
    errors: list[str] = []
    hunt_dir = root / "hunt"
    scope_path = hunt_dir / "scope.json"

    try:
        hunt_scope.load_scope(scope_path)
    except hunt_scope.ScopeError as exc:
        errors.append(f"scope: {exc}")
        # Continue parsing plan/surface so the caller gets all errors.
    try:
        cfg = vul_config.load_config()
    except SystemExit as exc:
        raise PlanError(f"config error: {exc}") from exc
    hunt_cfg = cfg.get("hunt", {})
    if not hunt_cfg.get("enabled", True):
        errors.append("hunt.enabled is false")
    max_sub = int(cfg.get("agent", {}).get("max_subagents", 0))
    requested = int(hunt_cfg.get("subagents", 4))
    max_workers = max(1, min(requested, max_sub)) if max_sub > 0 else 1

    rows, surface_errors = _parse_surface(hunt_dir / "attack-surface.md")
    errors.extend(surface_errors)
    inventory = {r["id"]: r for r in rows}

    plan_path = hunt_dir / "plan.json"
    if not plan_path.is_file():
        errors.append(f"plan file not found: {plan_path}")
        return errors, len(inventory), 0
    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"plan.json invalid: {exc}")
        return errors, len(inventory), 0
    if not isinstance(plan, dict):
        errors.append("plan.json must be an object")
        return errors, len(inventory), 0
    workers = plan.get("workers")
    if not isinstance(workers, list) or not workers:
        errors.append("plan.workers must be a non-empty list")
        return errors, len(inventory), 0
    if len(workers) > max_workers:
        errors.append(
            f"plan has {len(workers)} workers, exceeding effective limit {max_workers}"
        )

    names: set[str] = set()
    report_paths: set[str] = set()
    assigned: dict[str, str] = {}
    agent_root = (hunt_dir / "agents").resolve()

    for i, worker in enumerate(workers):
        if not isinstance(worker, dict):
            errors.append(f"workers[{i}] must be an object")
            continue
        name = worker.get("name")
        if not isinstance(name, str) or not WORKER_NAME_RE.match(name):
            errors.append(f"workers[{i}].name is invalid")
            continue
        if name in names:
            errors.append(f"duplicate worker name: {name}")
            continue
        names.add(name)
        items = worker.get("items")
        if not isinstance(items, list) or not items or not all(
            isinstance(x, str) for x in items
        ):
            errors.append(f"{name}: items must be a non-empty list of IDs")
            items = []
        report = worker.get("report")
        if not isinstance(report, str) or not REPORT_REL_RE.match(report):
            errors.append(f"{name}: report must match hunt/agents/<name>.md")
        else:
            if report in report_paths:
                errors.append(f"{name}: duplicate report path {report}")
            report_paths.add(report)
            rp = (root / report).resolve()
            if agent_root not in rp.parents:
                errors.append(f"{name}: report escapes hunt/agents: {report}")
            elif not rp.is_file() or rp.stat().st_size == 0:
                errors.append(f"{name}: worker report missing or empty: {report}")
        for item_id in items:
            if item_id in assigned:
                errors.append(
                    f"{item_id}: assigned to both {assigned[item_id]} and {name}"
                )
                continue
            assigned[item_id] = name
            if item_id not in inventory:
                errors.append(f"{name}: unknown inventory item {item_id}")
            else:
                table_worker = inventory[item_id]["worker"]
                if table_worker and table_worker != name:
                    errors.append(
                        f"{item_id}: attack-surface assigns {table_worker} "
                        f"but plan assigns {name}"
                    )

    missing = sorted(set(inventory) - set(assigned))
    if missing:
        errors.append("unassigned inventory item(s): " + ", ".join(missing))
    return errors, len(inventory), len(workers)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hunt_plan_check.py",
        description="Check hunt scope, attack-surface completion, and worker plan coverage.",
    )
    parser.add_argument("--root", default=".", help="project root containing hunt/")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        errors, items, workers = check(root)
    except PlanError as exc:
        print(f"HUNT_PLAN: FAIL {exc}")
        return 3
    except Exception as exc:  # noqa: BLE001
        print(f"HUNT_PLAN: FAIL unexpected error: {exc}")
        return 3
    if errors:
        for err in errors:
            print(f"HUNT_PLAN: FAIL {err}")
        return 1
    print(f"HUNT_PLAN: PASS items={items} workers={workers}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
