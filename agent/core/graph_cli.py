"""CLI for inspecting and steering the asset graph.

Works with both storage formats:

* single-graph (v2) — one ``AssetGraph`` payload;
* engagement-scoped (v3, ``GRAPHOUND_SCOPING=1``) — one subgraph per challenge/box.

    python -m agent.core.graph_cli scopes
    python -m agent.core.graph_cli scope use 192.168.87.20:40565
    python -m agent.core.graph_cli lookup --host 192.168.87.20 --scope 192.168.87.20:40565
"""

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from agent.core import config
from agent.core.graph import AssetGraph, ScanStatus
from agent.core.scope import ScopeStore


def _is_scoped(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        return "engagements" in json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return False


def _open(path: str) -> Tuple[Optional[ScopeStore], AssetGraph]:
    """Return ``(store|None, graph)`` — the store only for scoped files."""
    target = Path(path)
    if _is_scoped(target):
        store = ScopeStore.load(target, mode=config.SCOPE_MODE)
        return store, store.graph_for()
    return None, AssetGraph.load(target)


def _summaries(store: Optional[ScopeStore], graph: AssetGraph) -> Dict[str, Any]:
    if store is not None:
        return {"scoped": True, "active": store.active, "engagements": store.summaries()}
    return {
        "scoped": False,
        "active": None,
        "engagements": [
            {
                "id": "single",
                "kind": "single",
                "targets": [],
                "nodes": graph.graph.number_of_nodes(),
                "edges": graph.graph.number_of_edges(),
                "findings": sum(
                    1
                    for _, data in graph.graph.nodes(data=True)
                    if data.get("node_type") == "Finding"
                ),
                "actions": len(graph.action_ledger),
                "active": True,
            }
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="GraphHound asset-graph CLI")
    parser.add_argument(
        "--db",
        default=str(config.CURRENT_GRAPH_PATH),
        help="Active state file (default data/current_graph.json)",
    )
    parser.add_argument(
        "--log",
        default=str(config.ASSET_GRAPH_PATH),
        help="Log file holding every engagement (default data/asset_graph.json)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    snap_p = sub.add_parser("snapshot", help="Return the Top-K frontier snapshot")
    snap_p.add_argument("--top-k", type=int, default=config.FRONTIER_TOP_K)

    lookup_p = sub.add_parser("lookup", help="Known surface for one host")
    lookup_p.add_argument("--host", required=True)
    lookup_p.add_argument("--scope", default=None, help="engagement id (scoped files)")

    sub.add_parser("hosts", help="List hosts with their known open ports")
    sub.add_parser("scopes", help="List engagements (or the single-scope summary)")

    scope_p = sub.add_parser("scope", help="Manage engagements (scoped files)")
    scope_p.add_argument("action", choices=["use", "close", "export", "new"])
    scope_p.add_argument("engagement", nargs="?", default=None)
    scope_p.add_argument("--label", default="")
    scope_p.add_argument("--out", default=None, help="target file for 'export'")

    check_p = sub.add_parser("record-action", help="Check/record MD5 action deduplication")
    check_p.add_argument("--tool", required=True)
    check_p.add_argument("--target", required=True)
    check_p.add_argument("--params", default="{}")
    check_p.add_argument("--turn", type=int, default=None)

    mark_p = sub.add_parser("mark", help="Update node scan status")
    mark_p.add_argument("--node-id", required=True)
    mark_p.add_argument("--status", choices=[s.value for s in ScanStatus], required=True)

    args = parser.parse_args()
    # Engagement management always reads the log; state queries read the active file.
    if args.cmd in ("scopes", "scope"):
        store, graph = _open(args.log)
    else:
        store, graph = _open(args.db)

    if args.cmd == "scopes":
        print(json.dumps(_summaries(store, graph), indent=2))

    elif args.cmd == "scope":
        if store is None:
            raise SystemExit(
                "not a scoped graph; run with GRAPHOUND_SCOPING=1 (v3 file) "
                "or enable scoping in the proxy first"
            )
        if args.action == "use":
            if not args.engagement:
                raise SystemExit("scope use <engagement-id>")
            engagement = store.use(args.engagement)
            store.save()
            print(json.dumps({"active": engagement.id}, indent=2))
        elif args.action == "close":
            engagement = store.close(args.engagement)
            store.save()
            print(json.dumps({"closed": engagement.id, "closed_at": engagement.closed_at}, indent=2))
        elif args.action == "export":
            engagement = store.engagements.get(args.engagement or store.active or "")
            if engagement is None:
                raise SystemExit("scope export <engagement-id> --out <file>")
            out = Path(args.out or f"{engagement.id.replace(':', '_')}.graph.json")
            engagement.graph.save(out)
            print(json.dumps({"exported": engagement.id, "path": str(out)}, indent=2))
        elif args.action == "new":
            if not args.engagement:
                raise SystemExit("scope new <engagement-id> [--label TEXT]")
            engagement = store.resolve(None, explicit=args.engagement)
            engagement.label = args.label or engagement.label
            store.save()
            print(json.dumps({"created": engagement.id, "active": store.active}, indent=2))

    elif args.cmd == "snapshot":
        print(json.dumps(graph.get_prompt_snapshot(top_k=args.top_k), indent=2))

    elif args.cmd == "lookup":
        if args.scope:
            scoped_store, _ = _open(args.log)
            if scoped_store is not None:
                graph = scoped_store.use(args.scope).graph
        print(json.dumps(graph.host_state(args.host), indent=2))

    elif args.cmd == "hosts":
        rows = []
        for node_id, data in graph.graph.nodes(data=True):
            if data.get("node_type") != "Host":
                continue
            state = graph.host_state(str(data.get("ip")))
            rows.append(
                {
                    "host": data.get("ip"),
                    "open_ports": [port["port"] for port in state["open_ports"]],
                    "endpoints": len(state["endpoints"]),
                    "findings": len(state["findings"]),
                }
            )
        print(json.dumps(sorted(rows, key=lambda row: str(row["host"])), indent=2))

    elif args.cmd == "record-action":
        is_new, digest = graph.record_action(
            args.tool, args.target, json.loads(args.params), turn=args.turn
        )
        if is_new:
            if store is None:
                graph.save(args.db)
            else:
                store.save()
            graph.save(config.CURRENT_GRAPH_PATH)
        print(json.dumps({"allowed_new_action": is_new, "action_md5": digest}))

    elif args.cmd == "mark":
        graph.mark_status(args.node_id, args.status)
        if store is None:
            graph.save(args.db)
        else:
            store.save()
        print(json.dumps({"updated": args.node_id, "status": args.status}))


if __name__ == "__main__":
    main()
