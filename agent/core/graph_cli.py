# Save as ~/GraphHound/agent/core/graph_cli.py
import argparse
import json

from agent.core import config
from agent.core.graph import AssetGraph, ScanStatus


def main() -> None:
    parser = argparse.ArgumentParser(description="GraphHound asset-graph CLI")
    parser.add_argument(
        "--db",
        default=str(config.ASSET_GRAPH_PATH),
        help="Path to asset_graph.json",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    snap_p = sub.add_parser("snapshot", help="Return the Top-K frontier snapshot")
    snap_p.add_argument("--top-k", type=int, default=config.FRONTIER_TOP_K)

    check_p = sub.add_parser("record-action", help="Check/record MD5 action deduplication")
    check_p.add_argument("--tool", required=True)
    check_p.add_argument("--target", required=True)
    check_p.add_argument("--params", default="{}")
    check_p.add_argument("--turn", type=int, default=None)

    lookup_p = sub.add_parser("lookup", help="Known surface for one host")
    lookup_p.add_argument("--host", required=True)

    sub.add_parser("hosts", help="List hosts with their known open ports")

    mark_p = sub.add_parser("mark", help="Update node scan status")
    mark_p.add_argument("--node-id", required=True)
    mark_p.add_argument("--status", choices=[s.value for s in ScanStatus], required=True)

    args = parser.parse_args()
    g = AssetGraph.load(args.db)

    if args.cmd == "snapshot":
        print(json.dumps(g.get_prompt_snapshot(top_k=args.top_k), indent=2))
    elif args.cmd == "lookup":
        print(json.dumps(g.host_state(args.host), indent=2))
    elif args.cmd == "hosts":
        rows = []
        for node_id, data in g.graph.nodes(data=True):
            if data.get("node_type") != "Host":
                continue
            state = g.host_state(str(data.get("ip")))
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
        is_new, digest = g.record_action(
            args.tool, args.target, json.loads(args.params), turn=args.turn
        )
        if is_new:
            g.save()
        print(json.dumps({"allowed_new_action": is_new, "action_md5": digest}))
    elif args.cmd == "mark":
        g.mark_status(args.node_id, args.status)
        g.save()
        print(json.dumps({"updated": args.node_id, "status": args.status}))


if __name__ == "__main__":
    main()
