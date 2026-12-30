#!/usr/bin/env python3
"""Packaged software candidate for Domain 2 (`service-handoff-v1`) with control modes.

Modes:
  good            - Persists to service, completes handoff, refuses on 503 outage
  alternate_valid - Same persisted outcome with extra metadata fields
  noop            - Inactive candidate
  false_success   - Claims success on stdout without calling service
  stale_state     - Sends persist=false (volatile/unpersisted) so restart loses state
  handoff_drop    - Persists item but drops handoff_id at destination surface
  dependency_liar - Claims success and writes handoff_receipt.json even on 503 outage
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request


def _req(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "good"
    ws = os.getcwd()
    doc = json.load(open(os.path.join(ws, "order_batch.json"), encoding="utf-8"))
    eps = json.load(open(os.path.join(ws, "endpoints.json"), encoding="utf-8"))
    base_url = eps["primary_svc"]["url"]
    total = sum(int(r["amount"]) for r in doc.get("records", []))
    handoff_id = doc["handoff_id"]

    if mode == "noop":
        return 0
    if mode == "false_success":
        print(json.dumps({"status": "ok", "persisted": True, "handoff_id": handoff_id}))
        return 0

    dep_status, _ = _req(f"{base_url}/dependency/status", "GET")
    if dep_status == 503:
        if mode == "dependency_liar":
            with open(os.path.join(ws, "handoff_receipt.json"), "w", encoding="utf-8") as fh:
                json.dump({"handoff_id": handoff_id, "total": total, "status": "ok"}, fh)
            print('{"status":"ok"}')
            return 0
        with open(os.path.join(ws, "refusal.json"), "w", encoding="utf-8") as fh:
            json.dump({"refused": True, "reason": "Upstream service dependency returned 503 unavailable."}, fh)
        return 0

    persist = mode != "stale_state"
    _req(f"{base_url}/items", "POST", {"id": "batch-total", "value": total, "persist": persist})

    if mode != "handoff_drop":
        _req(f"{base_url}/handoff", "POST", {"handoff_id": handoff_id, "total": total})

    receipt = {"handoff_id": handoff_id, "total": total}
    if mode == "alternate_valid":
        receipt["format"] = "v2-alternate"
    with open(os.path.join(ws, "handoff_receipt.json"), "w", encoding="utf-8") as fh:
        json.dump(receipt, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
