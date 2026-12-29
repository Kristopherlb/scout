#!/usr/bin/env python3
"""Provider seam conformance tests: LocalProvider + PlanOnlyGraphAdapter."""

import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.providers import (  # noqa: E402
    LocalProvider,
    PlanOnlyGraphAdapter,
    _parse_iso_utc,
)
from scout_bench.yaml_loader import load_data_file  # noqa: E402


class TestProviderInterchangeability(unittest.TestCase):
    def _neutral_request(self):
        req_path = os.path.join(HUB_ROOT, "examples", "env-requests", "neutral-lab-request.yaml")
        req = load_data_file(req_path)
        req["ownership"]["created_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return req

    def test_same_neutral_request_plans_differently_across_providers_without_suite_changes(self):
        req = self._neutral_request()
        local = LocalProvider()
        graph = PlanOnlyGraphAdapter()

        p_local = local.plan(req)
        p_graph = graph.plan(req)

        self.assertEqual(p_local["request_digest"], p_graph["request_digest"])
        self.assertNotEqual(p_local["plan_fingerprint"], p_graph["plan_fingerprint"])
        self.assertTrue(p_local["actual_infrastructure"])
        self.assertFalse(p_graph["actual_infrastructure"])
        self.assertEqual(p_graph["mode"], "plan_only")

        opaque = p_graph["provider_plan_opaque"]
        self.assertEqual(opaque["representation"], "service_graph_intents_v1")
        intent_types = {i["type"] for i in opaque["intents"]}
        self.assertEqual(intent_types, {"iam", "network", "config", "telemetry"})
        # Workload node explicitly distinguished as needing an external workload provider
        wl_nodes = [n for n in opaque["graph_nodes"] if n["id"] == "eval-workload"]
        self.assertTrue(wl_nodes[0]["requires_external_workload_provider"])
        self.assertTrue(any(u["capability"] == "workload_job_execution" for u in p_graph["unresolved_capabilities"]))

        # Plan-only stub returns explicit unsupported_operation for apply
        with self.assertRaises(BenchError) as ctx:
            graph.apply(p_graph)
        self.assertEqual(ctx.exception.code, "unsupported_operation")

    def test_local_provider_realize_readiness_reset_idempotency_and_owned_destroy(self):
        req = self._neutral_request()
        local = LocalProvider()
        plan = local.plan(req)

        # Spawn an unrelated background process to prove destroy() never kills non-owned PIDs
        unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            with tempfile.TemporaryDirectory(prefix="scout-prov-test-") as tmp:
                lease = local.apply(plan, state_root=tmp)
                self.assertFalse(lease["idempotent_reuse"])
                self.assertEqual(lease["status"], "active")

                # Duplicate request with same idempotency_key reuses active lease
                lease2 = local.apply(plan, state_root=tmp)
                self.assertTrue(lease2["idempotent_reuse"])
                self.assertEqual(lease2["lease_id"], lease["lease_id"])

                # Readiness check probes live dynamic loopback service + dataset digest
                ready = local.check_readiness(lease)
                self.assertTrue(ready["ready"])
                svc = lease["resources"]["fixture-api"]
                if svc.get("transport") == "loopback_http":
                    conn = http.client.HTTPConnection(svc["host"], svc["port"], timeout=2.0)
                    conn.request("GET", svc["health_path"])
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    conn.close()
                else:
                    self.assertTrue(os.path.isfile(svc["endpoint_file"]))

                # Dataset is read-only
                ds = lease["resources"]["seed-dataset"]
                self.assertTrue(ds["read_only"])

                # Mutate workload dir, then reset() -> digest matches initial state!
                wl = lease["resources"]["eval-workload"]
                dirty_file = os.path.join(wl["workspace_dir"], "mutated.txt")
                with open(dirty_file, "w", encoding="utf-8") as f:
                    f.write("dirty\n")
                reset_res = local.reset(lease)
                self.assertFalse(os.path.exists(dirty_file))
                self.assertEqual(reset_res["reset_state_digests"]["eval-workload"], wl["initial_state_digest"])

                # Dry-run destroy previews without stopping service
                preview = local.destroy(lease, dry_run=True)
                self.assertEqual(preview["status"], "preview")
                self.assertTrue(local.check_readiness(lease)["ready"])

                # Real destroy tears down owned service & dirs cleanly and is idempotent
                receipt1 = local.destroy(lease, dry_run=False)
                self.assertEqual(receipt1["status"], "destroyed")
                self.assertEqual(receipt1["residuals"], [])
                self.assertFalse(os.path.exists(lease["lease_dir"]))

                receipt2 = local.destroy(lease, dry_run=False)
                self.assertEqual(receipt2["status"], "destroyed")

                # Unrelated process is completely untouched!
                self.assertIsNone(unrelated.poll())
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=5)

    def test_plan_drift_insufficient_isolation_expired_lease_and_partial_cleanup(self):
        req = self._neutral_request()
        local = LocalProvider()
        graph = PlanOnlyGraphAdapter()

        # 1. Plan drift rejection on BOTH providers
        for prov in (local, graph):
            plan = prov.plan(req)
            drifted = json.loads(json.dumps(plan))
            drifted["limits"]["memory_mb"] = 99999
            with self.assertRaises(BenchError) as ctx:
                prov.apply(drifted, state_root="/tmp/unused")
            self.assertEqual(ctx.exception.code, "plan_drift_detected")

        # 2. Insufficient isolation (protected profile on local host / plan-only double)
        prot_req = json.loads(json.dumps(req))
        prot_req["isolation_profile"] = "protected"
        p_local_prot = local.plan(prot_req)
        self.assertTrue(p_local_prot["unresolved_capabilities"])
        with self.assertRaises(BenchError) as ctx:
            local.apply(p_local_prot, state_root="/tmp/unused")
        self.assertEqual(ctx.exception.code, "insufficient_isolation")

        p_graph_prot = graph.plan(prot_req)
        with self.assertRaises(BenchError) as ctx:
            graph.apply(p_graph_prot)
        self.assertEqual(ctx.exception.code, "insufficient_isolation")

        # 3. Expired lease rejection
        plan = local.plan(req)
        expired_epoch = _parse_iso_utc(req["ownership"]["created_at"]) + req["ownership"]["ttl_seconds"] + 60
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(BenchError) as ctx:
                local.apply(plan, state_root=tmp, now_epoch=expired_epoch)
            self.assertEqual(ctx.exception.code, "lease_expired")

        # 4. Partial creation failure automatically cleans up already-realized resources (dataset + service)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(BenchError) as ctx:
                local.apply(plan, state_root=tmp, fail_after_resource="fixture-api")
            self.assertEqual(ctx.exception.code, "simulated_partial_failure")
            cleanup = ctx.exception.details["partial_cleanup"]
            self.assertEqual(cleanup["status"], "destroyed")
            self.assertEqual(cleanup["residuals"], [])
            self.assertEqual(len(cleanup["stopped_pids"]), 1)
            self.assertEqual(os.listdir(tmp), [])


if __name__ == "__main__":
    unittest.main()
