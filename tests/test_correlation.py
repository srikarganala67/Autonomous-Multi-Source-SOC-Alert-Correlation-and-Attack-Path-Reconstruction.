"""Deterministic and adversarial tests for AEGIS Multi-Source SOC Alert Correlation Engine."""

import unittest

from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.correlation.engine import CorrelationEngine
from aegis.correlation.mitre_tagger import tag_event_with_mitre
from aegis.correlation.normalizer import (
    detect_log_source,
    load_mordor_records,
    load_unsw_nb15_records,
    normalize_event,
    normalize_events,
)
from aegis.correlation.schemas import LogSourceType


class TestCorrelationEngine(unittest.TestCase):
    def test_heterogeneous_source_detection_and_normalization(self):
        raw_fw = {
            "timestamp": "2026-12-24T05:00:00Z",
            "src_ip": "198.51.100.10",
            "dst_ip": "10.0.0.5",
            "dst_port": 443,
            "action": "blocked",
            "event_type": "port_scan",
        }
        raw_dns = {
            "timestamp": "2026-12-24T05:01:00Z",
            "src_ip": "10.0.0.5",
            "query": "sync.beacon-telemetry.invalid",
            "event_type": "dns_c2_beacon",
        }
        raw_auth = {
            "timestamp": "2026-12-24T05:02:00Z",
            "user": "svc_backup",
            "auth_result": "failure",
            "src_ip": "198.51.100.10",
            "event_type": "auth_failed",
        }
        raw_edr = {
            "timestamp": "2026-12-24T05:03:00Z",
            "host": "ws-01",
            "process_name": "powershell.exe",
            "command_line": "powershell -enc AAA=",
            "event_type": "powershell_encoded_command",
        }

        self.assertEqual(detect_log_source(raw_fw), LogSourceType.FIREWALL)
        self.assertEqual(detect_log_source(raw_dns), LogSourceType.DNS)
        self.assertEqual(detect_log_source(raw_auth), LogSourceType.AUTHENTICATION)
        self.assertEqual(detect_log_source(raw_edr), LogSourceType.ENDPOINT)

        # Out-of-order input should sort chronologically
        normalized = normalize_events([raw_edr, raw_fw, raw_dns, raw_auth])
        self.assertEqual(len(normalized), 4)
        self.assertLessEqual(normalized[0].timestamp, normalized[-1].timestamp)

    def test_malformed_and_missing_fields_record_warnings_without_fabricating(self):
        ev = normalize_event({"timestamp": "not-a-timestamp", "dst_port": "bad-port"})
        self.assertEqual(ev.source, LogSourceType.UNKNOWN)
        self.assertIsNone(ev.src_ip)
        self.assertIsNone(ev.dst_port)
        self.assertGreaterEqual(len(ev.normalisation_warnings), 2)

    def test_unsw_and_mordor_reusable_adapters(self):
        mordor = load_mordor_records([
            {
                "EventID": 4625,
                "Channel": "Security",
                "Hostname": "dc-01",
                "TargetUserName": "admin",
                "UtcTime": "2026-12-24T05:04:00Z",
            }
        ])
        self.assertEqual(len(mordor), 1)
        self.assertEqual(mordor[0].source, LogSourceType.MORDOR)
        self.assertEqual(mordor[0].event_type, "auth_failed")

        unsw = load_unsw_nb15_records([
            {
                "srcip": "192.0.2.5",
                "sport": 12345,
                "dsport": 80,
                "attack_cat": "Exploits",
                "timestamp": "2026-12-24T05:05:00Z",
            }
        ])
        self.assertEqual(len(unsw), 1)
        self.assertEqual(unsw[0].source, LogSourceType.UNSW_NB15)
        self.assertEqual(unsw[0].event_type, "exploits")

    def test_mitre_tagging_and_non_mapping_for_benign_or_ambiguous(self):
        ev_c2 = normalize_event({
            "timestamp": "2026-12-24T05:00:00Z",
            "source": "dns",
            "domain": "x1.beacon-telemetry.invalid",
            "event_type": "dns_c2_beacon",
            "src_ip": "10.20.1.10",
        })
        tags, stage = tag_event_with_mitre(ev_c2)
        self.assertTrue(any(t.technique_id == "T1071.004" and t.mapping_status == "observed" for t in tags))
        self.assertEqual(stage, "COMMAND_AND_CONTROL")

        ev_benign = normalize_event({
            "timestamp": "2026-12-24T05:00:00Z",
            "source": "dns",
            "domain": "github.com",
            "event_type": "routine_dns",
            "is_benign": True,
        })
        b_tags, b_stage = tag_event_with_mitre(ev_benign)
        self.assertEqual(b_tags, [])
        self.assertEqual(b_stage, "BENIGN")

        ev_ambiguous = normalize_event({
            "timestamp": "2026-12-24T05:00:00Z",
            "source": "firewall",
            "event_type": "custom_heartbeat_notice",
        })
        a_tags, a_stage = tag_event_with_mitre(ev_ambiguous)
        self.assertEqual(a_tags, [])
        self.assertEqual(a_stage, "UNCLASSIFIED")

    def test_adversarial_shared_ip_alone_does_not_merge_unrelated_incidents(self):
        """Critical rule: sharing only a single IP (e.g., NAT/scanner) must NOT falsely merge unrelated events."""
        engine = CorrelationEngine()
        res = engine.correlate([
            {
                "event_id": "adv-1",
                "timestamp": "2026-12-24T05:00:00Z",
                "source": "firewall",
                "event_type": "port_scan",
                "severity": "MEDIUM",
                "src_ip": "198.51.100.99",
                "dst_ip": "10.1.1.10",
                "host": "dmz-web-01",
            },
            {
                "event_id": "adv-2",
                "timestamp": "2026-12-24T05:01:00Z",
                "source": "firewall",
                "event_type": "dos_flood",
                "severity": "HIGH",
                "src_ip": "198.51.100.99",
                "dst_ip": "10.99.88.77",
                "host": "finance-gw-99",
            },
        ])
        self.assertEqual(len(res.incidents), 2)

    def test_full_scenario_correlation_metrics_and_causality(self):
        engine = CorrelationEngine()
        res = engine.load_default_scenario(include_real_cicids=True)

        self.assertGreater(res.metrics.raw_events_processed, 100)
        self.assertGreater(res.metrics.alert_compression_ratio, 5.0)
        self.assertEqual(res.metrics.attack_stage_recall, 1.0)
        self.assertEqual(res.metrics.mitre_mapping_accuracy, 1.0)

        multi = next(inc for inc in res.incidents if len(inc.stages) >= 5)
        self.assertGreaterEqual(len(multi.timeline), 7)
        self.assertTrue(multi.timeline[0].is_entry_point)
        self.assertTrue(any(e.relationship_kind == "observed" for e in multi.attack_graph.edges))
        self.assertTrue(any(e.relationship_kind == "inferred" for e in multi.attack_graph.edges))
        self.assertTrue(multi.missing_evidence_and_uncertainty)
        self.assertTrue(multi.recommended_actions)
        self.assertTrue(all(a.sandbox_only and a.expected_impact for a in multi.recommended_actions))

        first_action = multi.recommended_actions[0]
        approved = engine.decide_action(
            multi.incident_id,
            first_action.recommendation_id,
            decision="APPROVED",
            analyst="lead_analyst",
        )
        self.assertIsNotNone(approved)
        self.assertEqual(approved.status, "SIMULATED")

    def test_real_cicids_records_do_not_fabricate_ips(self):
        from aegis.correlation.scenarios import load_real_cicids_demo_flows
        flows = load_real_cicids_demo_flows()
        self.assertGreater(len(flows), 0)
        normalized = normalize_events(flows)
        for ev in normalized:
            self.assertEqual(ev.provenance, "real_cicids2017_csv")
            self.assertIsNone(ev.src_ip)
            self.assertIsNone(ev.dst_ip)

    def test_fastapi_correlation_endpoints_end_to_end(self):
        client = TestClient(app)
        reset_resp = client.post("/api/v1/correlation/reset")
        self.assertEqual(reset_resp.status_code, 200)

        load_resp = client.post("/api/v1/correlation/demo/load-scenario")
        self.assertEqual(load_resp.status_code, 200)
        self.assertGreater(load_resp.json()["metrics"]["incidents_created"], 0)

        for path in [
            "/api/v1/correlation/status",
            "/api/v1/correlation/events?limit=10",
            "/api/v1/correlation/clusters?limit=10",
            "/api/v1/correlation/stats",
            "/api/v1/correlation/incidents",
            "/api/v1/correlation/incidents/INC-0001",
            "/api/v1/correlation/incidents/INC-0001/graph",
            "/api/v1/correlation/incidents/INC-0001/timeline",
            "/api/v1/correlation/graph",
            "/api/v1/correlation/metrics",
            "/api/v1/correlation/mitre-catalog",
        ]:
            resp = client.get(path)
            self.assertEqual(resp.status_code, 200, f"Failed on {path}")


if __name__ == "__main__":
    unittest.main()
