"""Focused tests for standalone correlation ingestion and evaluation helpers."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis.correlation.dataset_io import load_dataset_records
from aegis.correlation.dedup import deduplicate_and_cluster
from aegis.correlation.engine import CorrelationEngine, _candidate_cluster_pairs
from aegis.correlation.mitre_tagger import tag_event_with_mitre
from aegis.correlation.normalizer import normalize_event, normalize_events


class TestCorrelationPipeline(unittest.TestCase):
    def test_dataset_loader_reads_csv_and_jsonl_records(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "unsw.csv"
            csv_path.write_text(
                "srcip,sport,dsport,attack_cat\n192.0.2.5,12345,80,Exploits\n",
                encoding="utf-8",
            )
            jsonl_path = Path(temp_dir) / "mordor.jsonl"
            jsonl_path.write_text(
                '{"EventID":4625,"Channel":"Security"}\n\n',
                encoding="utf-8",
            )
            csv_records = load_dataset_records(csv_path)
            jsonl_records = load_dataset_records(jsonl_path)

        self.assertEqual(csv_records[0]["attack_cat"], "Exploits")
        self.assertEqual(jsonl_records[0]["EventID"], 4625)

    def test_cicids_headers_and_unsw_epoch_timestamp_normalize(self):
        cicids = normalize_event(
            {
                "Timestamp": "2017-07-07 12:00:00",
                " Source IP": "192.0.2.10",
                " Destination IP": "198.51.100.20",
                " Destination Port": "443",
                " Label": "PortScan",
                " Flow Duration": "1000",
            }
        )
        unsw = normalize_event(
            {
                "srcip": "192.0.2.5",
                "sport": 12345,
                "dsport": 80,
                "attack_cat": "Exploits",
                "Stime": 1700000000,
            }
        )

        self.assertEqual(cicids.source.value, "network_flow")
        self.assertEqual(cicids.src_ip, "192.0.2.10")
        self.assertEqual(cicids.dst_ip, "198.51.100.20")
        self.assertEqual(cicids.dst_port, 443)
        self.assertEqual(unsw.timestamp.timestamp(), 1700000000)

    def test_cli_evaluates_external_unsw_csv_with_provenance(self):
        project_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "unsw.csv"
            csv_path.write_text(
                "srcip,sport,dsport,attack_cat,timestamp,ground_truth_stage\n"
                "192.0.2.5,12345,80,Exploits,2026-12-24T05:00:00Z,EXFILTRATION\n",
                encoding="utf-8",
            )
            report_path = Path(temp_dir) / "report.json"
            subprocess.run(
                [
                    sys.executable,
                    str(project_root / "scripts" / "evaluate_correlation.py"),
                    "--input",
                    str(csv_path),
                    "--dataset",
                    "unsw_nb15",
                    "--output",
                    str(report_path),
                ],
                cwd=project_root,
                check=True,
                capture_output=True,
                text=True,
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))

        metrics = report["metrics"]
        unsw = next(item for item in metrics["dataset_coverage"] if item["dataset"] == "UNSW-NB15")
        self.assertEqual(unsw["status"], "LOADED_EXTERNAL")
        self.assertEqual(unsw["record_count"], 1)
        self.assertEqual(metrics["attack_stage_recall"], 0.0)

    def test_candidate_generation_stays_sparse_for_distinct_users(self):
        events = normalize_events(
            [
                {
                    "event_id": f"auth-{index}",
                    "timestamp": "2026-12-24T05:00:00Z",
                    "source": "authentication",
                    "event_type": "auth_failed",
                    "user": f"user-{index}",
                }
                for index in range(1000)
            ]
        )
        for event in events:
            tag_event_with_mitre(event)
        clusters, _ = deduplicate_and_cluster(events)

        self.assertEqual(len(clusters), 1000)
        self.assertEqual(_candidate_cluster_pairs(clusters, 3600), set())

    def test_stage_recall_is_event_level_and_reports_external_dataset_coverage(self):
        result = CorrelationEngine().correlate(
            [
                {
                    "event_id": "unsw-mismatch-1",
                    "timestamp": "2026-12-24T05:00:00Z",
                    "srcip": "192.0.2.5",
                    "sport": 12345,
                    "dsport": 80,
                    "attack_cat": "Exploits",
                    "ground_truth_stage": "EXFILTRATION",
                }
            ],
            default_provenance="unsw_nb15_external",
        )
        metrics = result.metrics
        unsw = next(item for item in metrics.dataset_coverage if item.dataset == "UNSW-NB15")

        self.assertEqual(metrics.attack_stage_labeled_events, 1)
        self.assertEqual(metrics.attack_stage_events_detected, 0)
        self.assertEqual(metrics.attack_stage_recall, 0.0)
        self.assertEqual(unsw.status, "LOADED_EXTERNAL")
        self.assertEqual(unsw.record_count, 1)

    def test_external_cicids_file_is_not_mislabeled_as_bundled_real_data(self):
        result = CorrelationEngine().correlate(
            [
                {
                    "event_id": "external-cicids-1",
                    "timestamp": "2017-07-07T12:00:00Z",
                    "source": "network_flow",
                    "features": {"Destination Port": 443, "Flow Duration": 1000},
                    "label": "PortScan",
                    "data_provenance": "external_cicids2017_file",
                }
            ]
        )
        coverage = next(
            item for item in result.metrics.dataset_coverage if item.dataset == "CIC-IDS2017"
        )

        self.assertEqual(coverage.status, "LOADED_EXTERNAL")
        self.assertEqual(coverage.record_count, 1)
        self.assertIn("not independently verified", coverage.notes)


if __name__ == "__main__":
    unittest.main()
