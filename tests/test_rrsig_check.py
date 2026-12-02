import contextlib
import fcntl
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dns.zone
from prometheus_client.parser import text_string_to_metric_families

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files" / "bin"))
import rrsig_check


ZONE = """\
$ORIGIN example.
$TTL 86400
@ IN SOA ns.example. hostmaster.example. 1 3600 1800 604800 300
@ IN NS ns.example.
"""
SIGNATURES = """\
@ IN RRSIG SOA 8 1 86400 20300103000000 20290101000000 123 example. AA==
@ IN RRSIG NS 8 1 86400 20300101000000 20290101000000 123 example. AA==
@ IN RRSIG A 8 1 86400 20300102000000 20290101000000 123 example. AA==
"""


def parse_prometheus(text):
    families = list(text_string_to_metric_families(text))
    result = {}
    for family in families:
        if family.name in result:
            raise AssertionError(f"Duplicate metric family: {family.name}")
        if family.type != "gauge":
            raise AssertionError(f"Unexpected metric type: {family.name}: {family.type}")
        result[family.name] = family
    return result


def samples_by_labels(family):
    return {
        tuple(sorted(sample.labels.items())): sample.value
        for sample in family.samples
    }


class ZoneMetricsTest(unittest.TestCase):
    def test_parse_replaces_snapshot_on_each_call(self):
        zone = dns.zone.from_text(ZONE + SIGNATURES, origin="example.", relativize=False)
        metrics = rrsig_check.ZoneMetrics("example.", zone=zone)

        self.assertIsNone(metrics.snapshot)

        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])

        self.assertTrue(metrics.checked)
        snapshot = metrics.snapshot
        assert snapshot is not None
        self.assertEqual(snapshot.checked_at, 1893456000)
        self.assertEqual(snapshot.rrsig_total_count, 3)
        self.assertEqual(snapshot.rrsig_expiration_min, 1893456000)
        self.assertEqual(snapshot.rrsig_expiration_max, 1893628800)
        self.assertEqual(snapshot.rrsig_expire_count, 1)
        self.assertEqual(snapshot.expiring_days_counts, {2: 2, 3: 2})
        self.assertEqual(snapshot.expiring_ttl_counts, {1: 1, 2: 2})

        with patch.object(rrsig_check.time, "time", return_value=1893542401):
            metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])

        second_snapshot = metrics.snapshot
        assert second_snapshot is not None
        self.assertIsNot(second_snapshot, snapshot)
        self.assertEqual(second_snapshot.checked_at, 1893542401)
        self.assertEqual(second_snapshot.rrsig_total_count, 3)
        self.assertEqual(second_snapshot.rrsig_expire_count, 2)
        self.assertEqual(second_snapshot.expiring_days_counts, {2: 1, 3: 1})
        self.assertEqual(second_snapshot.expiring_ttl_counts, {1: 1, 2: 1})
        self.assertEqual(second_snapshot.rrsig_expiration_min, 1893456000)
        self.assertEqual(second_snapshot.rrsig_expiration_max, 1893628800)
        self.assertEqual(snapshot.rrsig_expire_count, 1)

        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            metrics.parse(days_thresholds=[1, 4], ttl_thresholds=[2, 3])

        snapshot = metrics.snapshot
        assert snapshot is not None
        self.assertEqual(snapshot.expiring_days_counts, {1: 1, 4: 2})
        self.assertEqual(snapshot.expiring_ttl_counts, {2: 2, 3: 2})

        metrics.zone = dns.zone.from_text(ZONE, origin="example.", relativize=False)
        metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])
        self.assertTrue(metrics.checked)
        snapshot = metrics.snapshot
        assert snapshot is not None
        self.assertEqual(snapshot.rrsig_total_count, 0)
        self.assertEqual(snapshot.rrsig_expire_count, 0)
        self.assertEqual(snapshot.expiring_days_counts, {2: 0, 3: 0})
        self.assertEqual(snapshot.expiring_ttl_counts, {1: 0, 2: 0})
        self.assertIsNone(snapshot.rrsig_expiration_min)
        self.assertIsNone(snapshot.rrsig_expiration_max)

    def test_parse_requires_a_zone(self):
        metrics = rrsig_check.ZoneMetrics("example.", checked=True)
        with self.assertRaisesRegex(ValueError, "No zone available to parse"):
            metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])
        self.assertFalse(metrics.checked)
        self.assertIsNone(metrics.snapshot)

    def test_failed_parse_preserves_last_successful_snapshot(self):
        zone = dns.zone.from_text(ZONE, origin="example.", relativize=False)
        metrics = rrsig_check.ZoneMetrics("example.", zone=zone)
        metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])
        snapshot = metrics.snapshot
        assert snapshot is not None
        metrics.zone = None

        with self.assertRaisesRegex(ValueError, "No zone available to parse"):
            metrics.parse(days_thresholds=[5, 6], ttl_thresholds=[3, 4])

        self.assertFalse(metrics.checked)
        self.assertIs(metrics.snapshot, snapshot)
        self.assertEqual(snapshot.expiring_days_counts, {2: 0, 3: 0})
        self.assertEqual(snapshot.expiring_ttl_counts, {1: 0, 2: 0})

    def test_failed_iteration_preserves_last_successful_snapshot(self):
        zone = dns.zone.from_text(ZONE + SIGNATURES, origin="example.", relativize=False)
        metrics = rrsig_check.ZoneMetrics("example.", zone=zone)
        metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])
        snapshot = metrics.snapshot
        assert snapshot is not None

        first_signature = next(
            record for record in zone.iterate_rdatas()
            if record[2].rdtype == dns.rdatatype.RRSIG
        )

        def broken_records():
            yield first_signature
            raise RuntimeError("iteration failed")

        with patch.object(zone, "iterate_rdatas", side_effect=broken_records):
            with self.assertRaisesRegex(RuntimeError, "iteration failed"):
                metrics.parse(days_thresholds=[5, 6], ttl_thresholds=[3, 4])

        self.assertFalse(metrics.checked)
        self.assertIs(metrics.snapshot, snapshot)
        self.assertEqual(snapshot.rrsig_total_count, 3)
        self.assertEqual(set(snapshot.expiring_days_counts), {2, 3})
        self.assertEqual(set(snapshot.expiring_ttl_counts), {1, 2})

    def test_prometheus_text_has_cumulative_unexpired_counts(self):
        zone = dns.zone.from_text(ZONE + SIGNATURES, origin="example.", relativize=False)
        metrics = rrsig_check.ZoneMetrics("example.", zone=zone)
        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            metrics.parse(days_thresholds=[1, 3], ttl_thresholds=[1, 2])

        text = metrics.to_prometheus()
        families = parse_prometheus(text)
        expected = {
            "dns_rrsig_count": {(("zone", "example."),): 3},
            "dns_rrsig_expiring_days_count": {
                (("days", "1"), ("zone", "example.")): 1,
                (("days", "3"), ("zone", "example.")): 2,
            },
            "dns_rrsig_expiring_ttl_count": {
                (("ttls", "1"), ("zone", "example.")): 1,
                (("ttls", "2"), ("zone", "example.")): 2,
            },
            "dns_rrsig_expired_count": {(("zone", "example."),): 1},
            "dns_rrsig_earliest_expiration_timestamp_seconds": {
                (("zone", "example."),): 1893456000,
            },
            "dns_rrsig_check_success": {(("zone", "example."),): 1},
            "dns_rrsig_check_timestamp_seconds": {(("zone", "example."),): 1893456000},
        }
        self.assertEqual(set(families), set(expected))
        for name, samples in expected.items():
            self.assertEqual(samples_by_labels(families[name]), samples)
            self.assertEqual(families[name].documentation, rrsig_check.PROMETHEUS_METRICS[name][0])
            self.assertTrue(all(sample.timestamp is None for sample in families[name].samples))
        self.assertTrue(text.endswith("\n"))

    def test_prometheus_three_thresholds_are_cumulative(self):
        zone = dns.zone.from_text(ZONE + SIGNATURES, origin="example.", relativize=False)
        metrics = rrsig_check.ZoneMetrics("example.", zone=zone)
        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            metrics.parse(days_thresholds=[7, 1, 2, 1], ttl_thresholds=[3, 1, 2, 1])
        families = parse_prometheus(metrics.to_prometheus())
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_days_count"]), {
            (("days", "1"), ("zone", "example.")): 1,
            (("days", "2"), ("zone", "example.")): 2,
            (("days", "7"), ("zone", "example.")): 2,
        })
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_ttl_count"]), {
            (("ttls", "1"), ("zone", "example.")): 1,
            (("ttls", "2"), ("zone", "example.")): 2,
            (("ttls", "3"), ("zone", "example.")): 2,
        })

    def test_prometheus_no_snapshot_and_failed_recheck(self):
        metrics = rrsig_check.ZoneMetrics("example.")
        families = parse_prometheus(metrics.to_prometheus())
        self.assertEqual(set(families), {"dns_rrsig_check_success"})
        self.assertEqual(
            samples_by_labels(families["dns_rrsig_check_success"]),
            {(("zone", "example."),): 0},
        )
        metrics.zone = dns.zone.from_text(ZONE, origin="example.", relativize=False)
        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])
        metrics.zone = None
        with self.assertRaises(ValueError):
            metrics.parse(days_thresholds=[2, 4], ttl_thresholds=[2, 4])
        families = parse_prometheus(metrics.to_prometheus())
        self.assertEqual(samples_by_labels(families["dns_rrsig_check_success"]), {(("zone", "example."),): 0})
        self.assertEqual(samples_by_labels(families["dns_rrsig_count"]), {(("zone", "example."),): 0})
        self.assertEqual(samples_by_labels(families["dns_rrsig_check_timestamp_seconds"]), {(("zone", "example."),): 1893456000})
        self.assertNotIn("dns_rrsig_earliest_expiration_timestamp_seconds", families)

    def test_prometheus_equal_thresholds_and_escaped_labels(self):
        zone = dns.zone.from_text(ZONE + SIGNATURES, origin="example.", relativize=False)
        metrics = rrsig_check.ZoneMetrics('example"\\\n', zone=zone)
        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            metrics.parse(days_thresholds=[1, 1], ttl_thresholds=[1, 1])
        families = parse_prometheus(metrics.to_prometheus())
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_days_count"]), {(("days", "1"), ("zone", metrics.zone_name)): 1})
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_ttl_count"]), {(("ttls", "1"), ("zone", metrics.zone_name)): 1})

    def test_prometheus_ttl_counts_use_each_record_ttl(self):
        signatures = """\
one 3600 IN RRSIG A 8 2 3600 20300101013000 20290101000000 123 example. AA==
two 7200 IN RRSIG A 8 2 7200 20300101013000 20290101000000 123 example. AA==
"""
        zone = dns.zone.from_text(ZONE + signatures, origin="example.", relativize=False)
        metrics = rrsig_check.ZoneMetrics("example.", zone=zone)
        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            metrics.parse(days_thresholds=[1, 3], ttl_thresholds=[1, 2])
        families = parse_prometheus(metrics.to_prometheus())
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_ttl_count"]), {
            (("ttls", "1"), ("zone", "example.")): 1,
            (("ttls", "2"), ("zone", "example.")): 2,
        })

    def test_prometheus_multiple_zones_and_duplicate_zone(self):
        zone = dns.zone.from_text(ZONE, origin="example.", relativize=False)
        first = rrsig_check.ZoneMetrics("first.", zone=zone)
        second = rrsig_check.ZoneMetrics("second.", zone=zone)
        for metrics in (first, second):
            metrics.parse(days_thresholds=[2, 3], ttl_thresholds=[1, 2])
        text = rrsig_check.prometheus_text([first, second])
        self.assertEqual(text.count("# TYPE dns_rrsig_count gauge\n"), 1)
        families = parse_prometheus(text)
        self.assertEqual(samples_by_labels(families["dns_rrsig_count"]), {
            (("zone", "first."),): 0,
            (("zone", "second."),): 0,
        })
        self.assertEqual(rrsig_check.prometheus_text([]), "")
        with self.assertRaisesRegex(ValueError, "Duplicate zone"):
            rrsig_check.prometheus_text([first, first])

    def test_prometheus_mixed_zone_states_share_gauges(self):
        zone = dns.zone.from_text(ZONE + SIGNATURES, origin="example.", relativize=False)
        first = rrsig_check.ZoneMetrics("first.", zone=zone)
        second = rrsig_check.ZoneMetrics("second.", zone=zone)
        unchecked = rrsig_check.ZoneMetrics("unchecked.")
        with patch.object(rrsig_check.time, "time", return_value=1893456000):
            first.parse(days_thresholds=[1, 3], ttl_thresholds=[1, 2])
            second.parse(days_thresholds=[2, 4], ttl_thresholds=[2, 3])
        second.zone = None
        with self.assertRaises(ValueError):
            second.parse(days_thresholds=[5], ttl_thresholds=[5])

        text = rrsig_check.prometheus_text([unchecked, first, second])
        families = parse_prometheus(text)
        self.assertEqual(samples_by_labels(families["dns_rrsig_check_success"]), {
            (("zone", "unchecked."),): 0,
            (("zone", "first."),): 1,
            (("zone", "second."),): 0,
        })
        self.assertEqual(samples_by_labels(families["dns_rrsig_count"]), {
            (("zone", "first."),): 3,
            (("zone", "second."),): 3,
        })
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_days_count"]), {
            (("days", "1"), ("zone", "first.")): 1,
            (("days", "3"), ("zone", "first.")): 2,
            (("days", "2"), ("zone", "second.")): 2,
            (("days", "4"), ("zone", "second.")): 2,
        })

    def test_prometheus_rejects_checked_zone_without_snapshot(self):
        metrics = rrsig_check.ZoneMetrics("example.", checked=True)
        with self.assertRaisesRegex(ValueError, "Checked zone has no metrics snapshot"):
            metrics.to_prometheus()


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.path = Path(self.temp_dir.name) / "config.json"
        self.data = {
            "tsig": {"name": "key.", "data": "c2VjcmV0", "algo": "hmac-sha256"},
            "zones": {
                "example.": {"signer_policy": "default"},
                "signed-falsey.": {"signer_policy": None},
                "unsigned.": {},
            },
            "servers": ["192.0.2.1", "192.0.2.2"],
        }

    def test_from_json_file_selects_signed_zones_and_stores_source(self):
        self.path.write_text(json.dumps(self.data), encoding="utf-8")
        with self.assertLogs(rrsig_check.logger, level="WARNING") as logs:
            config = rrsig_check.Config.from_json_file(self.path)
        self.assertEqual(config.config_path, self.path)
        self.assertEqual(config.zones, ["example.", "signed-falsey."])
        self.assertEqual(config.servers, ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(
            (config.tsig.name, config.tsig.data, config.tsig.algo),
            ("key.", "c2VjcmV0", "hmac-sha256"),
        )
        self.assertIn("unsigned.", "\n".join(logs.output))

    def test_from_json_file_accepts_empty_zones(self):
        self.data["zones"] = {}
        self.path.write_text(json.dumps(self.data), encoding="utf-8")
        config = rrsig_check.Config.from_json_file(self.path)
        self.assertEqual(config.config_path, self.path)
        self.assertEqual(config.zones, [])

    def test_from_json_file_accepts_ipv6_master(self):
        self.data["servers"] = ["2001:db8::1"]
        self.path.write_text(json.dumps(self.data), encoding="utf-8")
        self.assertEqual(rrsig_check.Config.from_json_file(self.path).servers, ["2001:db8::1"])

    def test_from_json_file_rejects_invalid_json_and_config(self):
        self.path.write_text("{", encoding="utf-8")
        with self.assertRaises(json.JSONDecodeError):
            rrsig_check.Config.from_json_file(self.path)
        invalid_configs = [
            [],
            {},
            {**self.data, "zones": {"example.": []}},
            {**self.data, "servers": []},
            {**self.data, "servers": [None]},
            {**self.data, "servers": ["ns.example."]},
            {**self.data, "servers": ["999.1.1.1"]},
            {**self.data, "tsig": {}},
            {**self.data, "tsig": {"data": "c2VjcmV0", "algo": "hmac-sha256"}},
            {**self.data, "tsig": {"name": "key.", "algo": "hmac-sha256"}},
            {**self.data, "tsig": {"name": ".", "data": "c2VjcmV0", "algo": "hmac-sha256"}},
            {**self.data, "tsig": {"name": "key.", "data": "!!!!", "algo": "hmac-sha256"}},
            {**self.data, "tsig": {"name": "key.", "data": "é", "algo": "hmac-sha256"}},
            {**self.data, "tsig": {"name": "key.", "data": "c2VjcmV0", "algo": "bad..name"}},
            {**self.data, "tsig": {"name": "key.", "data": "c2VjcmV0", "algo": "unknown"}},
            {**self.data, "tsig": {"name": "bad..name", "data": "c2VjcmV0", "algo": "hmac-sha256"}},
            {**self.data, "zones": {"bad..name": {}}},
        ]
        for invalid in invalid_configs:
            self.path.write_text(json.dumps(invalid), encoding="utf-8")
            with self.subTest(config=invalid), self.assertRaises(ValueError):
                rrsig_check.Config.from_json_file(self.path)

    def test_from_json_file_rejects_missing_file_and_invalid_utf8(self):
        with self.assertRaises(FileNotFoundError):
            rrsig_check.Config.from_json_file(self.path)
        self.path.write_bytes(b"\xff")
        with self.assertRaises(UnicodeDecodeError):
            rrsig_check.Config.from_json_file(self.path)


class ThresholdArgumentsTest(unittest.TestCase):
    def parse_args(self, *args):
        with patch.object(sys, "argv", ["rrsig_check", *args]):
            return rrsig_check.get_args()

    def test_defaults(self):
        args = self.parse_args()
        self.assertEqual(args.days_threshold, [2, 3])
        self.assertEqual(args.ttl_threshold, [1, 2])
        self.assertEqual((args.transfer_timeout, args.transfer_lifetime, args.run_timeout), (10, 120, 600))

    def test_explicit_values_replace_defaults_and_are_sorted_and_unique(self):
        args = self.parse_args(
            "--days-threshold", "7", "--days-threshold", "1",
            "--days-threshold", "7", "--ttl-threshold", "3",
            "--ttl-threshold", "1", "--ttl-threshold", "2",
        )
        self.assertEqual(args.days_threshold, [1, 7])
        self.assertEqual(args.ttl_threshold, [1, 2, 3])
        self.assertEqual(self.parse_args("--days-threshold", "1").ttl_threshold, [1, 2])
        self.assertEqual(self.parse_args("--ttl-threshold", "3").days_threshold, [2, 3])

    def test_invalid_values_produce_argparse_error(self):
        for option in ("--days-threshold", "--ttl-threshold", "--transfer-timeout",
                       "--transfer-lifetime", "--run-timeout"):
            for value in ("0", "-1", "abc", "1,2"):
                with self.subTest(option=option, value=value):
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as exc:
                        self.parse_args(option, value)
                    self.assertEqual(exc.exception.code, 2)
                    self.assertIn(option, stderr.getvalue())


class PrometheusTextfileTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.directory = Path(self.temp_dir.name)
        self.config_path = self.directory / "config.json"
        self.config_path.write_text(json.dumps({
            "tsig": {"name": "key.", "data": "c2VjcmV0", "algo": "hmac-sha256"},
            "zones": {
                "example.": {"signer_policy": "default"},
                "failed.": {"signer_policy": "default"},
                "unsigned.": {},
            },
            "servers": ["192.0.2.1"],
        }))
        self.zone = dns.zone.from_text(
            ZONE + SIGNATURES, origin="example.", relativize=False
        )
        self.path = self.directory / "rrsig_check.prom"
        self.status_path = self.directory / "rrsig_check_run.prom"
        self.lock_path = self.directory / "check.lock"

    def run_main(self, *args):
        def transfer(zone_name, server, tsig, *, timeout, lifetime):
            if zone_name == "failed.":
                raise dns.exception.Timeout("timed out")
            return self.zone

        argv = ["rrsig_check", "--config", str(self.config_path),
                "--textfile-dir", str(self.directory), "--lock-file", str(self.lock_path), *args]
        with patch.object(sys, "argv", argv), \
             patch.object(rrsig_check, "axfr", side_effect=transfer), \
             patch.object(rrsig_check.time, "time", return_value=1893456000):
            return rrsig_check.main()

    def test_writes_success_and_failed_zones(self):
        self.path.write_text("obsolete data\n")
        with self.assertLogs(rrsig_check.logger, level="ERROR"):
            self.assertEqual(self.run_main("--prometheus"), 1)

        families = parse_prometheus(self.path.read_text())
        self.assertEqual(samples_by_labels(families["dns_rrsig_check_success"]), {
            (("zone", "example."),): 1,
            (("zone", "failed."),): 0,
        })
        self.assertEqual(samples_by_labels(families["dns_rrsig_count"]), {
            (("zone", "example."),): 3,
        })
        self.assertEqual(
            samples_by_labels(families["dns_rrsig_check_timestamp_seconds"]),
            {(("zone", "example."),): 1893456000},
        )
        self.assertEqual(
            set(path.name for path in self.directory.iterdir()),
            {"config.json", "rrsig_check.prom", "rrsig_check_run.prom", "check.lock"},
        )
        status = parse_prometheus(self.status_path.read_text())
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 0})
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_selected_zones"]), {(): 2})

    def test_no_write_without_prometheus(self):
        self.path.write_text("unchanged\n")
        with self.assertLogs(rrsig_check.logger, level="ERROR"):
            self.assertEqual(self.run_main(), 1)
        self.assertEqual(self.path.read_text(), "unchanged\n")

    def test_successful_transfer_writes_and_returns_zero(self):
        config = json.loads(self.config_path.read_text())
        del config["zones"]["failed."]
        self.config_path.write_text(json.dumps(config))
        self.assertEqual(self.run_main("--prometheus"), 0)
        families = parse_prometheus(self.path.read_text())
        self.assertEqual(samples_by_labels(families["dns_rrsig_check_success"]), {
            (("zone", "example."),): 1,
        })
        status = parse_prometheus(self.status_path.read_text())
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 1})
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_timestamp_seconds"]), {(): 1893456000})

    def test_main_uses_configured_servers_and_tsig(self):
        config = json.loads(self.config_path.read_text())
        config["zones"] = {"example.": {"signer_policy": "default"}}
        config["servers"] = ["192.0.2.1", "192.0.2.2"]
        self.config_path.write_text(json.dumps(config))
        transfers = []

        def transfer(zone_name, server, tsig, *, timeout, lifetime):
            transfers.append((zone_name, server, tsig.name, tsig.data, tsig.algo))
            if server == "192.0.2.1":
                raise dns.exception.Timeout("timed out")
            return self.zone

        argv = ["rrsig_check", "--config", str(self.config_path), "--lock-file", str(self.lock_path)]
        with patch.object(sys, "argv", argv), \
             patch.object(rrsig_check, "axfr", side_effect=transfer):
            self.assertEqual(rrsig_check.main(), 0)
        self.assertEqual(transfers, [
            ("example.", "192.0.2.1", "key.", "c2VjcmV0", "hmac-sha256"),
            ("example.", "192.0.2.2", "key.", "c2VjcmV0", "hmac-sha256"),
        ])

    def test_custom_thresholds_are_written_to_textfile(self):
        config = json.loads(self.config_path.read_text())
        del config["zones"]["failed."]
        self.config_path.write_text(json.dumps(config))
        self.assertEqual(self.run_main(
            "--prometheus", "--days-threshold", "7", "--days-threshold", "1",
            "--days-threshold", "2", "--ttl-threshold", "1",
            "--ttl-threshold", "2", "--ttl-threshold", "3",
        ), 0)
        families = parse_prometheus(self.path.read_text())
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_days_count"]), {
            (("days", "1"), ("zone", "example.")): 1,
            (("days", "2"), ("zone", "example.")): 2,
            (("days", "7"), ("zone", "example.")): 2,
        })
        self.assertEqual(samples_by_labels(families["dns_rrsig_expiring_ttl_count"]), {
            (("ttls", "1"), ("zone", "example.")): 1,
            (("ttls", "2"), ("zone", "example.")): 2,
            (("ttls", "3"), ("zone", "example.")): 2,
        })

    def test_missing_textfile_directory_reports_error(self):
        self.directory = self.directory / "missing"
        with self.assertLogs(rrsig_check.logger, level="ERROR") as logs:
            self.assertEqual(self.run_main("--prometheus"), 1)
        self.assertIn("Failed to write Prometheus textfile", "\n".join(logs.output))
        self.assertFalse(self.directory.exists())

    def test_write_failure_reports_error_and_preserves_old_file(self):
        self.path.write_text("old data\n")
        with patch("prometheus_client.exposition.os.rename",
                   side_effect=OSError("rename failed")), \
             self.assertLogs(rrsig_check.logger, level="ERROR") as logs:
            self.assertEqual(self.run_main("--prometheus"), 1)
        self.assertIn("Failed to write Prometheus textfile", "\n".join(logs.output))
        self.assertEqual(self.path.read_text(), "old data\n")
        self.assertEqual(
            set(path.name for path in self.directory.iterdir()),
            {"config.json", "rrsig_check.prom", "check.lock"},
        )

    def test_invalid_config_does_not_replace_textfile(self):
        self.config_path.write_text("invalid json")
        self.path.write_text("old data\n")
        with self.assertLogs(rrsig_check.logger, level="ERROR"):
            self.assertEqual(self.run_main("--prometheus"), 1)
        self.assertEqual(self.path.read_text(), "old data\n")
        status = parse_prometheus(self.status_path.read_text())
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 0})
        self.assertNotIn("dns_rrsig_run_selected_zones", status)

    def test_no_signed_zones_replaces_textfile(self):
        config = json.loads(self.config_path.read_text())
        config["zones"] = {"unsigned.": {}}
        self.config_path.write_text(json.dumps(config))
        self.path.write_text("old data\n")
        self.assertEqual(self.run_main("--prometheus"), 0)
        self.assertEqual(self.path.read_text(), "")
        status = parse_prometheus(self.status_path.read_text())
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 1})
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_selected_zones"]), {(): 0})

    def test_overlapping_run_does_not_change_metrics(self):
        self.path.write_text("unchanged\n")
        with self.lock_path.open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertLogs(rrsig_check.logger, level="ERROR"):
                self.assertEqual(self.run_main("--prometheus"), 1)
        self.assertEqual(self.path.read_text(), "unchanged\n")
        self.assertFalse(self.status_path.exists())

    def test_deadline_caps_transfers_and_marks_remaining_zones_failed(self):
        config = json.loads(self.config_path.read_text())
        config["zones"] = {
            "example.": {"signer_policy": "default"},
            "other.": {"signer_policy": "default"},
        }
        self.config_path.write_text(json.dumps(config))
        argv = ["rrsig_check", "--config", str(self.config_path), "--prometheus",
                "--textfile-dir", str(self.directory), "--lock-file", str(self.lock_path),
                "--run-timeout", "10", "--transfer-timeout", "8",
                "--transfer-lifetime", "20"]
        with patch.object(sys, "argv", argv), \
             patch.object(rrsig_check.time, "monotonic", side_effect=[100, 103, 111]), \
             patch.object(rrsig_check, "axfr", return_value=self.zone) as transfer, \
             self.assertLogs(rrsig_check.logger, level="ERROR"):
            self.assertEqual(rrsig_check.main(), 1)
        transfer.assert_called_once()
        self.assertEqual(transfer.call_args.kwargs, {"timeout": 7, "lifetime": 7})
        families = parse_prometheus(self.path.read_text())
        self.assertEqual(samples_by_labels(families["dns_rrsig_check_success"]), {
            (("zone", "example."),): 1, (("zone", "other."),): 0,
        })
        status = parse_prometheus(self.status_path.read_text())
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 0})

    def test_last_zone_scan_can_finish_after_deadline(self):
        config = json.loads(self.config_path.read_text())
        config["zones"] = {"example.": {"signer_policy": "default"}}
        self.config_path.write_text(json.dumps(config))
        argv = ["rrsig_check", "--config", str(self.config_path), "--prometheus",
                "--textfile-dir", str(self.directory), "--lock-file", str(self.lock_path),
                "--run-timeout", "10"]
        clock = [100]
        original_parse = rrsig_check.ZoneMetrics.parse

        def finish_after_deadline(metrics, *args, **kwargs):
            original_parse(metrics, *args, **kwargs)
            clock[0] = 111

        with patch.object(sys, "argv", argv), \
             patch.object(rrsig_check.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(rrsig_check, "axfr", return_value=self.zone), \
             patch.object(rrsig_check.ZoneMetrics, "parse", new=finish_after_deadline):
            self.assertEqual(rrsig_check.main(), 0)
        status = parse_prometheus(self.status_path.read_text())
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 1})

    def test_transferred_zone_is_released_before_export(self):
        config = json.loads(self.config_path.read_text())
        config["zones"] = {"example.": {"signer_policy": "default"}}
        self.config_path.write_text(json.dumps(config))
        original = rrsig_check.prometheus_registry

        def inspect_zones(zones):
            self.assertTrue(all(zone.zone is None for zone in zones))
            return original(zones)

        with patch.object(rrsig_check, "prometheus_registry", side_effect=inspect_zones):
            self.assertEqual(self.run_main("--prometheus"), 0)

    def test_status_write_failure_returns_error(self):
        config = json.loads(self.config_path.read_text())
        config["zones"] = {"example.": {"signer_policy": "default"}}
        self.config_path.write_text(json.dumps(config))
        with patch.object(rrsig_check, "write_run_status", side_effect=OSError("write failed")), \
             self.assertLogs(rrsig_check.logger, level="ERROR") as logs:
            self.assertEqual(self.run_main("--prometheus"), 1)
        self.assertIn("Failed to write Prometheus run status", "\n".join(logs.output))
        self.assertTrue(self.path.exists())

    def test_zone_write_failure_still_writes_failed_run_status(self):
        config = json.loads(self.config_path.read_text())
        config["zones"] = {"example.": {"signer_policy": "default"}}
        self.config_path.write_text(json.dumps(config))
        original_write = rrsig_check.write_to_textfile

        def write(path, registry):
            if path == str(self.path):
                raise OSError("zone write failed")
            return original_write(path, registry)

        with patch.object(rrsig_check, "write_to_textfile", side_effect=write), \
             self.assertLogs(rrsig_check.logger, level="ERROR"):
            self.assertEqual(self.run_main("--prometheus"), 1)
        status = parse_prometheus(self.status_path.read_text())
        self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 0})

    def test_lock_symlink_is_rejected(self):
        self.lock_path.symlink_to(self.config_path)
        with self.assertLogs(rrsig_check.logger, level="ERROR") as logs:
            self.assertEqual(self.run_main("--prometheus"), 1)
        self.assertIn("Failed to acquire RRSIG check lock", "\n".join(logs.output))
        self.assertFalse(self.path.exists())


class CommandLineTest(unittest.TestCase):
    def test_empty_config_writes_success_metrics(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            config = directory / "config.json"
            config.write_text(json.dumps({
                "zones": {},
                "servers": ["192.0.2.1"],
                "tsig": {
                    "name": "key.", "data": "c2VjcmV0", "algo": "hmac-sha256"
                },
            }), encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable, rrsig_check.__file__, "--config", str(config),
                    "--prometheus", "--textfile-dir", str(directory),
                    "--lock-file", str(directory / "check.lock"),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((directory / "rrsig_check.prom").read_text(), "")
            status = parse_prometheus((directory / "rrsig_check_run.prom").read_text())
            self.assertEqual(samples_by_labels(status["dns_rrsig_run_success"]), {(): 1})
            self.assertEqual(samples_by_labels(status["dns_rrsig_run_selected_zones"]), {(): 0})


class TransferTest(unittest.TestCase):
    def test_axfr_passes_time_limits_to_dnspython(self):
        tsig = rrsig_check.Tsig(name="key.", data="c2VjcmV0", algo="hmac-sha256")
        with patch.object(rrsig_check.dns.query, "inbound_xfr") as transfer:
            zone = rrsig_check.axfr(
                "example.", "192.0.2.1", tsig, timeout=3.5, lifetime=7
            )
        self.assertEqual(transfer.call_args.args, ("192.0.2.1", zone))
        self.assertEqual(transfer.call_args.kwargs["timeout"], 3.5)
        self.assertEqual(transfer.call_args.kwargs["lifetime"], 7)
        self.assertIn("query", transfer.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
