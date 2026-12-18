import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sample_event(index):
    return {
        "event_id": f"urn:test:event:{index}",
        "timestamp": "2026-01-01T00:00:00Z",
        "sensor_id": "sensor/test",
        "event_type": "sensor_reading",
        "payload": {"value": index},
        "calibration_status": "unknown",
        "battery_level": None,
        "source_label": "measured",
        "source_id": "test",
    }


class JournalVerificationTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.blocks = main.seal([sample_event(i) for i in range(1, 6)], self.key)

    def test_fresh_chain_passes(self):
        self.assertEqual([], main.verify(self.blocks, self.key.public_key()))

    def test_payload_change_is_detected(self):
        altered = json.loads(json.dumps(self.blocks))
        altered[1]["event"]["payload"]["value"] = 999
        codes = {item["code"] for item in main.verify(altered, self.key.public_key())}
        self.assertTrue({"hash", "signature"}.issubset(codes))

    def test_deleted_segment_is_detected(self):
        altered = self.blocks[:1] + self.blocks[3:]
        codes = {item["code"] for item in main.verify(altered, self.key.public_key())}
        self.assertTrue({"sequence", "chain_link"}.issubset(codes))

    def test_replayed_block_is_detected(self):
        altered = self.blocks[:2] + [self.blocks[1]] + self.blocks[2:]
        codes = {item["code"] for item in main.verify(altered, self.key.public_key())}
        self.assertTrue({"sequence", "chain_link"}.issubset(codes))

    def test_malformed_signature_does_not_crash(self):
        altered = json.loads(json.dumps(self.blocks))
        altered[0]["signature_ed25519"] = "not base64!"
        issues = main.verify(altered, self.key.public_key())
        self.assertIn("signature", {item["code"] for item in issues})

    def test_empty_log_is_invalid(self):
        self.assertEqual("empty_log", main.verify([], self.key.public_key())[0]["code"])

    def test_circular_buffer_evicts_oldest_and_keeps_verifiable_anchor(self):
        ring = main.CircularAuditBuffer(3)
        for block in self.blocks:
            ring.append(block, self.key.public_key())
        self.assertEqual(3, len(ring))
        self.assertEqual(2, ring.evicted_records)
        self.assertEqual(3, ring.anchor_seq)
        self.assertEqual([], ring.verify_window(self.key.public_key()))
        self.assertEqual([3, 4, 5], [block["seq"] for block in ring.snapshot()])

    def test_circular_buffer_rejects_out_of_order_block(self):
        ring = main.CircularAuditBuffer(3)
        with self.assertRaises(main.ProjectError):
            ring.append(self.blocks[1], self.key.public_key())

    def test_circular_buffer_detects_tampering_during_append(self):
        ring = main.CircularAuditBuffer(3)
        altered = json.loads(json.dumps(self.blocks[0]))
        altered["event"]["payload"]["value"] = -1
        with self.assertRaises(main.ProjectError):
            ring.append(altered, self.key.public_key())

    def test_hash_field_tampering_is_reported(self):
        altered = json.loads(json.dumps(self.blocks))
        altered[0]["hash"] = "f" * 64
        codes = {item["code"] for item in main.verify(altered, self.key.public_key())}
        self.assertIn("hash", codes)
        self.assertIn("chain_link", codes)

    def test_saved_key_fingerprint_can_be_pinned(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            public = self.key.public_key()
            (out / "public_key.pem").write_bytes(public.public_bytes(
                main.serialization.Encoding.PEM, main.serialization.PublicFormat.SubjectPublicKeyInfo))
            (out / "signed_log.jsonl").write_text(
                "".join(json.dumps(block) + "\n" for block in self.blocks), encoding="utf-8")
            fingerprint = main.public_key_fingerprint(public)
            result = main.verify_saved(out, expected_key_fingerprint=fingerprint)
            self.assertTrue(result["valid"])
            self.assertTrue(result["public_key_pinned_out_of_band"])
            with self.assertRaises(main.ProjectError):
                main.verify_saved(out, expected_key_fingerprint="0" * 64)


class DatasetInputTests(unittest.TestCase):
    def write_single_row(self, timestamp, payload="{}"):
        temp = tempfile.TemporaryDirectory()
        path = Path(temp.name) / "one.csv"
        path.write_text(
            "event_id,timestamp,sensor_id,event_type,payload,calibration_status,battery_level,source_label,source_id\n"
            f"e1,{timestamp},test,sensor_reading,\"{payload.replace(chr(34), chr(34) * 2)}\",unknown,,measured,test\n",
            encoding="utf-8",
        )
        return temp, path

    def test_missing_columns_are_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.csv"
            path.write_text("uuid,timestamp\n1,2026-01-01\n", encoding="utf-8")
            with self.assertRaises(main.ProjectError):
                main.read_events(path)

    def test_real_dataset_structure(self):
        events, labels = main.read_events(main.DEFAULT_SOURCE)
        self.assertEqual(2215, len(events))
        self.assertEqual(2215, labels["measured"])
        self.assertEqual("Empatica E4 / participant S01", events[0]["sensor_id"])
        self.assertTrue(events[0]["timestamp"].endswith("Z"))
        self.assertIn("heart_rate_bpm", events[0]["payload"])
        self.assertIn("acceleration_g", events[0]["payload"])
        self.assertEqual("WearableEvent", events[0]["@type"])
        self.assertIsNone(events[0]["battery_level"])

    def test_required_device_event_examples_are_explicitly_synthetic(self):
        events, _ = main.read_events(main.DEFAULT_SOURCE)
        examples = main.synthetic_event_examples(events[0])
        self.assertEqual(
            {"geofence_violation", "bracelet_removed", "stress_critical", "time_sync_failure"},
            {event["event_type"] for event in examples},
        )
        self.assertTrue(all(event["source_label"] == "synthetic_demo" for event in examples))
        self.assertTrue(all(event["source_id"] == "synthetic-demo" for event in examples))

    def test_invalid_timestamp_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.csv"
            path.write_text("event_id,timestamp,sensor_id,event_type,payload,calibration_status,battery_level,source_label,source_id\ne1,not-a-date,test,sensor_reading,{},unknown,,measured,test\n", encoding="utf-8")
            with self.assertRaises(main.ProjectError):
                main.read_events(path)

    def test_timestamp_must_include_utc_zone(self):
        for timestamp in ("2026-01-01T00:00:00", "2026-01-01T03:00:00+03:00"):
            with self.subTest(timestamp=timestamp):
                temp, path = self.write_single_row(timestamp)
                try:
                    with self.assertRaises(main.ProjectError):
                        main.read_events(path)
                finally:
                    temp.cleanup()

    def test_utc_offset_is_written_as_z(self):
        temp, path = self.write_single_row("2026-01-01T00:00:00+00:00")
        with temp:
            events, _ = main.read_events(path)
            self.assertEqual(events[0]["timestamp"], "2026-01-01T00:00:00Z")

    def test_duplicate_payload_key_is_rejected(self):
        temp, path = self.write_single_row("2026-01-01T00:00:00Z", '{"value":1,"value":2}')
        with temp, self.assertRaises(main.ProjectError):
            main.read_events(path)

    def test_nonstandard_nan_payload_is_rejected(self):
        temp, path = self.write_single_row("2026-01-01T00:00:00Z", "{\"value\":NaN}")
        try:
            with self.assertRaises(main.ProjectError):
                main.read_events(path)
        finally:
            temp.cleanup()



class ExtraTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.blocks = main.seal([sample_event(i) for i in range(3)], self.key)

    def test_three_records(self):
        cases, examples = main._scenario_results(self.blocks, self.key)
        self.assertEqual(len(cases), 4)
        self.assertTrue(all(case["detected"] for case in cases.values()))
        self.assertEqual(examples[1]["deleted_seq"], [2])
        self.assertFalse(main.verify(self.blocks, self.key.public_key()))

    def test_timestamp_attack_always_changes_time(self):
        events = [sample_event(i) for i in range(3)]
        events[1]["timestamp"] = "2000-01-01T00:00:00Z"
        cases, _ = main._scenario_results(main.seal(events, self.key), self.key)
        self.assertTrue(cases["подмена времени"]["detected"])

    def test_extra_unsigned_field(self):
        self.blocks[0]["extra"] = 1
        self.assertEqual(main.verify(self.blocks, self.key.public_key())[0]["code"], "fields")

    def test_duplicate_field(self):
        with self.assertRaises(ValueError):
            json.loads('{"seq":1,"seq":2}', object_pairs_hook=main.unique_fields)

    def test_exit_code(self):
        from unittest.mock import patch
        with patch.object(sys, "argv", ["main.py", "--verify-existing"]), patch.object(
            main, "verify_saved", return_value={"valid": False}
        ), patch("builtins.print"):
            self.assertEqual(main.main(), 1)

if __name__ == "__main__":
    unittest.main()

