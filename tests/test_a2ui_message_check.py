#!/usr/bin/env python3
"""Tests for a2ui_message_check.py (stdlib unittest)."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import a2ui_message_check as m

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "a2ui_message_check.py")


def base_message(components=None, surface_id="s1"):
    return {"surface": {"id": surface_id,
                        "components": components if components is not None
                        else [{"id": "t1", "type": "text", "text": "hi"}]}}


def checks(findings):
    return [f.check for f in findings]


class TestFixtures(unittest.TestCase):
    def test_good_fixture_is_clean(self):
        self.assertEqual(m.check_message(copy.deepcopy(m.GOOD_FIXTURE)), [])

    def test_bad_fixture_has_exactly_six_findings(self):
        findings = m.check_message(copy.deepcopy(m.BAD_FIXTURE))
        self.assertEqual(len(findings), 6)
        counts = m.summarize(findings)
        self.assertEqual(counts, {"high": 2, "medium": 3, "low": 1})
        self.assertEqual(sorted(set(checks(findings))), sorted([
            "empty-text", "missing-label", "destructive-no-confirmation",
            "unknown-component-type", "form-field-missing-label",
            "secret-in-payload"]))

    def test_example_files_match_builtin_fixtures(self):
        for name, fixture in (("bad", m.BAD_FIXTURE), ("good", m.GOOD_FIXTURE)):
            with open(os.path.join(ROOT, "examples", name + ".json"),
                      encoding="utf-8") as handle:
                self.assertEqual(json.load(handle), fixture)


class TestSurfaceChecks(unittest.TestCase):
    def test_empty_message_has_no_surface(self):
        findings = m.check_message({})
        self.assertIn("surface-missing", checks(findings))

    def test_surface_missing_id(self):
        msg = base_message()
        del msg["surface"]["id"]
        findings = m.check_message(msg)
        self.assertIn("surface-missing-id", checks(findings))
        self.assertEqual(findings[0].severity, "medium")

    def test_surface_missing_components(self):
        msg = {"surface": {"id": "s1"}}
        self.assertIn("surface-no-components", checks(m.check_message(msg)))

    def test_surface_empty_components(self):
        msg = {"surface": {"id": "s1", "components": []}}
        self.assertIn("surface-no-components", checks(m.check_message(msg)))

    def test_surface_not_an_object(self):
        findings = m.check_message({"surface": "nope"})
        self.assertIn("surface-invalid", checks(findings))

    def test_top_level_non_object_raises(self):
        with self.assertRaises(ValueError):
            m.check_message(["not", "a", "dict"])


class TestComponentChecks(unittest.TestCase):
    def test_unknown_component_type(self):
        msg = base_message([{"id": "x", "type": "hologram-9"}])
        findings = m.check_message(msg)
        self.assertIn("unknown-component-type", checks(findings))
        self.assertEqual(findings[0].severity, "medium")

    def test_component_without_type(self):
        msg = base_message([{"id": "x", "text": "hi"}])
        self.assertIn("unknown-component-type", checks(m.check_message(msg)))

    def test_destructive_action_without_confirmation(self):
        for atype in ("delete", "submit-payment", "confirm"):
            msg = base_message([{"id": "b", "type": "button", "label": "Go",
                                 "action": {"type": atype}}])
            self.assertIn("destructive-no-confirmation",
                          checks(m.check_message(msg)), atype)

    def test_destructive_action_with_confirmation_is_clean(self):
        msg = base_message([{"id": "b", "type": "button", "label": "Delete",
                             "action": {"type": "delete",
                                        "confirmation": True}}])
        self.assertEqual(m.check_message(msg), [])

    def test_destructive_action_with_confirmation_object_is_clean(self):
        msg = base_message([{"id": "b", "type": "button", "label": "Delete",
                             "action": {"type": "delete", "confirmation":
                                        {"message": "Are you sure?"}}}])
        self.assertEqual(m.check_message(msg), [])

    def test_button_missing_label(self):
        msg = base_message([{"id": "b", "type": "button",
                             "action": {"type": "open", "target": "x"}}])
        self.assertIn("missing-label", checks(m.check_message(msg)))

    def test_button_with_accessible_label_only_is_clean(self):
        msg = base_message([{"id": "b", "type": "button",
                             "accessibilityLabel": "Open settings",
                             "action": {"type": "open", "target": "x"}}])
        self.assertEqual(m.check_message(msg), [])

    def test_empty_text(self):
        for text in ("", "   "):
            msg = base_message([{"id": "t", "type": "text", "text": text}])
            self.assertIn("empty-text", checks(m.check_message(msg)))

    def test_form_field_missing_label(self):
        msg = base_message([{"id": "f", "type": "input", "name": "email"}])
        findings = m.check_message(msg)
        self.assertIn("form-field-missing-label", checks(findings))

    def test_form_field_with_label_is_clean(self):
        msg = base_message([{"id": "f", "type": "input", "name": "email",
                             "label": "Email"}])
        self.assertEqual(m.check_message(msg), [])

    def test_duplicate_component_ids(self):
        msg = base_message([
            {"id": "dup", "type": "text", "text": "one"},
            {"id": "dup", "type": "text", "text": "two"}])
        findings = m.check_message(msg)
        dup = [f for f in findings if f.check == "duplicate-id"]
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0].severity, "high")

    def test_nesting_depth_over_limit(self):
        nested = {"id": "c7", "type": "container"}
        for level in range(6, 0, -1):
            nested = {"id": "c%d" % level, "type": "container",
                      "children": [nested]}
        msg = base_message([nested])
        findings = m.check_message(msg)
        self.assertIn("nesting-depth", checks(findings))

    def test_nesting_depth_at_limit_is_clean(self):
        nested = {"id": "c6", "type": "container"}
        for level in range(5, 0, -1):
            nested = {"id": "c%d" % level, "type": "container",
                      "children": [nested]}
        self.assertEqual(m.check_message(base_message([nested])), [])


class TestSecretScan(unittest.TestCase):
    def test_sk_live_key_in_payload(self):
        msg = base_message()
        msg["metadata"] = {"apiKey": "sk-live-9f8K2mQ7xR4tYvW1zA"}
        findings = m.check_message(msg)
        secret = [f for f in findings if f.check == "secret-in-payload"]
        self.assertEqual(len(secret), 1)
        self.assertEqual(secret[0].severity, "high")
        # the full secret must never appear in the report
        self.assertNotIn("sk-live-9f8K2mQ7xR4tYvW1zA", m.format_report(findings, "x"))

    def test_aws_key_pattern(self):
        msg = base_message([{"id": "t", "type": "text",
                             "text": "key AKIAIOSFODNN7EXAMPLE"}])
        self.assertIn("secret-in-payload", checks(m.check_message(msg)))

    def test_embedded_api_key_assignment(self):
        msg = base_message([{"id": "t", "type": "text",
                             "text": "call with api_key=abcdef12345678"}])
        self.assertIn("secret-in-payload", checks(m.check_message(msg)))

    def test_placeholder_values_are_not_secrets(self):
        msg = base_message()
        msg["metadata"] = {"apiKey": "YOUR_API_KEY_HERE"}
        self.assertEqual(m.check_message(msg), [])


class TestCliAndFiles(unittest.TestCase):
    def test_malformed_json_file_raises(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            handle.write("{not json")
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                m.load_message_file(path)
        finally:
            os.unlink(path)

    def test_missing_file_raises_os_error(self):
        with self.assertRaises(OSError):
            m.load_message_file("/nonexistent/a2ui-message.json")

    def test_non_object_json_file_raises(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            handle.write("[1, 2]")
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                m.load_message_file(path)
        finally:
            os.unlink(path)

    def test_fail_on_severity_high_ignores_low_only(self):
        findings = m.check_message(base_message(
            [{"id": "t", "type": "text", "text": ""}]))
        self.assertEqual(m.exit_code_for(findings, "high"), 0)
        self.assertEqual(m.exit_code_for(findings, None), 1)

    def test_fail_on_severity_high_fires_on_high(self):
        findings = m.check_message(copy.deepcopy(m.BAD_FIXTURE))
        self.assertEqual(m.exit_code_for(findings, "high"), 1)
        self.assertEqual(m.exit_code_for(findings, "none"), 0)

    def test_cli_demo_exits_1_by_design(self):
        proc = subprocess.run([sys.executable, SCRIPT, "--demo"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Findings (6)", proc.stdout)

    def test_cli_good_file_exits_0(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT,
             os.path.join(ROOT, "examples", "good.json")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Result: clean", proc.stdout)

    def test_cli_malformed_file_exits_2(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            handle.write("{oops")
            path = handle.name
        try:
            proc = subprocess.run([sys.executable, SCRIPT, path],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("malformed JSON", proc.stderr)
        finally:
            os.unlink(path)

    def test_cli_json_output_parses(self):
        proc = subprocess.run([sys.executable, SCRIPT, "--demo", "--json"],
                              capture_output=True, text=True)
        data = json.loads(proc.stdout)
        self.assertEqual(len(data["findings"]), 6)
        self.assertEqual(data["counts"], {"high": 2, "medium": 3, "low": 1})


if __name__ == "__main__":
    unittest.main()
