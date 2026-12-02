"""Test dynamic upstream Bandit metadata and privacy-safe reporting."""
import hashlib
import importlib.util
from importlib.metadata import version
import inspect
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bandit.core import docs_utils, extension_loader

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('source_checks_under_test', ROOT / 'ci/source_checks.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)


class BanditReportingTests(unittest.TestCase):
    def raw_item(self, rule='B105', severity='LOW'):
        marker = 'fixture-only-confidential-value'
        return {'filename': 'example.py', 'line_number': 7, 'test_id': rule,
                'test_name': 'hardcoded_password_string', 'issue_severity': severity,
                'issue_confidence': 'HIGH', 'issue_cwe': {'id': 259},
                'issue_text': 'Possible hardcoded password: ' + marker,
                'code': 'password = ' + repr(marker),
                'more_info': 'https://example.invalid/' + marker,
                'recommendation': 'Source-derived recommendation containing ' + marker}

    def formatted(self, items, errors=None):
        result = subprocess.CompletedProcess([], 1, json.dumps({'results': items,
            'errors': errors or [], 'metrics': {'_totals': {'nosec': 0, 'skipped_tests': 0}}}), '')
        with patch.object(checks, 'run', return_value=result):
            return checks.bandit_check(['example.py'])

    def test_module_documentation_is_read_from_installed_plugin(self):
        plugin = extension_loader.MANAGER.plugins_by_id['B101'].plugin
        document = inspect.getdoc(inspect.getmodule(plugin))
        details = checks.bandit_rule_details('B101')
        self.assertEqual(details['rule_name'], plugin.__name__)
        self.assertEqual(details['guidance_source'], 'plugin_module_docstring')
        self.assertEqual(details['metadata_provenance']['upstream_text_sha256'], hashlib.sha256(document.encode()).hexdigest())
        self.assertIn('assert', details['description'])
        self.assertEqual(details['documentation_url'], docs_utils.get_url('B101'))

    def test_function_documentation_is_read_without_examples(self):
        plugin = extension_loader.MANAGER.plugins_by_id['B105'].plugin
        document = inspect.getdoc(plugin)
        details = checks.bandit_rule_details('B105')
        self.assertEqual(details['guidance_source'], 'plugin_function_docstring')
        self.assertEqual(details['metadata_provenance']['upstream_text_sha256'], hashlib.sha256(document.encode()).hexdigest())
        self.assertTrue(details['description'])
        self.assertNotIn('Location: ./examples/', details['description'])
        self.assertNotIn('code-block', details['description'])

    def test_blacklist_uses_registry_message(self):
        upstream = dict(extension_loader.MANAGER.blacklist_by_id['B404'])
        details = checks.bandit_rule_details('B404')
        self.assertEqual(details['description'], upstream['message'])
        self.assertEqual(details['guidance_source'], 'blacklist_registry_message')
        self.assertEqual(details['rule_name'], upstream['name'].replace('-', '_'))

    def test_all_installed_registered_rules_have_provenance_and_links(self):
        manager = extension_loader.MANAGER
        ids = sorted(set(manager.plugins_by_id) | set(manager.blacklist_by_id))
        self.assertTrue(ids)
        for rule in ids:
            with self.subTest(rule=rule):
                details = checks.bandit_rule_details(rule)
                self.assertTrue(details['rule_name'])
                self.assertTrue(details['title'])
                self.assertIn('/en/' + version('bandit') + '/', details['documentation_url'])
                self.assertEqual(details['metadata_provenance']['rule_id'], rule)
                self.assertEqual(details['metadata_provenance']['version'], version('bandit'))
                self.assertIsNone(details['recommendation'])
                self.assertEqual(details['recommendation_status'], 'not_provided_as_structured_metadata')

    def test_new_plugin_is_discovered_without_a_rule_catalog_entry(self):
        def generated_rule():
            """B999: Generated upstream heading

            Upstream prose supplied by the synthetic plugin.

            **Config Options:**
            Excluded configuration text.
            """
        manager = extension_loader.MANAGER
        with patch.dict(manager.plugins_by_id, {'B999': SimpleNamespace(plugin=generated_rule)}), patch.object(docs_utils, 'get_url', return_value='https://bandit.readthedocs.io/en/1.9.4/plugins/b999_generated_rule.html'):
            details = checks.bandit_rule_details('B999')
        self.assertEqual(details['title'], 'Generated upstream heading')
        self.assertIn('Upstream prose supplied', details['description'])
        self.assertNotIn('Excluded configuration', details['description'])
        self.assertEqual(details['rule_name'], 'generated_rule')

    def test_missing_plugin_documentation_is_explicit(self):
        def generated_rule():
            pass
        generated_rule.__module__ = 'bandit.synthetic_missing_module'
        with patch.dict(extension_loader.MANAGER.plugins_by_id, {'B999': SimpleNamespace(plugin=generated_rule)}):
            details = checks.bandit_rule_details('B999')
        self.assertIsNone(details['description'])
        self.assertEqual(details['description_source'], 'not_available')
        self.assertIsNone(details['recommendation'])

    def test_unknown_rule_does_not_invent_metadata_or_copy_name(self):
        details = checks.bandit_rule_details('B999', 'fixture-only-confidential-value')
        self.assertIsNone(details['rule_name'])
        self.assertIsNone(details['description'])
        self.assertEqual(details['metadata_provenance']['source_kind'], 'unavailable')
        self.assertNotIn('fixture-only-confidential-value', json.dumps(details))

    def test_invalid_rule_identifiers_are_rejected(self):
        for rule in ['B10', 'B999/secret', None]:
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                checks.bandit_rule_details(rule)

    def test_raw_matched_values_and_recommendations_are_omitted(self):
        report = self.formatted([self.raw_item()])
        self.assertNotIn('fixture-only-confidential-value', json.dumps(report))
        self.assertFalse(report['raw_issue_text_included'])
        self.assertFalse(report['source_snippets_included'])
        self.assertIsNone(report['findings'][0]['recommendation'])
        self.assertEqual(report['status'], 'PASS')

    def test_original_finding_fields_are_preserved(self):
        raw = self.raw_item()
        finding = self.formatted([raw])['findings'][0]
        for key, original in [('file', 'filename'), ('line', 'line_number'), ('test_id', 'test_id'),
                              ('severity', 'issue_severity'), ('confidence', 'issue_confidence'), ('cwe', 'issue_cwe')]:
            self.assertEqual(finding[key], raw[original])

    def test_medium_and_high_findings_still_block(self):
        for severity in ['MEDIUM', 'HIGH']:
            with self.subTest(severity=severity):
                report = self.formatted([self.raw_item('B307', severity)])
                self.assertEqual(report['status'], 'FAIL')
                self.assertEqual(report['blocking_findings'], 1)

    def test_scanner_errors_are_not_passes(self):
        report = self.formatted([], [{'filename': 'example.py', 'reason': 'fixture-only-confidential-value'}])
        self.assertEqual(report['status'], 'ERROR')
        self.assertNotIn('fixture-only-confidential-value', json.dumps(report))

    def test_prose_parser_stops_before_examples_and_does_not_guess_a_fix(self):
        heading, prose, truncated = checks.bandit_doc_excerpt('B999: Upstream heading\n\nUse an explicit check.\n\n:Example:\n    fixture_only_value', 'B999')
        self.assertEqual(heading, 'Upstream heading')
        self.assertEqual(prose, 'Use an explicit check.')
        self.assertFalse(truncated)
        self.assertIsNone(checks.bandit_rule_details('B101')['recommendation'])

    def test_registry_placeholders_are_not_filled_from_findings(self):
        upstream = extension_loader.MANAGER.blacklist_by_id['B304']['message']
        details = checks.bandit_rule_details('B304')
        self.assertEqual(details['description'], upstream)
        self.assertIn('{name}', details['description'])

    def test_metadata_lookup_does_not_fetch_network_documentation(self):
        with patch('socket.socket.connect', side_effect=AssertionError('Metadata lookup must remain offline')):
            self.assertTrue(checks.bandit_rule_details('B101')['description'])
            self.assertTrue(checks.bandit_rule_details('B404')['description'])

    def test_real_bandit_on_synthetic_code(self):
        with tempfile.TemporaryDirectory(prefix='bandit-report-fixture-', dir=ROOT) as directory:
            workspace = Path(directory)
            marker = 'fixture-only-confidential-value'
            (workspace / 'example.py').write_text('password = ' + repr(marker) + '\n'
                'def evaluate(user_input):\n    return eval(user_input)\n')
            with patch.object(checks, 'ROOT', workspace):
                report = checks.bandit_check(['example.py'])
            self.assertIn('B105', {f['test_id'] for f in report['findings']})
            self.assertIn('B307', {f['test_id'] for f in report['findings']})
            self.assertEqual(report['status'], 'FAIL')
            self.assertNotIn(marker, json.dumps(report))
            self.assertTrue(all(f['title'] and f['description'] for f in report['findings']))


if __name__ == '__main__':
    unittest.main(verbosity=2)
