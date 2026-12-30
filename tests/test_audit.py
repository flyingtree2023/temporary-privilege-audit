import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from identity_audit.audit import analyze, load_feeds, normalize


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / 'examples' / 'synthetic'


def sample_events():
    return load_feeds(SAMPLE)[0]


class AnalysisTests(unittest.TestCase):
    def test_sample_report(self):
        report = analyze(*load_feeds(SAMPLE))
        self.assertEqual(report['counts']['violations'], 4)
        self.assertEqual(report['counts']['evidence_gaps'], 1)
        self.assertEqual(report['counts']['authorized'], 1)
        self.assertEqual(report['counts']['denied'], 1)
        self.assertEqual({item['code'] for item in report['findings']}, {
            'access_after_revocation', 'access_after_expiry', 'access_before_approval',
            'approval_mismatch', 'approval_evidence_missing',
        })

    def test_expiry_instant_is_exclusive(self):
        finding = next(item for item in analyze(sample_events(), [], 0)['findings']
                       if item['code'] == 'access_after_expiry')
        self.assertEqual((finding['access_id'], finding['related_id']), ('access-03', 'approval-02'))

    def test_revocation_is_bound_to_session(self):
        events = sample_events()
        next(event for event in events if event['id'] == 'access-02')['session_id'] = 'another-session'
        self.assertNotIn('access_after_revocation', {item['code'] for item in analyze(events, [], 0)['findings']})

    def test_origin_cannot_cross_contaminate(self):
        events = sample_events()
        next(event for event in events if event['id'] == 'access-02')['origin'] = 'observed'
        selected = [item['code'] for item in analyze(events, [], 0)['findings'] if item['access_id'] == 'access-02']
        self.assertEqual(selected, ['approval_evidence_missing'])

    def test_missing_revocation_feed_preserves_uncertainty(self):
        events = [event for event in sample_events() if event['type'] != 'revocation']
        report = analyze(events, ['revocations'], 0)
        self.assertEqual(report['counts']['authorized'], 0)
        self.assertEqual(report['counts']['approval_matches_revocation_unverified'], 2)

    def test_multiple_approvals_same_grant_fail(self):
        events = sample_events()
        events.append(dict(events[0], id='different-approval-event'))
        with self.assertRaisesRegex(ValueError, 'multiple approval records'):
            analyze(events, [], 0)


class FeedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.raw = json.loads((SAMPLE / 'access.jsonl').read_text(encoding='utf-8').splitlines()[0])

    def write(self, *events):
        (self.directory / 'access.jsonl').write_text(''.join(json.dumps(item) + '\n' for item in events),
                                                    encoding='utf-8')

    def test_duplicates_and_missing_feeds(self):
        self.write(self.raw, self.raw)
        events, missing, duplicates = load_feeds(self.directory)
        self.assertEqual((len(events), missing, duplicates), (1, ['approvals', 'revocations'], 1))

    def test_conflicting_ids_fail_with_line_number(self):
        self.write(self.raw, dict(self.raw, outcome='deny'))
        with self.assertRaisesRegex(ValueError, 'access.jsonl:2: conflicting event ID'):
            load_feeds(self.directory)

    def test_invalid_timestamp_and_version(self):
        for changes in ({'time': '2026-01-01T09:02:00'}, {'version': True}, {'version': 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                normalize(dict(self.raw, **changes), 'access')

    def test_timezones_normalized(self):
        alternate = dict(self.raw, time='2026-01-01T17:02:00+08:00')
        self.assertEqual(normalize(self.raw, 'access'), normalize(alternate, 'access'))

    def test_no_feeds_rejected(self):
        with self.assertRaisesRegex(ValueError, 'no recognized feeds'):
            load_feeds(self.directory)


class EndToEndTests(unittest.TestCase):
    def run_python(self, *args):
        return subprocess.run([sys.executable, '-B', *map(str, args)], cwd=ROOT,
                              capture_output=True, text=True, check=False, timeout=30)

    def test_cli_report_and_violation_exit(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.md'
            output = Path(temporary) / 'report.json'
            command = ('-m', 'identity_audit', 'analyze', '--input', SAMPLE, '--report', report, '--json-out', output)
            completed = self.run_python(*command, '--fail-on-violations')
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertIn('access-02', report.read_text(encoding='utf-8'))
            self.assertEqual(json.loads(output.read_text(encoding='utf-8'))['counts']['violations'], 4)
            self.assertEqual(self.run_python(*command).returncode, 2)

    def test_live_exercise_feeds_into_audit(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'exercise'
            completed = self.run_python('run_exercise.py', '--output', directory)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads((directory / 'results.json').read_text(encoding='utf-8'))['run']
            self.assertEqual((result['passed'], result['total']), (29, 29))
            report = analyze(*load_feeds(directory / 'feeds'))
            self.assertEqual(report['missing_feeds'], [])
            self.assertEqual(report['findings'], [])
            self.assertEqual(report['counts']['authorized'], 1)
            self.assertGreater(report['counts']['denied'], 0)


if __name__ == '__main__':
    unittest.main()
