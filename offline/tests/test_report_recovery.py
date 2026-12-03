"""Fault injection and coverage checks for report rebuilds."""
import json
from pathlib import Path
import signal
import subprocess
import sys
import unittest
from unittest.mock import patch

from recon_offline.dev1.output_settings import REPORT_FILES
from recon_offline.dev1.stages import STAGE_FILES
from recon_offline.dev5.merge import report
from recon_offline.dev5.report_transaction import JOURNAL, WORK_PREFIX
from test_pipeline import PipelineTest as Fixture


class ReportRecoveryTest(unittest.TestCase):
    setUp = Fixture.setUp
    save = Fixture.save
    invoke = Fixture.invoke
    run_directory = Fixture.run_directory

    def bundle_bytes(self, bundle):
        return {name: (bundle / name).read_bytes()
                for name in (*REPORT_FILES.values(), "snapshot.json", "run-meta.json")}

    def changed_source(self):
        run = self.run_directory(self.invoke())
        bundle = run / "report"
        (bundle / "my-notes.txt").write_bytes(b"keep this\n")
        (run / STAGE_FILES["api_analysis"]).write_text("[]\n")
        return run, bundle

    def test_failed_publish_restores_previous_bytes(self):
        run, bundle = self.changed_source()
        previous = self.bundle_bytes(bundle)
        replace = Path.replace

        def fail_during_publish(path, destination):
            if destination == bundle / "report.json":
                self.assertNotEqual((bundle / "report.txt").read_bytes(), previous["report.txt"])
                raise OSError("simulated disk write failure")
            return replace(path, destination)

        with patch.object(Path, "replace", fail_during_publish):
            with self.assertRaisesRegex(OSError, "simulated disk write failure"):
                report(run, bundle, quiet=True, overwrite=True)
        self.assertEqual(self.bundle_bytes(bundle), previous)
        self.assertEqual((bundle / "my-notes.txt").read_bytes(), b"keep this\n")
        self.assertFalse((bundle / JOURNAL).exists())
        self.assertEqual(list(bundle.glob(f"{WORK_PREFIX}*")), [])

    def test_next_operation_recovers_after_kill(self):
        run, bundle = self.changed_source()
        previous = self.bundle_bytes(bundle)
        program = """
import os
from pathlib import Path
import signal
import sys
from recon_offline.dev5.merge import report
run, bundle = map(Path, sys.argv[1:])
replace = Path.replace
def kill_during_publish(path, destination):
    if destination == bundle / "report.json":
        os.kill(os.getpid(), signal.SIGKILL)
    return replace(path, destination)
Path.replace = kill_during_publish
report(run, bundle, quiet=True, overwrite=True)
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", program, str(run), str(bundle)],
            cwd=Path(__file__).resolve().parents[1], timeout=10,
        )
        self.assertEqual(result.returncode, -signal.SIGKILL)
        self.assertTrue((bundle / JOURNAL).is_dir())
        self.assertFalse((bundle / "run-meta.json").exists())
        with self.assertRaisesRegex(ValueError, "use --overwrite"):
            report(run, bundle, quiet=True)
        self.assertEqual(self.bundle_bytes(bundle), previous)
        self.assertFalse((bundle / JOURNAL).exists())
        self.assertEqual(list(bundle.glob(f"{WORK_PREFIX}*")), [])
        self.assertEqual((bundle / "my-notes.txt").read_bytes(), b"keep this\n")

    def test_rebuild_preserves_api_coverage_only_for_matching_inputs(self):
        (self.artifacts / "dev4.json").unlink()
        run = self.run_directory(self.invoke())
        bundle = run / "report"
        snapshot = (bundle / "snapshot.json").read_bytes()
        original = json.loads((bundle / "run-meta.json").read_bytes())

        def check(status):
            manifest = json.loads((bundle / "run-meta.json").read_bytes())
            self.assertEqual(manifest["modules"]["api_analysis"]["execution"], status)
            self.assertEqual(manifest["api_coverage"]["status"], status)
            self.assertIn(f"| API and JavaScript analysis | 0 | 0 | {status} |", (bundle / "report.md").read_text())
            self.assertEqual((bundle / "snapshot.json").read_bytes(), snapshot)
            return manifest

        report(run, bundle, quiet=True, overwrite=True)
        self.assertEqual(check("unavailable")["api_coverage"], original["api_coverage"])
        # A different byte sequence means the old coverage no longer describes these inputs.
        with (run / STAGE_FILES["api_analysis"]).open("a") as stream:
            stream.write(" ")
        report(run, bundle, quiet=True, overwrite=True)
        check("unknown")

    def test_malformed_stage_keeps_previous_bundle(self):
        run, bundle = self.changed_source()
        previous = self.bundle_bytes(bundle)
        (run / STAGE_FILES["active_recon"]).write_text("[")
        with self.assertRaisesRegex(ValueError, "report was not regenerated"):
            report(run, bundle, quiet=True, overwrite=True)
        self.assertEqual(self.bundle_bytes(bundle), previous)


del Fixture
