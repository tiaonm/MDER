"""Run explicitly authorized local engineering cases and save real JUnit."""
import argparse
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import time
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MODULES = ["verification.test_d27_findings", "verification.test_d24_security",
           "verification.test_d25_intake_policy", "verification.test_d25_osv",
           "verification.test_d26_semgrep", "verification.test_d26_environment_profile"]


class Recorded(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = []

    def startTest(self, test):
        super().startTest(test)
        self.current = {"id": test.id(), "started": time.perf_counter(), "problems": [], "skipped": None}
        self.rows.append(self.current)

    def stopTest(self, test):
        self.current["elapsed"] = time.perf_counter() - self.current.pop("started")
        super().stopTest(test)

    def addError(self, test, err):
        self.current["problems"].append(("error", self._exc_info_to_string(err, test)))
        super().addError(test, err)

    def addFailure(self, test, err):
        self.current["problems"].append(("failure", self._exc_info_to_string(err, test)))
        super().addFailure(test, err)

    def addSubTest(self, test, subtest, err):
        if err:
            self.current["problems"].append(("failure", str(subtest) + "\n" + self._exc_info_to_string(err, test)))
        super().addSubTest(test, subtest, err)

    def addSkip(self, test, reason):
        self.current["skipped"] = reason
        super().addSkip(test, reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--label", default="engineering")
    args = parser.parse_args()
    folder = args.folder.resolve()
    if not folder.is_relative_to(ROOT / "runtime/d27/acceptance"):
        raise ValueError("EVIDENCE_FOLDER_SCOPE")
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromNames(MODULES)
    started = time.perf_counter()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=Recorded).run(suite)
    elapsed = time.perf_counter() - started
    xml = ET.Element("testsuite", name="D27 and adjacent pure engineering", tests=str(result.testsRun),
                     failures=str(len(result.failures)), errors=str(len(result.errors)), skipped=str(len(result.skipped)),
                     time=str(elapsed), timestamp=datetime.now(timezone.utc).isoformat())
    for row in result.rows:
        class_name, _, name = row["id"].rpartition(".")
        case = ET.SubElement(xml, "testcase", classname=class_name, name=name, time=str(row["elapsed"]))
        for kind, message in row["problems"]:
            ET.SubElement(case, kind).text = message
        if row["skipped"] is not None:
            ET.SubElement(case, "skipped", message=row["skipped"])
    label = args.label
    if not label.replace("-", "").isalnum() or not label.isascii():
        raise ValueError("EVIDENCE_LABEL")
    with (folder / (label + ".junit.xml")).open("xb") as output:
        output.write(ET.tostring(xml, encoding="utf-8", xml_declaration=True))
    with (folder / (label + ".log")).open("x", encoding="utf-8") as output:
        output.write(stream.getvalue())
    report = {"schema": "d27-engineering-run/v1", "tests": result.testsRun, "errors": len(result.errors),
              "failures": len(result.failures), "skipped": len(result.skipped), "passed": result.wasSuccessful(),
              "modules": MODULES, "elapsed_seconds": elapsed, "new_detection_tasks": False}
    with (folder / (label + ".json")).open("x", encoding="utf-8") as output:
        json.dump(report, output, ensure_ascii=False, indent=2)
    print(json.dumps(report))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
