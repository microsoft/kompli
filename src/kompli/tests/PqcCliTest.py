#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Exercise trusted definitions and plan overrides without inspecting the CI host's services."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def cli(*args, expected=0):
    result = subprocess.run([sys.argv[1], *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    if result.returncode != expected:
        raise RuntimeError("{} returned {}: {}".format(args, result.returncode, result.stderr))
    return result.stdout


def exercise(directory):
    paths = {}
    for source in Path(sys.argv[2]).glob("pqc-*.benchmark.json"):
        path = directory / source.name
        shutil.copyfile(str(source), str(path))
        data = json.loads(path.read_text())
        ids = [rule["id"] for rule in data["spec"]["rules"]]
        assert [line.split("\t")[0] for line in cli("list", path).splitlines()] == ids
        entry = json.loads(cli("plan", "--pin=exact", path))["benchmarks"][0]
        assert entry["versionConstraint"] == data["spec"]["version"]
        assert set(entry["rules"]) == set(ids)
        assert all(rule["mode"] == "audit" for rule in entry["rules"].values())
        paths[source.name] = path
    assert len(paths) == 4

    os_release = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        key, _, value = line.partition("=")
        os_release[key] = value.strip('"')
    if Path("/etc/kompli/system_id.override").exists():
        return
    if os_release.get("ID") == "ubuntu" and os_release.get("VERSION_ID") == "24.04":
        target, other = "ubuntu-24.04", "rhel-9"
    elif os_release.get("ID") == "rhel" and os_release.get("VERSION_ID", "").startswith("9."):
        target, other = "rhel-9", "ubuntu-24.04"
    else:
        return

    plan = directory / "plan.json"
    cli("plan", "-o", plan, paths["pqc-transition-" + other + ".benchmark.json"])
    assert not cli("run", plan, expected=1)
    definition = paths["pqc-transition-" + target + ".benchmark.json"]
    review = "PQC.REVIEW.01"
    for outcome, date, expected in (("clear", "2099-01-01", "Compliant"), ("present", "2099-01-01", "NonCompliant"),
                                    ("clear", "2020-01-01", "NonCompliant")):
        cli("plan", "-o", plan, "--param=" + review + ".OUTCOME=" + outcome, "--param=" + review + ".REFERENCE=fixture-1",
            "--param=" + review + ".EXPIRES=" + date, definition)
        doc = json.loads(plan.read_text())
        block = doc["benchmarks"][0]
        count = len(block["rules"])
        block["rules"] = {review: block["rules"][review]}
        plan.write_text(json.dumps(doc))
        result = cli("run", plan)
        report = json.loads(result)
        assert report["status"] == expected and len(report["rules"]) == count
        evaluated = [r for r in report["rules"] if r["status"] != "Skipped"]
        assert len(evaluated) == 1 and evaluated[0]["id"] == review
        assert evaluated[0]["status"] == expected and evaluated[0]["action"] == "Audit"
        output = directory / "report.json"
        output.write_text(result)
        assert review in cli("render", "-f", "nested-list", output)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit(77)
    with tempfile.TemporaryDirectory(prefix="kompli-pqc-") as temp:
        exercise(Path(temp))
