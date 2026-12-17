# SPDX-License-Identifier: Apache-2.0
import collections
import io
import json
import linecache
import os
import tempfile
from unittest import mock

import testtools

import bandit
from bandit.core import config
from bandit.core import constants
from bandit.core import issue
from bandit.core import manager
from bandit.core import metrics
from bandit.formatters import sarif


class SarifFormatterTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        conf = config.BanditConfig()
        self.manager = manager.BanditManager(conf, "file")
        (tmp_fd, self.tmp_fname) = tempfile.mkstemp()
        self.context = {
            "filename": self.tmp_fname,
            "lineno": 4,
            "linerange": [4],
            "code": (
                "import socket\n\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.bind(('0.0.0.0', 31137))"
            ),
        }
        self.check_name = "hardcoded_bind_all_interfaces"
        self.issue = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.MULTIPLE_BINDS,
            confidence=bandit.MEDIUM,
            text="Possible binding to all interfaces.",
            test_id="B104",
        )

        self.candidates = [
            issue.Issue(
                issue.Cwe.MULTIPLE_BINDS,
                bandit.LOW,
                bandit.LOW,
                "Candidate A",
                lineno=1,
            ),
            issue.Issue(
                bandit.HIGH,
                issue.Cwe.MULTIPLE_BINDS,
                bandit.HIGH,
                "Candiate B",
                lineno=2,
            ),
        ]

        self.manager.out_file = self.tmp_fname

        self.issue.fname = self.context["filename"]
        self.issue.lineno = self.context["lineno"]
        self.issue.linerange = self.context["linerange"]
        self.issue.code = self.context["code"]
        self.issue.test = self.check_name

        self.manager.results.append(self.issue)
        self.manager.metrics = metrics.Metrics()

        # mock up the metrics
        for key in ["_totals", "binding.py"]:
            self.manager.metrics.data[key] = {"loc": 4, "nosec": 2}
            for criteria, default in constants.CRITERIA:
                for rank in constants.RANKING:
                    self.manager.metrics.data[key][f"{criteria}.{rank}"] = 0

    @mock.patch("bandit.core.manager.BanditManager.get_issue_list")
    def test_report(self, get_issue_list):
        self.manager.files_list = ["binding.py"]
        self.manager.scores = [
            {
                "SEVERITY": [0] * len(constants.RANKING),
                "CONFIDENCE": [0] * len(constants.RANKING),
            }
        ]

        get_issue_list.return_value = collections.OrderedDict(
            [(self.issue, self.candidates)]
        )

        with open(self.tmp_fname, "w") as tmp_file:
            sarif.report(
                self.manager,
                tmp_file,
                self.issue.severity,
                self.issue.confidence,
            )

        with open(self.tmp_fname) as f:
            data = json.loads(f.read())
            run = data["runs"][0]
            self.assertEqual(sarif.SCHEMA_URI, data["$schema"])
            self.assertEqual(sarif.SCHEMA_VER, data["version"])
            driver = run["tool"]["driver"]
            self.assertEqual("Bandit", driver["name"])
            self.assertEqual(bandit.__author__, driver["organization"])
            self.assertEqual(bandit.__version__, driver["semanticVersion"])
            self.assertEqual("B104", driver["rules"][0]["id"])
            self.assertEqual(self.check_name, driver["rules"][0]["name"])
            self.assertIn("security", driver["rules"][0]["properties"]["tags"])
            self.assertIn(
                "external/cwe/cwe-605",
                driver["rules"][0]["properties"]["tags"],
            )
            self.assertEqual(
                "medium", driver["rules"][0]["properties"]["precision"]
            )
            invocation = run["invocations"][0]
            self.assertTrue(invocation["executionSuccessful"])
            self.assertIsNotNone(invocation["endTimeUtc"])
            result = run["results"][0]
            # If the level is "warning" like in this case, SARIF will remove
            # from output, as "warning" is the default value.
            self.assertIsNone(result.get("level"))
            self.assertEqual(self.issue.text, result["message"]["text"])
            physicalLocation = result["locations"][0]["physicalLocation"]
            self.assertEqual(
                self.context["linerange"][0],
                physicalLocation["region"]["startLine"],
            )
            self.assertEqual(
                self.context["linerange"][0],
                physicalLocation["region"]["endLine"],
            )
            self.assertIn(
                self.tmp_fname,
                physicalLocation["artifactLocation"]["uri"],
            )

    def _run_sarif_report_for_source(
        self, source, lineno, linerange, lines=None
    ):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False
        ) as src_file:
            src_file.write(source)
            src_name = src_file.name
        self.addCleanup(os.unlink, src_name)
        self.addCleanup(linecache.clearcache)
        linecache.clearcache()

        conf = config.BanditConfig()
        mgr = manager.BanditManager(conf, "file")
        found = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.MULTIPLE_BINDS,
            confidence=bandit.MEDIUM,
            text="Possible binding to all interfaces.",
            test_id="B104",
        )
        found.fname = src_name
        found.lineno = lineno
        found.linerange = linerange
        found.test = self.check_name
        mgr.results.append(found)
        mgr.metrics = self.manager.metrics

        out = io.StringIO()
        out.name = "out.sarif"
        out.close = lambda: None
        if lines is None:
            sarif.report(mgr, out, bandit.LOW, bandit.LOW)
        else:
            sarif.report(mgr, out, bandit.LOW, bandit.LOW, lines=lines)
        return json.loads(out.getvalue())

    def test_report_respects_lines(self):
        source = (
            "import socket\n"
            "\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.bind(('0.0.0.0', 31137))\n"
            "s.bind(('192.168.0.1', 8080))\n"
            "s.close()\n"
        )

        data_one = self._run_sarif_report_for_source(source, 4, [4], lines=1)
        loc_one = data_one["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(4, loc_one["region"]["startLine"])
        self.assertEqual(4, loc_one["region"]["endLine"])
        self.assertEqual(
            "s.bind(('0.0.0.0', 31137))\n",
            loc_one["region"]["snippet"]["text"],
        )
        self.assertEqual(4, loc_one["contextRegion"]["startLine"])
        self.assertEqual(4, loc_one["contextRegion"]["endLine"])
        self.assertEqual(
            "s.bind(('0.0.0.0', 31137))\n",
            loc_one["contextRegion"]["snippet"]["text"],
        )

        data_five = self._run_sarif_report_for_source(source, 4, [4], lines=5)
        loc_five = data_five["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(2, loc_five["contextRegion"]["startLine"])
        self.assertEqual(6, loc_five["contextRegion"]["endLine"])
        self.assertEqual(
            "\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.bind(('0.0.0.0', 31137))\n"
            "s.bind(('192.168.0.1', 8080))\n"
            "s.close()\n",
            loc_five["contextRegion"]["snippet"]["text"],
        )

    def test_report_respects_lines_multiline_issue(self):
        source = (
            "import socket\n"
            "\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.bind(\n"
            "    ('0.0.0.0', 31137)\n"
            ")\n"
            "s.close()\n"
        )

        data = self._run_sarif_report_for_source(source, 4, [4, 5, 6], lines=1)
        loc = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(4, loc["region"]["startLine"])
        self.assertEqual(4, loc["contextRegion"]["startLine"])
        self.assertEqual(6, loc["contextRegion"]["endLine"])
        self.assertEqual(
            "s.bind(\n    ('0.0.0.0', 31137)\n)\n",
            loc["contextRegion"]["snippet"]["text"],
        )

        data_five = self._run_sarif_report_for_source(
            source, 4, [4, 5, 6], lines=5
        )
        loc_five = data_five["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(2, loc_five["contextRegion"]["startLine"])
        self.assertEqual(7, loc_five["contextRegion"]["endLine"])

    def test_report_default_lines_and_clamped_zero(self):
        source = (
            "import socket\n"
            "\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.bind(('0.0.0.0', 31137))\n"
            "s.bind(('192.168.0.1', 8080))\n"
            "s.close()\n"
        )

        data_default = self._run_sarif_report_for_source(source, 4, [4])
        loc_default = data_default["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(3, loc_default["contextRegion"]["startLine"])
        self.assertEqual(5, loc_default["contextRegion"]["endLine"])

        data_zero = self._run_sarif_report_for_source(source, 4, [4], lines=0)
        loc_zero = data_zero["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(4, loc_zero["contextRegion"]["startLine"])
        self.assertEqual(4, loc_zero["contextRegion"]["endLine"])

    def test_report_multiline_lineno_after_range_start(self):
        source = (
            "import requests\n"
            "requests.get(\n"
            "    'https://example.com',\n"
            "    verify=False,\n"
            ")\n"
        )

        data_one = self._run_sarif_report_for_source(
            source, 4, [2, 3, 4], lines=1
        )
        loc_one = data_one["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(2, loc_one["region"]["startLine"])
        self.assertNotIn("snippet", loc_one["region"])
        self.assertEqual(4, loc_one["contextRegion"]["startLine"])
        self.assertEqual(5, loc_one["contextRegion"]["endLine"])

        data_five = self._run_sarif_report_for_source(
            source, 4, [2, 3, 4], lines=5
        )
        loc_five = data_five["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(2, loc_five["region"]["startLine"])
        self.assertEqual(
            "requests.get(\n", loc_five["region"]["snippet"]["text"]
        )
        self.assertEqual(2, loc_five["contextRegion"]["startLine"])
        self.assertEqual(5, loc_five["contextRegion"]["endLine"])

    def test_create_result_defaults_to_three_lines(self):
        source = (
            "import socket\n"
            "\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.bind(('0.0.0.0', 31137))\n"
            "s.bind(('192.168.0.1', 8080))\n"
            "s.close()\n"
        )
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False
        ) as src_file:
            src_file.write(source)
            src_name = src_file.name
        self.addCleanup(os.unlink, src_name)
        self.addCleanup(linecache.clearcache)
        linecache.clearcache()

        found = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.MULTIPLE_BINDS,
            confidence=bandit.MEDIUM,
            text="Possible binding to all interfaces.",
            test_id="B104",
        )
        found.fname = src_name
        found.lineno = 4
        found.linerange = [4]
        found.test = self.check_name

        result = sarif.create_result(found, {}, {})
        loc = result.locations[0].physical_location
        self.assertEqual(3, loc.context_region.start_line)
        self.assertEqual(5, loc.context_region.end_line)
