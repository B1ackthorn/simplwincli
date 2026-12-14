import os

import pytest

from release.export_check import vocabulary_findings


def _check_skip(report):
    if report.skipped and isinstance(report.longrepr, tuple):
        path, line, reason = report.longrepr
        findings = list(vocabulary_findings(path, line, reason, skip_reason=True))
        if findings:
            report.outcome = "failed"
            report.longrepr = "\n".join(finding.text() for finding in findings)
    return report


class _PublicSkipReasons:
    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_makereport(self):
        return _check_skip((yield))

    @pytest.hookimpl(wrapper=True)
    def pytest_make_collect_report(self):
        return _check_skip((yield))


def pytest_configure(config):
    # A reason may quote paths of the machine it ran on, so only CI holds the public tree's reasons to the vocabulary.
    if os.environ.get("CI") and not (config.rootpath / "release/public_export/manifest.json").is_file():
        config.pluginmanager.register(_PublicSkipReasons())
