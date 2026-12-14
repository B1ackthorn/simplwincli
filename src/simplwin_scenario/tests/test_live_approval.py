"""CLI scenario runs and signal writes require an explicit decision."""

import pytest

from simplwin_scenario import cli


RUN = ["run", "check.json", "--source", "Room.smw"]
PROBE = [
    "probe", "--source", "Room.smw", "--deploy-record", "record.json", "--lock", "lock.json",
    "--target-policy", "target.json", "--build-result", "build.json", "--read", "Feedback",
]
DRIVE = [*PROBE, "--stim-digital", "Input=1"]


@pytest.mark.parametrize(("argv", "planned"), [
    (RUN, True), (DRIVE, True), (PROBE, False), ([*PROBE, "--plan-only"], True),
    ([*RUN, "--authorize-live"], False), ([*DRIVE, "--authorize-live"], False),
])
def test_cli_chooses_the_requested_mode(argv, planned, monkeypatch):
    modes = []

    def service(*args, **kwargs):
        modes.append(kwargs["plan_only"])
        return {"opened": not modes[-1], "verdict": "passed"}

    monkeypatch.setattr(cli.scenario_service, "execute_scenario", service)
    monkeypatch.setattr(cli.scenario_service, "probe_signals", service)
    assert cli.main(argv) == 0
    assert modes == [planned]


@pytest.mark.parametrize("argv", [RUN, DRIVE])
def test_cli_refuses_conflicting_modes(argv):
    with pytest.raises(SystemExit) as refused:
        cli.main([*argv, "--plan-only", "--authorize-live"])
    assert refused.value.code == 2


@pytest.mark.parametrize("argv", [RUN, DRIVE])
def test_an_abbreviation_cannot_authorize_signal_writes(argv):
    with pytest.raises(SystemExit) as refused:
        cli.main([*argv, "--auth"])
    assert refused.value.code == 2
