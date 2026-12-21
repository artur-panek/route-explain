import pytest

from route_explain import cli


@pytest.mark.parametrize("seconds", ["nan", "NaN", "+nan", "-nan", "inf", "-inf", "0", "61"])
def test_invalid_trace_duration_is_rejected_before_collection(seconds, monkeypatch, capsys):
    def unexpected_collection(*args, **kwargs):
        raise AssertionError("invalid duration must not collect routing evidence")

    monkeypatch.setattr(cli, "capture_snapshot", unexpected_collection)
    monkeypatch.setattr(cli, "collect_nft_trace", unexpected_collection)

    result = cli.main([
        "trace", "192.0.2.1", f"--seconds={seconds}", "--correlate",
    ])

    assert result == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "--seconds must be greater than 0 and at most 60" in output.err
