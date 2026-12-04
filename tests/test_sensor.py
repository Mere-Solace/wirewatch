import json
import logging
import stat
import sys
from pathlib import Path

import pytest
from builders import make_packet, make_stats  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.backend.sensor import read_records

pytestmark = pytest.mark.skipif(
	sys.platform == "win32", reason="the stand-in sensor is a script run by its shebang, which Windows can't execute"
)


def fake_sensor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lines: list[str], exit_code: int = 0) -> None:
	"""Point WIREWATCH_SENSOR at a script that prints lines to stdout and exits with exit_code."""
	script = tmp_path / "sensor"
	_ = script.write_text(
		f"#!{sys.executable}\nimport sys\nsys.stdout.write({''.join(line + chr(10) for line in lines)!r})\nsys.exit({exit_code})\n"
	)
	script.chmod(script.stat().st_mode | stat.S_IXUSR)
	monkeypatch.setenv("WIREWATCH_SENSOR", str(script))


def test_records_of_every_type_are_yielded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	fake_sensor(tmp_path, monkeypatch, [json.dumps(make_packet()), json.dumps(make_stats())])
	assert list(read_records(pcap=tmp_path / "x.pcap")) == [make_packet(), make_stats()]


def test_a_bad_line_is_skipped_and_the_rest_still_arrive(
	tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
	fake_sensor(tmp_path, monkeypatch, ["garbage", json.dumps(make_packet())])
	with caplog.at_level(logging.WARNING):
		assert list(read_records(pcap=tmp_path / "x.pcap")) == [make_packet()]
	assert "Dropped a line of sensor output" in caplog.text


def test_a_sensor_error_raises_with_what_to_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	fake_sensor(tmp_path, monkeypatch, [], exit_code=1)
	with pytest.raises(RuntimeError, match="exited with code 1.*capture permission"):
		_ = list(read_records(pcap=tmp_path / "x.pcap"))


def test_exactly_one_source_is_required() -> None:
	with pytest.raises(ValueError, match="exactly one"):
		_ = list(read_records())


def test_realtime_needs_a_pcap() -> None:
	with pytest.raises(ValueError, match="realtime without pcap"):
		_ = list(read_records(interface="lo", realtime=True))


def args_sensor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
	"""Point WIREWATCH_SENSOR at a script that writes its arguments as JSON to the returned file."""
	args_file = tmp_path / "args.json"
	script = tmp_path / "sensor"
	_ = script.write_text(f"#!{sys.executable}\nimport json, sys\njson.dump(sys.argv[1:], open({str(args_file)!r}, 'w'))\n")
	script.chmod(script.stat().st_mode | stat.S_IXUSR)
	monkeypatch.setenv("WIREWATCH_SENSOR", str(script))
	return args_file


def test_sample_every_is_passed_to_the_sensor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	args_file = args_sensor(tmp_path, monkeypatch)
	_ = list(read_records(pcap=tmp_path / "x.pcap", sample_every=10))
	assert json.loads(args_file.read_text()) == ["--read", str(tmp_path / "x.pcap"), "--sample", "10"]


def test_realtime_is_passed_to_the_sensor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	args_file = args_sensor(tmp_path, monkeypatch)
	_ = list(read_records(pcap=tmp_path / "x.pcap", realtime=True))
	assert json.loads(args_file.read_text()) == ["--read", str(tmp_path / "x.pcap"), "--realtime", "--sample", "1"]


def test_filter_and_write_are_passed_to_the_sensor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	args_file = args_sensor(tmp_path, monkeypatch)
	out = tmp_path / "out.pcap"
	_ = list(read_records(interface="eth0", capture_filter="tcp port 443", write=out))
	assert json.loads(args_file.read_text()) == [
		"--interface", "eth0", "--sample", "1", "--filter", "tcp port 443", "--write", str(out),
	]


def test_no_filter_or_write_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
	args_file = args_sensor(tmp_path, monkeypatch)
	_ = list(read_records(interface="eth0"))
	assert json.loads(args_file.read_text()) == ["--interface", "eth0", "--sample", "1"]
