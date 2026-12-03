import pytest
from builders import make_dns, make_packet  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis.detection.dns_failures import COOLDOWN_SECONDS, MIN_FAILURES, WINDOW_SECONDS, DnsFailureDetector
from wirewatch.records import Alert


def send(detector: DnsFailureDetector, count: int, rcode: str | None, start: float = 0.0, gap: float = 0.1) -> list[Alert]:
	"""Alerts from count lookups with the same rcode, gap seconds apart."""
	return [alert for i in range(count) for alert in detector.process(make_dns(rcode=rcode, ts=start + i * gap))]


@pytest.mark.parametrize("rcode", ["SERVFAIL", "REFUSED", None])
def test_alerts_on_failures(rcode: str | None) -> None:
	[alert] = send(DnsFailureDetector(), MIN_FAILURES, rcode)
	assert alert["device"] == "192.168.1.1"
	assert alert["evidence"]["failures"] == MIN_FAILURES


def test_quiet_when_most_lookups_work() -> None:
	detector = DnsFailureDetector()
	assert send(detector, MIN_FAILURES * 2, "NOERROR") == []
	assert send(detector, MIN_FAILURES, "SERVFAIL", start=5.0) == []


def test_quiet_on_nxdomain_slow_failures_and_other_records() -> None:
	assert send(DnsFailureDetector(), MIN_FAILURES * 2, "NXDOMAIN") == []
	assert send(DnsFailureDetector(), MIN_FAILURES * 2, "SERVFAIL", gap=WINDOW_SECONDS / 5) == []
	assert DnsFailureDetector().process(make_packet()) == []


def test_cooldown() -> None:
	detector = DnsFailureDetector()
	assert len(send(detector, MIN_FAILURES * 2, "SERVFAIL")) == 1
	assert len(send(detector, MIN_FAILURES, "SERVFAIL", start=COOLDOWN_SECONDS + 5)) == 1
