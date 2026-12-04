import pytest
from builders import make_dns, make_flow  # pyright: ignore[reportImplicitRelativeImport] -- pytest puts tests/ on sys.path; tests/ is not a package

from wirewatch.analysis import names
from wirewatch.analysis.names import DnsNames, canonical


def test_an_answer_names_its_address() -> None:
	table = DnsNames()
	assert table.process(make_dns(qname="a.example", answers=["203.0.113.1"])) == [("203.0.113.1", "a.example")]
	assert table.name_of("203.0.113.1") == "a.example"


def test_cname_answers_and_other_records_name_nothing() -> None:
	table = DnsNames()
	assert table.process(make_dns(qname="a.example", answers=["cdn.example"])) == []
	assert table.process(make_flow()) == []
	assert table.name_of("cdn.example") is None


def test_addresses_are_stored_canonical() -> None:
	table = DnsNames()
	assert table.process(make_dns(qname="v6.example", answers=["2001:0db8:0:0::1"])) == [("2001:db8::1", "v6.example")]
	assert table.name_of(canonical("2001:db8:0::1")) == "v6.example"


def test_a_later_answer_renames_the_address() -> None:
	table = DnsNames()
	_ = table.process(make_dns(qname="a.example", answers=["203.0.113.1"]))
	_ = table.process(make_dns(qname="b.example", answers=["203.0.113.1"]))
	assert table.name_of("203.0.113.1") == "b.example"


def test_oldest_name_is_dropped_past_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
	monkeypatch.setattr(names, "MAX_NAMES", 1)
	table = DnsNames()
	_ = table.process(make_dns(qname="a.example", answers=["203.0.113.1"]))
	_ = table.process(make_dns(qname="b.example", answers=["203.0.113.2"]))
	assert table.name_of("203.0.113.1") is None
	assert table.name_of("203.0.113.2") == "b.example"
