"""Turns lines of sensor output into typed wire records, dropping any line that is not a valid record.

A line is kept only if it is a JSON object whose "type" names a wire record in records.py, whose "v" is the version
that record declares, and whose keys and values fit that record exactly: no missing or extra keys, and each value
allowed by its annotation. Ranges and patterns that only schemas/ states (ports up to 65535, MAC format) are not
checked here. A dropped line is logged as a warning and never raises.
"""

import json
import logging
from collections.abc import Callable
from types import UnionType
from typing import Literal, cast, get_args, get_origin, get_type_hints

from wirewatch.records import WireRecord

logger = logging.getLogger(__name__)

type Check = Callable[[object], bool]

LOGGED_LINE_CHARS = 200  # enough to recognize a line in the log without flooding it


def _check_for(annotation: object) -> Check:
	"""A function that tells whether a decoded JSON value fits a records.py annotation.

	Raises TypeError for an annotation form wire records don't use, so a new form fails at import, not per line.
	"""
	origin = get_origin(annotation)
	args = get_args(annotation)

	if annotation is type(None):

		def is_null(value: object) -> bool:
			return value is None

		return is_null

	if origin is Literal:

		def is_allowed(value: object) -> bool:
			# compare types too, so true never passes for 1 and 1.0 never passes for 1
			return any(value == allowed and type(value) is type(allowed) for allowed in args)

		return is_allowed

	if origin is UnionType:
		alternatives = [_check_for(arg) for arg in args]

		def is_any(value: object) -> bool:
			return any(check(value) for check in alternatives)

		return is_any

	if origin is list:
		item_check = _check_for(args[0])

		def is_list(value: object) -> bool:
			return isinstance(value, list) and all(item_check(item) for item in cast(list[object], value))

		return is_list

	if annotation is float:

		def is_number(value: object) -> bool:
			# JSON has one number type, so a whole number like 1700000000 is a valid float field
			return isinstance(value, int | float) and not isinstance(value, bool)

		return is_number

	if annotation is int:

		def is_integer(value: object) -> bool:
			return isinstance(value, int) and not isinstance(value, bool)

		return is_integer

	if annotation is str:

		def is_string(value: object) -> bool:
			return isinstance(value, str)

		return is_string

	raise TypeError(
		f"Wire records can't use the annotation {annotation!r}: the sensor parser has no check for it. "
		+ "Use a type the parser checks, or add a case for it to _check_for in backend/parse.py."
	)


def _record_type(record: type) -> str:
	"""The value of a record's "type" field, e.g. "packet" for Packet."""
	(name,) = get_args(get_type_hints(record)["type"])
	return name


_RECORDS: dict[str, type] = {_record_type(record): record for record in get_args(WireRecord)}
_FIELD_CHECKS: dict[str, dict[str, Check]] = {
	name: {field: _check_for(hint) for field, hint in get_type_hints(record).items()} for name, record in _RECORDS.items()
}


def _problem(value: object) -> str | None:
	"""What is wrong with a decoded line, in a few words, or None when it is a valid wire record."""
	if not isinstance(value, dict):
		return f"it is a JSON {type(value).__name__}, not an object"
	record = cast(dict[str, object], value)  # json.loads only makes str keys

	kind = record.get("type")
	if not isinstance(kind, str) or kind not in _FIELD_CHECKS:
		return f'its "type" is {kind!r}, not one of {", ".join(sorted(_FIELD_CHECKS))}'
	checks = _FIELD_CHECKS[kind]
	# a different version may have different fields, so report the version before comparing keys
	if "v" in record and not checks["v"](record["v"]):
		return f'it is {kind} version {record["v"]!r}, which this build does not read'

	missing = checks.keys() - record.keys()
	if missing:
		return f"the {kind} record is missing {', '.join(sorted(missing))}"
	extra = record.keys() - checks.keys()
	if extra:
		return f"the {kind} record has fields its schema does not define: {', '.join(sorted(extra))}"

	for field, check in checks.items():
		if not check(record[field]):
			return f"{field} is {record[field]!r}, which records.{_RECORDS[kind].__name__} does not allow"
	return None


def parse_line(line: str) -> WireRecord | None:
	"""One line of sensor output as its wire record, or None when the line is not a valid record.

	Surrounding whitespace, including a CRLF line ending, is ignored. A None result has already been logged as a
	warning with the reason; callers just skip it.
	"""
	try:
		value: object = json.loads(line)
	except json.JSONDecodeError as error:
		_log_dropped(line, f"it is not valid JSON ({error.msg} at column {error.colno})")
		return None

	problem = _problem(value)
	if problem is not None:
		_log_dropped(line, problem)
		return None
	return cast(WireRecord, value)


def _log_dropped(line: str, reason: str) -> None:
	logger.warning(
		"Dropped a line of sensor output because %s. The sensor's output and records.py disagree, so check that "
		+ "the sensor and the Python package were built from the same commit. Line: %.*s",
		reason,
		LOGGED_LINE_CHARS,
		line.strip(),
	)
