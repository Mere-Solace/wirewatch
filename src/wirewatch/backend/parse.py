"""Turns one line of sensor output into a wire record. A line that is not a valid record is logged and dropped."""

import logging
from typing import Annotated

from pydantic import Field, TypeAdapter, ValidationError

from wirewatch.records import WireRecord

logger = logging.getLogger(__name__)

LOGGED_LINE_CHARS = 200  # enough to recognize a line in the log without flooding it

# The "type" key picks the record type directly, so an error names the field that is wrong, not every type that failed.
_ADAPTER: TypeAdapter[WireRecord] = TypeAdapter(Annotated[WireRecord, Field(discriminator="type")])


def parse_line(line: str) -> WireRecord | None:
	"""The wire record on one line of sensor output, or None when the line is not a valid record.

	Surrounding whitespace, including a CRLF line ending, is ignored. A None result has already been logged as a
	warning with the reason, so callers just skip it.
	"""
	try:
		return _ADAPTER.validate_json(line.strip())
	except ValidationError as error:
		logger.warning(
			"Dropped a line of sensor output: %s. Line: %r. The sensor and wirewatch.records disagree; "
			+ "rebuild both with uv run scripts/dev.py, and if it persists, report it with this line.",
			_reason(error),
			line.strip()[:LOGGED_LINE_CHARS],
		)
		return None


def _reason(error: ValidationError) -> str:
	"""The first problem Pydantic found, as "field: message", plus how many more there were."""
	first = error.errors()[0]
	where = ".".join(str(part) for part in first["loc"])
	reason = f"{where}: {first['msg']}" if where else first["msg"]
	more = error.error_count() - 1
	return f"{reason} (and {more} more)" if more else reason
