import copy
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, get_args, get_type_hints

import pytest
from pydantic import TypeAdapter

from wirewatch.records import AppRecord, WireRecord

SCHEMAS_DIR = Path(__file__).resolve().parent.parent / "schemas"
SCHEMA_SUFFIX = ".schema.json"
REF_PREFIX = "#/$defs/"

type Schema = dict[str, Any]  # pyright: ignore[reportExplicitAny] -- JSON has no fixed shape
type RecordKey = tuple[str, str]


@dataclass
class Shape:
	types: set[str] = field(default_factory=set)
	values: set[str | int | float] = field(default_factory=set)
	items: Shape | None = None
	properties: dict[str, Shape] | None = None
	required: set[str] = field(default_factory=set)
	extra: Shape | None = None


def _json_type(value: object) -> str:
	if isinstance(value, bool):
		return "boolean"
	if isinstance(value, int):
		return "integer"
	if isinstance(value, float):
		return "number"
	return "string"


def _shape(node: Schema, defs: Schema) -> Shape:
	if "$ref" in node:
		return _shape(defs[node["$ref"].removeprefix(REF_PREFIX)], defs)
	shape = Shape()
	for member in node.get("anyOf", []):
		member_shape = _shape(member, defs)
		shape.types |= member_shape.types
		shape.values |= member_shape.values
		shape.items = member_shape.items or shape.items
		shape.properties = member_shape.properties or shape.properties
		shape.required |= member_shape.required
		shape.extra = member_shape.extra or shape.extra
	declared = node.get("type", [])
	shape.types |= {declared} if isinstance(declared, str) else set(declared)
	for literal in [node["const"]] if "const" in node else node.get("enum", []):
		if literal is None:
			shape.types.add("null")
		else:
			shape.values.add(literal)
			shape.types.add(_json_type(literal))
	if "items" in node:
		shape.items = _shape(node["items"], defs)
	if "properties" in node:
		shape.properties = {name: _shape(child, defs) for name, child in node["properties"].items()}
	shape.required |= set(node.get("required", []))
	if isinstance(node.get("additionalProperties"), dict):
		shape.extra = _shape(node["additionalProperties"], defs)
	return shape


def _differences(path: str, schema: Shape, record: Shape) -> list[str]:
	found: list[str] = []
	if schema.types != record.types:
		found.append(f"{path}: the schema allows {sorted(schema.types)} but records.py has {sorted(record.types)}")
	if schema.values != record.values:
		found.append(f"{path}: the schema's enum values are {sorted(schema.values, key=str)} but records.py has {sorted(record.values, key=str)}")
	if schema.items is not None and record.items is not None:
		found += _differences(f"{path}[]", schema.items, record.items)
	if schema.extra is not None and record.extra is not None:
		found += _differences(f"{path}{{}}", schema.extra, record.extra)
	if schema.properties is None or record.properties is None:
		return found
	for name in sorted(schema.properties.keys() - record.properties.keys()):
		found.append(f"{path}.{name}: in the schema but missing from records.py")
	for name in sorted(record.properties.keys() - schema.properties.keys()):
		found.append(f"{path}.{name}: in records.py but missing from the schema")
	for name in sorted(schema.required ^ record.required):
		side = "the schema" if name in schema.required else "records.py"
		found.append(f"{path}.{name}: required in {side} but not in the other")
	for name in sorted(schema.properties.keys() & record.properties.keys()):
		found += _differences(f"{path}.{name}", schema.properties[name], record.properties[name])
	return found


def drift(label: str, schema: Schema, record: type) -> list[str]:
	derived = TypeAdapter(record).json_schema()
	return _differences(label, _shape(schema, {}), _shape(derived, derived.get("$defs", {})))


def _record_types() -> dict[RecordKey, type]:
	found: dict[RecordKey, type] = {}
	for kind, union in (("wire", WireRecord), ("app", AppRecord)):
		for record in get_args(union):
			(name,) = get_args(get_type_hints(record)["type"])
			found[(kind, name)] = record
	return found


def _schema_path(key: RecordKey) -> Path:
	kind, name = key
	return SCHEMAS_DIR / kind / f"{name}{SCHEMA_SUFFIX}"


def _load(key: RecordKey) -> Schema:
	return json.loads(_schema_path(key).read_text(encoding="utf-8"))


RECORD_TYPES = _record_types()
SCHEMA_KEYS: set[RecordKey] = {
	(path.parent.name, path.name.removesuffix(SCHEMA_SUFFIX)) for path in SCHEMAS_DIR.glob(f"*/*{SCHEMA_SUFFIX}")
}
BOTH = sorted(RECORD_TYPES.keys() & SCHEMA_KEYS)


def _ids(key: RecordKey) -> str:
	return "/".join(key)


def test_records_and_schemas_pair_up() -> None:
	without_schema = sorted(RECORD_TYPES.keys() - SCHEMA_KEYS)
	without_record = sorted(SCHEMA_KEYS - RECORD_TYPES.keys())
	assert not without_schema, (
		f"records.py has record types with no schema: {[_ids(key) for key in without_schema]}. "
		+ "Add schemas/<kind>/<type>.schema.json, or add the type to WireRecord or AppRecord only if it has one."
	)
	assert not without_record, (
		f"schemas/ has schemas with no record type in records.py: {[_ids(key) for key in without_record]}. "
		+ "Add the TypedDict and list it in WireRecord or AppRecord, or delete the schema."
	)


@pytest.mark.parametrize("key", BOTH, ids=_ids)
def test_record_matches_schema(key: RecordKey) -> None:
	differences = drift(key[1], _load(key), RECORD_TYPES[key])
	assert not differences, (
		f"records.py and {_schema_path(key).relative_to(SCHEMAS_DIR.parent)} disagree:\n"
		+ "\n".join(differences)
		+ "\nThe schema is the source of truth: change records.py to match it, or change the schema, "
		+ "the C++ emitter and the parser together in one PR."
	)


def _rename_property(schema: Schema) -> None:
	schema["properties"]["source_ip"] = schema["properties"].pop("src_ip")
	schema["required"] = [("source_ip" if name == "src_ip" else name) for name in schema["required"]]


def _drop_required(schema: Schema) -> None:
	schema["required"].remove("frame_len")


def _change_type(schema: Schema) -> None:
	schema["properties"]["frame_len"]["type"] = "string"


def _make_not_nullable(schema: Schema) -> None:
	schema["properties"]["src_port"]["type"] = "integer"


def _drop_enum_value(schema: Schema) -> None:
	schema["properties"]["proto"]["enum"].remove("icmpv6")


def _add_enum_value(schema: Schema) -> None:
	schema["properties"]["proto"]["enum"].append("sctp")


def _add_property(schema: Schema) -> None:
	schema["properties"]["extra_field"] = {"type": "integer"}
	schema["required"].append("extra_field")


DRIFTS: list[tuple[Callable[[Schema], None], str]] = [
	(_rename_property, "packet.source_ip: in the schema but missing from records.py"),
	(_rename_property, "packet.src_ip: in records.py but missing from the schema"),
	(_drop_required, "packet.frame_len: required in records.py but not in the other"),
	(_change_type, "packet.frame_len: the schema allows ['string']"),
	(_make_not_nullable, "packet.src_port: the schema allows ['integer']"),
	(_drop_enum_value, "packet.proto: the schema's enum values"),
	(_add_enum_value, "packet.proto: the schema's enum values"),
	(_add_property, "packet.extra_field: in the schema but missing from records.py"),
]


@pytest.mark.parametrize(("change", "expected"), DRIFTS, ids=lambda value: getattr(value, "__name__", None))
def test_schema_drift_is_reported(change: Callable[[Schema], None], expected: str) -> None:
	schema = copy.deepcopy(_load(("wire", "packet")))
	change(schema)
	assert any(expected in line for line in drift("packet", schema, RECORD_TYPES[("wire", "packet")]))


def test_nested_drift_is_reported() -> None:
	schema = copy.deepcopy(_load(("app", "health")))
	schema["properties"]["segments"]["items"]["properties"]["status"]["enum"].remove("bad")
	lines = drift("health", schema, RECORD_TYPES[("app", "health")])
	assert any("health.segments[].status: the schema's enum values" in line for line in lines)


def test_enum_drift_is_reported() -> None:
	schema = copy.deepcopy(_load(("wire", "flow")))
	schema["properties"]["proto"]["enum"].remove("other")
	lines = drift("flow", schema, RECORD_TYPES[("wire", "flow")])
	assert any("flow.proto" in line for line in lines)