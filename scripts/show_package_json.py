"""Conservative JSON recovery for the Excel exporter."""

import codecs
import json


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _invalid_constant(value):
    raise ValueError(f"{value} is not a JSON number")


def _trailing_commas(source):
    """Find trailing separators after values, leaving quoted text untouched."""
    quoted = escaped = False
    previous = ""
    for pos, char in enumerate(source):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
                previous = char
        elif char == '"':
            quoted = True
        elif char not in " \r\n\t":
            if char == "," and previous and previous not in "[{,:":
                end = pos + 1
                while end < len(source) and source[end] in " \r\n\t":
                    end += 1
                if end < len(source) and source[end] in "]}":
                    yield pos
            previous = char


def read_export_json(raw, name, warn):
    encoding = json.detect_encoding(raw)
    if raw.startswith((codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE,
                       codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        warn(f"JSON warning in {name!r}, line 1 column 1: removed byte-order mark")
    source = raw.decode(encoding)
    options = dict(object_pairs_hook=_unique_keys, parse_constant=_invalid_constant)
    try:
        return json.loads(source, **options)
    except json.JSONDecodeError:
        positions = list(_trailing_commas(source))
        if not positions:
            raise
    # Blanking the comma preserves positions for subsequent diagnostics.
    parts = []
    start = 0
    for pos in positions:
        parts.extend((source[start:pos], " "))
        start = pos + 1
    parts.append(source[start:])
    first = positions[0]
    line = source.count("\n", 0, first) + 1
    column = first - source.rfind("\n", 0, first)
    warn(f"JSON warning in {name!r}, line {line} column {column}: "
         f"removed {len(positions)} trailing comma(s)")
    return json.loads("".join(parts), **options)
