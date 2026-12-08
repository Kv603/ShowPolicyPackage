"""Excel writers and worksheet limits for the access rule inventory."""

import json
import math
import re
import struct
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

import xlwt
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.styles.numbers import BUILTIN_FORMATS
from openpyxl.utils import get_column_letter
from openpyxl.utils.datetime import to_excel
from openpyxl.xml.constants import XLSM


CELL_UNITS = 32767  # Excel counts UTF-16 units.
MAX_BREAKS = 253
XML_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
DETAIL_COLUMNS = (("Rules sheet", 18), ("Excel row", 12), ("Field", 22), ("Part", 10), ("Text", 80))


def _cell_value(value):
    if isinstance(value, str) and XML_INVALID.search(value):
        # Keep otherwise unrepresentable text reversible in either file format.
        return "JSON string: " + json.dumps(value, ensure_ascii=True)
    if isinstance(value, int) and abs(value) >= 10**15:
        return str(value)  # Excel rounds numeric cells beyond 15 significant digits.
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Non-finite number cannot be written to Excel")
    return value


def _needs_detail(value):
    return (isinstance(value, str) and
            (value.count("\n") > MAX_BREAKS or len(value.encode("utf-16-le")) > 2 * CELL_UNITS))


def _chunks(value):
    start = units = breaks = 0
    for pos, char in enumerate(value):
        width = 2 if ord(char) > 0xffff else 1
        if units + width > CELL_UNITS or breaks + (char == "\n") > MAX_BREAKS:
            yield value[start:pos]
            start, units, breaks = pos, 0, 0
        units += width
        breaks += char == "\n"
    yield value[start:]


class _BiffStrings(xlwt.BIFFRecords.SharedStringTable):
    """Keep UTF-16 surrogate pairs together across BIFF8 CONTINUE records."""

    def _add_to_sst(self, value):
        if value.isascii() or max(value) <= "\uffff":
            return super()._add_to_sst(value)
        # xlwt 1.3 splits on 16-bit units. Several readers decode each record
        # independently and reject a high surrogate at the end of a record.
        data = value.encode("utf-16-le")
        first = len(value[0].encode("utf-16-le"))
        self._save_atom(struct.pack("<HB", len(data) // 2, 1) + data[:first])
        pos = first
        while pos < len(data):
            room = (8224 - len(self._current_piece)) & ~1
            end = min(pos + room, len(data))
            if end < len(data) and end > pos and 0xD8 <= data[end - 1] <= 0xDB:
                end -= 2
            self._current_piece += data[pos:end]
            if end < len(data):
                self._new_piece()
                self._current_piece = b"\x01"  # UTF-16 continuation
            pos = end


class _BinaryWriter:
    max_rows = 65536

    def __init__(self, date_columns):
        self.date_columns = date_columns
        self.book = xlwt.Workbook(encoding="utf-8")
        self.book._Workbook__sst = _BiffStrings(self.book.encoding)
        self.header = xlwt.easyxf("font: bold on, colour white; pattern: pattern solid, fore_colour dark_blue;")
        self.body = xlwt.easyxf("align: vert top, wrap on;")
        # xlwt registers Excel's built-in date/time format 22 with this casing.
        self.date_style = xlwt.easyxf("align: vert top;", num_format_str="M/D/YY h:mm")

    def sheet(self, title, columns):
        sheet = self.book.add_sheet(title)
        sheet.panes_frozen = True
        sheet.horz_split_pos = 1
        for col, (label, width) in enumerate(columns):
            sheet.col(col).width = 256 * width
            if label in self.date_columns:
                sheet.col(col).set_style(self.date_style)
        return sheet

    def append(self, sheet, row, values, height):
        if height:
            sheet.row(row).height = int(height * 20)
            sheet.row(row).height_mismatch = True
        for col, value in enumerate(values):
            if isinstance(value, datetime):
                # xlwt's datetime converter drops fractional seconds.
                sheet.write(row, col, to_excel(value), self.date_style)
            elif value is not None:
                sheet.write(row, col, value, self.header if row == 0 else self.body)


class _MacroEnabledWorkbook(Workbook):
    # MS-OFFMACRO2 allows this workbook content type without a VBA project.
    mime_type = XLSM


class _XmlWriter:
    max_rows = 1048576

    def __init__(self, date_columns):
        self.date_columns = date_columns
        self.book = _MacroEnabledWorkbook(write_only=True)
        self.header = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
        self.fill = PatternFill("solid", fgColor="17365D")
        self.body = Alignment(vertical="top", wrap_text=True)

    def sheet(self, title, columns):
        sheet = self.book.create_sheet(title)
        sheet.freeze_panes = "A2"
        for col, (label, width) in enumerate(columns, 1):
            dimension = sheet.column_dimensions[get_column_letter(col)]
            dimension.width = width
            if label in self.date_columns:
                dimension.number_format = BUILTIN_FORMATS[22]
        return sheet

    def append(self, sheet, row, values, height):
        if height:
            sheet.row_dimensions[row + 1].height = height
        cells = []
        for value in values:
            if value is None:
                cells.append(None)
                continue
            cell = WriteOnlyCell(sheet, value=value)
            if isinstance(value, str):
                cell.data_type = "s"  # Preserve leading "=" and Excel error strings as text.
            elif isinstance(value, datetime):
                cell.number_format = BUILTIN_FORMATS[22]
            if row == 0:
                cell.font, cell.fill = self.header, self.fill
            else:
                cell.alignment = self.body
            cells.append(cell)
        sheet.append(cells)
        if height:
            del sheet.row_dimensions[row + 1]  # Already streamed to XML.


class _Table:
    def __init__(self, writer, name, columns):
        self.writer, self.name, self.columns = writer, name, columns
        self.sheet_number = self.next_row = 0
        self.new_sheet()

    def new_sheet(self):
        self.sheet_number += 1
        self.title = self.name if self.sheet_number == 1 else f"{self.name} {self.sheet_number}"
        self.sheet = self.writer.sheet(self.title, self.columns)
        self.writer.append(self.sheet, 0, [label for label, _ in self.columns], 20)
        self.next_row = 1

    def reserve(self):
        if self.next_row >= self.writer.max_rows:
            self.new_sheet()
        return self.title, self.next_row + 1

    def append(self, values):
        self.reserve()
        lines = max((sum(max(1, math.ceil(len(line) / width)) for line in v.split("\n"))
                     for v, (_, width) in zip(values, self.columns) if isinstance(v, str)), default=1)
        self.writer.append(self.sheet, self.next_row, values, min(409, 15 * lines) if lines > 1 else None)
        self.next_row += 1


class RuleWorkbook:
    def __init__(self, writer, columns):
        self.rules = _Table(writer, "Rules", columns)
        self.details = None

    def append(self, row):
        location = self.rules.reserve()
        values = [_cell_value(v) for v in row]
        for i, value in enumerate(values):
            if _needs_detail(value):
                if self.details is None:
                    self.details = _Table(self.rules.writer, "Long values", DETAIL_COLUMNS)
                field = self.rules.columns[i][0]
                for part, chunk in enumerate(_chunks(value), 1):
                    self.details.append((*location, field, part, chunk))
                values[i] = f"See Long values for {location[0]} row {location[1]}, {field}"
        self.rules.append(values)


@contextmanager
def workbook_output(output, xlsm, columns, *, date_columns=()):
    writer = _XmlWriter(date_columns) if xlsm else _BinaryWriter(date_columns)
    with NamedTemporaryFile(dir=output.parent, suffix=output.suffix, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        try:
            yield RuleWorkbook(writer, columns)
        finally:
            # Saving also closes openpyxl's write-only streams and releases its
            # temporary XML files when a later input layer fails.
            writer.book.save(str(temporary))
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
