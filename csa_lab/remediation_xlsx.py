"""Export the offline report's remediation plan as an editable, text-only XLSX."""

from base64 import b64encode
from collections import defaultdict
from io import BytesIO
import re
from textwrap import wrap
from xml.sax.saxutils import escape
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


_COLUMNS = (
    ("Prioriteet", 14), ("Leid", 40), ("Mõjutatud arvutid", 30), ("Parandustegevus", 54),
    ("Põhjus", 44), ("Seotud CVE- või kontrolli-ID-d", 31), ("Tootja viited", 52),
    ("Kontrollisamm", 46), ("Vastutaja", 22), ("Tähtaeg", 16), ("Staatus", 18), ("Märkused", 36),
)
_SHEET = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PACKAGE = "http://schemas.openxmlformats.org/package/2006"
_INVALID_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_ESCAPED_TEXT = re.compile(r"_(?=x[0-9a-fA-F]{4}_)")


def _per_device(values):
    """Keep common values compact and identify every device when values differ."""
    if len(set(values.values())) == 1:
        return next(iter(values.values()))
    return "\n".join(f"{name}: {value or '—'}" for name, value in values.items())


def _work_rows(plan):
    """Project one grouped HTML action per row, retaining installation-specific evidence."""
    for action in sorted(plan, key=lambda row: row["priority"]):
        installations = defaultdict(list)
        for target in action["targets"]:
            installations[target["anchor"]].append(target)
        findings, identifiers, references = {}, {}, {}
        for endpoint in action["affectedEndpointLinks"]:
            name = endpoint["name"]
            targets = installations[endpoint["anchor"]]
            labels = [f'{target["software"]} {target["version"]}' for target in targets]
            ids = endpoint["relatedFindings"]
            if not labels:
                labels = [action["controlTitles"][key] for key in ids if key in action["controlTitles"]]
            findings[name] = "\n".join(labels) or action["reason"]
            identifiers[name] = ", ".join(ids)
            references[name] = "\n".join(sorted({url for target in targets for url in target["vendorAdvisoryUrls"]}))
        yield (
            action["priority"], _per_device(findings), ", ".join(findings), action["action"],
            f'{action["priorityBasis"]}\n{action["reason"]}', _per_device(identifiers),
            _per_device(references), action["verificationGuidance"], "", "", "", "",
        )


def _cell(value):
    # Explicit inline strings preserve leading zeroes, formula prefixes and
    # literal SpreadsheetML escapes. No formula or external link is generated.
    value = _INVALID_XML.sub("\ufffd", str(value))
    return escape(_ESCAPED_TEXT.sub("_x005F_", value)).replace("\r", "&#13;")


def _row(number, values):
    cells = []
    lines = 1
    for index, (value, (_, width)) in enumerate(zip(values, _COLUMNS, strict=True)):
        column = chr(ord("A") + index)
        style = 1 if number == 1 else 2 if index == 0 and value == "P1" else 0
        cells.append(
            f'<c r="{column}{number}" s="{style}" t="inlineStr">'
            f'<is><t xml:space="preserve">{_cell(value)}</t></is></c>'
        )
        lines = max(lines, sum(max(1, len(wrap(line, width - 3))) for line in str(value).split("\n")))
    height = 32 if number == 1 else min(409, 6 + lines * 15)
    return f'<row r="{number}" ht="{height}" customHeight="1">{"".join(cells)}</row>'


def _worksheet(plan):
    rows = [_row(1, [name for name, _ in _COLUMNS])]
    rows.extend(_row(index, row) for index, row in enumerate(_work_rows(plan), 2))
    columns = "".join(
        f'<col min="{i}" max="{i}" width="{width}" customWidth="1"/>'
        for i, (_, width) in enumerate(_COLUMNS, 1)
    )
    area = f"A1:{chr(64 + len(_COLUMNS))}{len(rows)}"
    xml = f"""<worksheet xmlns="{_SHEET}">
    <dimension ref="{area}"/>
    <sheetViews><sheetView workbookViewId="0">
      <pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>
      <selection pane="bottomLeft" activeCell="A2" sqref="A2"/>
    </sheetView></sheetViews>
    <sheetFormatPr defaultRowHeight="15"/>
    <cols>{columns}</cols>
    <sheetData>{"".join(rows)}</sheetData>
    <autoFilter ref="{area}"/>
    </worksheet>"""
    return xml, f"$A$1:${chr(64 + len(_COLUMNS))}${len(rows)}"


_STYLES = f"""<styleSheet xmlns="{_SHEET}">
  <fonts count="3">
    <font><sz val="11"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF16344B"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FF982326"/><name val="Calibri"/></font>
  </fonts>
  <fills count="4">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFDCEAF3"/><bgColor indexed="64"/></patternFill></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FFFCE4E4"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="3">
    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyAlignment="1">
      <alignment vertical="top" wrapText="1"/>
    </xf>
    <xf numFmtId="49" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1">
      <alignment vertical="center" wrapText="1"/>
    </xf>
    <xf numFmtId="49" fontId="2" fillId="3" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyAlignment="1">
      <alignment vertical="top" wrapText="1"/>
    </xf>
  </cellXfs>
  <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>"""


def remediation_workbook(plan):
    """Embed a deterministic, self-contained workbook in the report's download link."""
    sheet, filter_area = _worksheet(plan)
    parts = {
        "[Content_Types].xml": f"""<Types xmlns="{_PACKAGE}/content-types">
          <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
          <Default Extension="xml" ContentType="application/xml"/>
          <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
          <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
          <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
        </Types>""",
        "_rels/.rels": f"""<Relationships xmlns="{_PACKAGE}/relationships">
          <Relationship Id="rId1" Type="{_REL}/officeDocument" Target="xl/workbook.xml"/>
        </Relationships>""",
        "xl/workbook.xml": f"""<workbook xmlns="{_SHEET}" xmlns:r="{_REL}">
          <bookViews><workbookView/></bookViews>
          <sheets><sheet name="Parandusplaan" sheetId="1" r:id="rId1"/></sheets>
          <definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">Parandusplaan!{filter_area}</definedName></definedNames>
        </workbook>""",
        "xl/_rels/workbook.xml.rels": f"""<Relationships xmlns="{_PACKAGE}/relationships">
          <Relationship Id="rId1" Type="{_REL}/worksheet" Target="worksheets/sheet1.xml"/>
          <Relationship Id="rId2" Type="{_REL}/styles" Target="styles.xml"/>
        </Relationships>""",
        "xl/worksheets/sheet1.xml": sheet,
        "xl/styles.xml": _STYLES,
    }
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name, xml in parts.items():
            archive.writestr(ZipInfo(name), xml.encode("utf-8"), compress_type=ZIP_DEFLATED)
    return b64encode(buffer.getvalue()).decode("ascii")
