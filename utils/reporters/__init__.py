"""Pluggable reporters for multi-format output.

Each reporter consumes a :class:`~utils.findings.ReportSummary` plus a
:class:`~utils.findings.ReportContext` and writes one or more files into
the context's ``out_dir``.

The :class:`~utils.reporters.writer.ReportWriter` orchestrates dispatch
across multiple formats so callers (CLI, tests) never iterate over
``REPORTERS`` directly.
"""

from utils.reporters.base import Reporter
from utils.reporters.csv_reporter import CsvReporter
from utils.reporters.html_reporter import HtmlReporter
from utils.reporters.json_reporter import JsonReporter
from utils.reporters.md_reporter import MarkdownReporter
from utils.reporters.pdf import PdfReporter
from utils.reporters.sarif_reporter import SarifReporter
from utils.reporters.txt_reporter import TxtReporter

REPORTERS: dict[str, type[Reporter]] = {
    "txt": TxtReporter,
    "csv": CsvReporter,
    "md": MarkdownReporter,
    "json": JsonReporter,
    "html": HtmlReporter,
    "sarif": SarifReporter,
    "pdf": PdfReporter,
}

__all__ = [
    "REPORTERS",
    "CsvReporter",
    "HtmlReporter",
    "JsonReporter",
    "MarkdownReporter",
    "PdfReporter",
    "Reporter",
    "SarifReporter",
    "TxtReporter",
]
