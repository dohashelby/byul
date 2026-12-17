"""Local-only Gateway adapters. Omitted from customer packages."""


def report_reader(path):
    from serving_runtime.devtools.lab_report import LabReportSource

    return LabReportSource(path)


def start_engine(port, receipts):
    from serving_runtime.devtools.mock_engine import MockEngine

    return MockEngine(port=port, receipts_path=receipts).start()
