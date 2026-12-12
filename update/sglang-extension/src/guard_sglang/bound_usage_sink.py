"""Attach C's protected arrival journal to the existing SGLang receiver."""

from contextlib import closing, contextmanager
from pathlib import Path

from guard.models import sha256_hex

from . import usage_sink
from .field_preparation import prepare_usage_receiver
from .native_c.usage_arrival import BoundArrivalWriter, review_bound_arrivals


def _official_source():
    return sha256_hex(Path(usage_sink.__file__).read_bytes())


@contextmanager
def open_bound_usage_sink(store, plan_ref, side, sink_id, *, address, port, journal_path, target_sha256,
                          session, attempt, tls=None):
    """Yield the one official receiver after the journal's handler is bound."""
    prepared = prepare_usage_receiver(store, plan_ref, side, sink_id)
    writer = BoundArrivalWriter(
        prepared, journal_path=journal_path, target_sha256=target_sha256, session=session,
        attempt=attempt, main_source_sha256=_official_source(),
    )
    with closing(writer):
        server = usage_sink.open_usage_sink(
            address=address, port=port, scope_sha256=prepared["scope_sha256"],
            allowed_fields=prepared["allowed_fields"], receive=writer, tls=tls,
        )
        with server:
            writer.bind_handler(server.RequestHandlerClass.do_POST)
            yield server


def review_usage_journal(store, plan_ref, side, sink_id, *, journal, journal_sha256, target_sha256,
                         session, attempt):
    prepared = prepare_usage_receiver(store, plan_ref, side, sink_id)
    limit = 2 * 1024 * 1024
    with Path(journal).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or sha256_hex(raw) != journal_sha256:
        raise ValueError("SGLANG_USAGE_JOURNAL_PIN_MISMATCH")
    return review_bound_arrivals(
        prepared, raw, target_sha256=target_sha256, session=session, attempt=attempt,
        main_source_sha256=_official_source(),
    )
