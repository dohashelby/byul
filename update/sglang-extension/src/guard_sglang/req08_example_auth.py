"""Generate credentials for the isolated REQ-08 EXAMPLE Gateway process."""

from dataclasses import dataclass, field
import re
from secrets import token_urlsafe

from guard.models import canonical_json, sha256_hex


FILENAME = "req08-example-auth.json"


@dataclass(frozen=True)
class Req08ExampleAuth:
    session: str
    principal_sha256: str
    config: bytes = field(repr=False)
    inference: str = field(repr=False)
    journal: str = field(repr=False)


def create_example_auth(session, model_alias):
    if (type(session) is not str or re.fullmatch(r"[0-9a-f]{32}", session) is None
            or type(model_alias) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}", model_alias) is None):
        raise ValueError("SGLANG_REQ08_EXAMPLE_AUTH_SCOPE_INVALID")
    inference, journal = token_urlsafe(32), token_urlsafe(32)
    subject = f"req08-{session}-inference"
    config = canonical_json({
        "schema_version": "runtime-auth/1.0",
        "auth_ref": f"req08-example-{session}",
        "principals": [
            {"principal_id": subject, "roles": ["inference"], "allowed_models": [model_alias],
             "token_sha256": sha256_hex(inference.encode("ascii"))},
            {"principal_id": f"req08-{session}-journal", "roles": ["viewer"],
             "token_sha256": sha256_hex(journal.encode("ascii"))},
        ],
        "route_roles": {"POST /v1/chat/completions": ["inference"], "POST /v1/completions": ["inference"],
                        "GET /api/*": ["viewer"]},
    })
    return Req08ExampleAuth(session, sha256_hex(subject.encode("ascii")), config,
                            f"Bearer {inference}", f"Bearer {journal}")
