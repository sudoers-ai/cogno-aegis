"""
cogno_aegis.principals.request_body — the companies the body of a request names.

The guard reads a body before the endpoint does, for a caller it has not let in yet. So it reads up to
a number of bytes, for a number of seconds, and no further (:class:`BodyNotRead`), and the endpoint
finds the same bytes afterwards.

An endpoint that DECLARES its body as a parameter has it read by FastAPI, whole, before any dependency
runs, this one included. The limit of those is in front of the application: a middleware, or the proxy.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from cogno_aegis.errors import AegisError

#: The longest body the guard reads. What names a company is a form's worth of fields, not a file.
MAX_BODY_SIZE = 64 * 1024
#: The seconds the whole of it has to arrive in.
BODY_DEADLINE_S = 5.0


class BodyNotRead(AegisError):
    """A body went over a limit. ``limit``: ``body_size`` or ``body_time``."""

    def __init__(self, limit: str) -> None:
        super().__init__(f"body not read: {limit}")
        self.limit = limit


async def read_body(request: Any, *, max_bytes: int = MAX_BODY_SIZE,
                    deadline_s: float = BODY_DEADLINE_S) -> bytes:
    """The body of ``request``, and the endpoint can still read it. :class:`BodyNotRead` when it is
    longer than ``max_bytes``, or is not all here in ``deadline_s`` seconds."""
    from anyio import fail_after
    pieces: List[bytes] = []
    size = 0
    try:
        with fail_after(deadline_s):
            async for piece in request.stream():
                size += len(piece)
                if size > max_bytes:
                    raise BodyNotRead("body_size")
                pieces.append(piece)
    except TimeoutError:
        raise BodyNotRead("body_time") from None
    body = b"".join(pieces)
    request._body = body                # where `Request.body` keeps what it read, and every reader looks
    if await request.body() != body:    # a version that looks elsewhere: nobody would read what we read
        raise RuntimeError("the body cannot be read again")
    return body


async def body_tenants(request: Any, *, tenant_param: str = "tenant_id", max_bytes: int = MAX_BODY_SIZE,
                       deadline_s: float = BODY_DEADLINE_S) -> Optional[Tuple[str, ...]]:
    """The companies the JSON body of ``request`` names under ``tenant_param``: at every depth, and
    each one of a name that is repeated, because a parser keeps only the last. ``None`` when the body
    is not a JSON object that names one at its top, or one of them is not text. :class:`BodyNotRead`
    when it goes over a limit (:func:`read_body`)."""
    found: List[Any] = []

    def _object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        found.extend(value for name, value in pairs if name == tenant_param)
        return dict(pairs)

    try:
        document = json.loads(await read_body(request, max_bytes=max_bytes, deadline_s=deadline_s),
                              object_pairs_hook=_object)
    except BodyNotRead:
        raise
    except Exception:  # noqa: BLE001 — a form, a body cut short, a depth nobody can read
        return None
    if (not isinstance(document, dict) or tenant_param not in document
            or any(not isinstance(tenant_id, str) for tenant_id in found)):
        return None
    return tuple(found)
