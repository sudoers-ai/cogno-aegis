"""
cogno_aegis.principals.request_body — the companies the body of a request names.

The guard reads a body before the endpoint does, for a caller it has not let in yet. So it reads up to
a number of bytes, for a number of seconds, and no further (:class:`BodyNotRead`), and the endpoint
finds the same bytes afterwards.

And it reads them only where every reader reads the same: one body that is JSON in UTF-8, says so, and
gives each name once. The same bytes sent as a form name a company the JSON does not have, and a name
that is repeated is the first for one parser and the last for the next. So a route that takes a form
does not belong in ``body_scoped``: it names its company in its path or in its query.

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
_UTF8 = ("charset=utf-8", 'charset="utf-8"')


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


def _is_json(request: Any) -> bool:
    """Does ``request`` say, once, that its body is ``application/json`` in UTF-8? No body type but
    this one, no other charset, and no option nobody expects."""
    said = request.headers.getlist("content-type")
    if len(said) != 1:
        return False
    kind, *options = (part.strip().lower() for part in said[0].split(";"))
    return kind == "application/json" and all(option in _UTF8 for option in options)


async def body_tenants(request: Any, *, tenant_param: str = "tenant_id", max_bytes: int = MAX_BODY_SIZE,
                       deadline_s: float = BODY_DEADLINE_S) -> Optional[Tuple[str, ...]]:
    """The companies the JSON body of ``request`` names under ``tenant_param``, at every depth.
    ``None``, which is an unknown answer, when the request does not say that its body is JSON (nothing
    is read then), when an object of it has a name twice, when it is not an object that names a company
    at its top, or when one of them is not text. :class:`BodyNotRead` when it goes over a limit
    (:func:`read_body`)."""
    if not _is_json(request):
        return None
    found: List[Any] = []

    def _object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        said = dict(pairs)
        if len(said) != len(pairs):
            raise ValueError("a name is there twice")
        found.extend(value for name, value in pairs if name == tenant_param)
        return said

    try:
        body = await read_body(request, max_bytes=max_bytes, deadline_s=deadline_s)
        document = json.loads(body.decode("utf-8"), object_pairs_hook=_object)
    except BodyNotRead:
        raise
    except Exception:  # noqa: BLE001 — another charset, a body cut short, a depth nobody can read
        return None
    if (not isinstance(document, dict) or tenant_param not in document
            or any(not isinstance(tenant_id, str) for tenant_id in found)):
        return None
    return tuple(found)
