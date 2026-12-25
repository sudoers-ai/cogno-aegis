# The guard of a FastAPI application — `cogno_aegis.principals`

What `make_access_dependency` looks at, and what the host has to declare for it to look in the right
place. Everything it cannot tell is a refusal.

## The full path

A route is decided by its **whole** path template, as the outermost Starlette or FastAPI application
serves it: every mount, every prefix, and the route's own end.

| The route `/plans` is | The template is |
|---|---|
| in a router included in the application | `/plans` |
| in a router included with `prefix="/internal"` | `/internal/plans` |
| in an application mounted at `/internal` | `/internal/plans` |
| in an application mounted at `/company/{tenant_id}` | `/company/{tenant_id}/plans` |
| behind a proxy that adds `/api` (`root_path`) | without `/api` |

- **Write the tables with these templates**, the lists of `RouteTable` and of `CallPolicy` alike. A
  list written with the ends alone opens nothing that is included or mounted, and an entry of
  `tenant_fragments` or `self_*` matches wherever it is in the whole path.
- What is read of the framework is proved before it is used: the template has to spell the whole
  address, with the values the route was given. When it does not, the answer is a `403` for everybody,
  the platform included, and the log says `scope=route`. The usual causes: a mounted application with a
  `root_path` of its own; a mount and a route that both have a parameter of the same name; a mount that
  a middleware hides from the application above it.
- **A route is what its path says it is.** An endpoint that is served under another path than the one that
  is declared is another route there: outside `body_scoped`, where nobody reads the company its body
  names. Declare every path it is served under.
- **What is before the outermost application is not in the template.** A proxy's prefix is one, and so
  is a dispatcher of another framework that shares the address between two applications: the guard
  cannot tell one from the other. Give each of those applications a guard of its own.

## Websockets

A websocket is refused in every case, whoever asks and whatever the tables say: the connection does not
open, for the platform either. Check its caller in the endpoint, before you accept it.

## The company

Every company a call names is the caller's own, or the call is a `403`: in the path (a mount's
parameter included), in the query (each time it is repeated), and in the body of a route of
`body_scoped`.

- **Declare in `body_scoped` every route that reads a company in its body.** Of any other route
  nobody reads the body.
- **That body is JSON.** The request says so once (`Content-Type: application/json`, with no charset or
  with `utf-8`), the bytes are UTF-8, and no object has a name twice. Anything else names no company
  and is a `403`. A route that takes a form names its company in its path or in its query.
- **It is read up to 64 KiB** (`max_body_size`; over it, a `413`) **and for 5 seconds**
  (`body_deadline_s`; over it, a `408`), and only when the credential, the role and the rest of the
  call have passed. The endpoint reads the same bytes again.
- An endpoint that declares its body as a parameter (`body: Order`) has it read by FastAPI, whole,
  **before** any dependency runs, for anybody. Put the limit of those in front of the application, in
  the proxy or in a middleware.
- **Not seen**: a company in a header, or under another name, and the rows of a `self_*` route.

So the endpoint keeps its own check, and compares the company it is about to serve with
`principal.tenant_id`. The guard is the first lock and that one is the second.

## The secrets

The service key and the secret of the tokens have at least 32 bytes (`cogno_aegis.generate_secret()`),
and a guard is not built with less, nor with one that holds only blanks (`is_blank_secret`: a key of NULs
is the empty key, whatever its length). `unsafe_allow_short_*` is for the days it takes to change one, and
each start logs `event=short_secret_allowed` with the class that holds it, and nothing about it.

## The companies

`company_disabled` serves a company its store **knows**. Every company needs its row, the one a public
page is served for included: `get` answers `None` for one that has none, never a default
configuration, and that company is switched off.
