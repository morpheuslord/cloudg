---
title: Security advisories
description: Security issues fixed in cloudg, which releases they affect, and what to do on a release that does not have the fix.
---

Security issues fixed in cloudg, which releases they affect, and what to do if you cannot upgrade yet. How to report a new one is in [SECURITY.md](https://github.com/morpheuslord/cloudg/blob/main/SECURITY.md).
{ .lede }

**Fixed in** 0.8.0 &middot; **Affected** 0.6.0 to 0.7.1, the releases that ship the MCP server &middot; **Upgrade** `pipx upgrade cloudg` or `pip install -U "cloudg[all]==0.8.0"`
{ .page-meta }

All eight issues below are in `cloudg mcp serve`, the MCP server added in 0.6.0. The CLI pipeline (`cloudg run`, `map`, `scan`, `report`, `gate`) is not affected, apart from the symlink part of CLOUDG-2026-002. Most of them need an MCP client that can already reach the server, so the first thing to check on an older release is how the server is exposed: bound to `127.0.0.1` (the default) and used from one desktop client, the practical risk is low. Bound to a network address, it is not.

They came out of a review of the MCP layer, and each one was fixed before it was published here.

| ID | Issue | Severity | Fixed in |
|---|---|---|---|
| CLOUDG-2026-001 | Handler errors returned raw exception text to the client | Low | 0.8.0 |
| CLOUDG-2026-002 | Loading a scanner directory walked it without limits and followed symlinks | Medium | 0.8.0 |
| CLOUDG-2026-003 | An empty `--host` bound every interface but was treated as loopback | Medium | 0.8.0 |
| CLOUDG-2026-004 | Network binds were allowed without authentication | Medium | 0.8.0 |
| CLOUDG-2026-005 | Resource deny rules were checked against the pseudonymised URI | Medium | 0.8.0 |
| CLOUDG-2026-006 | Cached resource reads skipped URI access rules | Medium | 0.8.0 |
| CLOUDG-2026-007 | Expensive SPARQL queries kept running after the tool timed out | Low | 0.8.0 |
| CLOUDG-2026-008 | Session ids were not always bound to the principal that created them | Low | 0.8.0 |

## CLOUDG-2026-001: handler errors returned raw exception text

When a tool, resource or prompt handler raised an unexpected exception, the client got `ExceptionType: message` as the error. Under a profile with no output transforms that text went out unchanged, and exception messages can hold local file paths, ARNs, library internals and values the pseudonym vault has never seen. Loading a scanner report that failed to parse did the same with the parser's message.

**Fix.** The client now gets a fixed message with a short reference, `Tool failed with an internal error (ref 3f2a9c1e). The server log has the details.`, and the reference is also in the error's data as `error_ref`. The traceback is logged on the server under the same reference. Errors cloudg raises on purpose (invalid arguments, not found, access denied) are unchanged.

**Before upgrading.** Use the `strict` policy profile, which pseudonymises known values in error text, and keep the server on loopback.

## CLOUDG-2026-002: unbounded scanner directory walks

Detecting what kind of file `load_dataset` was given was bounded, but loading a scanner directory then walked it with no depth or file limit. An MCP client could point it at a very large tree inside the allowed roots and keep the server busy. The Prowler parser also followed symlinked folders, so a symlink placed inside an allowed root could make it read JSON files outside the roots, which the roots check never saw because it only looked at the top-level path. `cloudg ingest` and `cloudg report -i` followed those symlinks too.

**Fix.** One walker now lists report files for all four scanners. It never follows symlinks to files or folders and only returns regular files. From the MCP server it refuses trees deeper than 6 levels, with more than 10,000 entries or more than 1,000 report files, and checks every file against the allowed roots; the `ingest_reports` tool uses the same limits. The CLI keeps generous limits and skips symlinks with a warning.

**Before upgrading.** Set `CLOUDG_MCP_ALLOWED_ROOTS` to directories that only you can write to, and don't keep symlinks in them.

## CLOUDG-2026-003: empty `--host` treated as loopback

`cloudg mcp serve --transport http --host ""` listened on every interface, because an empty bind address means all of them, but cloudg counted it as loopback. So it printed no unauthenticated-bind warning, and the DNS rebinding guard only asked for a loopback `Host` header, which any client that is not a browser can send. Without `--auth-token` every tool was open to the network.

**Fix.** An empty host is not loopback any more, and an empty or blank `--host` is refused with a message that points to `0.0.0.0` or `127.0.0.1`.

**Before upgrading.** Always pass an explicit `--host`.

## CLOUDG-2026-004: network binds without authentication

Binding the HTTP server to an address other than loopback without `--auth-token` was allowed. The native server logged a warning; the SDK and fastmcp flavors printed nothing. Anyone who could reach the port could call every tool, including the live-scan tools that use the host's cloud credentials. Those two flavors also ran uvicorn with no connection cap or request-head limit.

**Fix.** A non-loopback HTTP bind without a token is refused on every flavor:

```text
refusing to serve on 0.0.0.0 without authentication: anyone who can reach it could call every cloudg tool. Set --auth-token (or $CLOUDG_MCP_AUTH_TOKENS), bind 127.0.0.1, or pass --allow-unauthenticated if something in front of the server already authenticates callers
```

`--allow-unauthenticated` (or `CLOUDG_MCP_ALLOW_UNAUTHENTICATED`) is there for a deployment behind an authenticating proxy, and every flavor logs a warning when it is used. The SDK and fastmcp flavors now run uvicorn with the native server's connection cap and header limit.

**Before upgrading.** Never bind a network address without `--auth-token`.

## CLOUDG-2026-005: resource deny rules checked against pseudonyms

Under a pseudonymising profile a client only sees tokens, so it reads `cloudg://assets/<token>`. The access check ran on that URI before the token was turned back into the real name, so a deny rule written with real names, such as `cloudg://assets/bastion*`, never matched, and the handler then served `bastion-prod`. Tool rules were not affected, because they match on tool names.

**Fix.** The check now runs on both the URI as sent and the URI rebuilt from the real values. A deny on either one wins; an allow-list has to match one of them.

**Before upgrading.** Write resource deny rules against the token form as well, or deny the whole template.

## CLOUDG-2026-006: cached resource reads skipped URI rules

With `--cache-ttl` set, a cache hit re-checked access without the resource URI, so URI deny rules, on the token form or on the real name, did not apply to a read that was already cached. A principal denied by such a rule could be served a resource another principal had read.

**Fix.** Cache hits now go through the same access check as a fresh read, with the same audit record and rate limit, and cached entries are keyed on the URI forms, so a token that now restores to a different value misses the old entry.

**Before upgrading.** Don't set `--cache-ttl` on a server whose policy has URI rules.

## CLOUDG-2026-007: SPARQL work continued after the timeout

`sparql_query` capped rows and checked a deadline while rows were read, but `ORDER BY`, `GROUP BY` and `CONSTRUCT` do all their work before the first row. Those were only bounded by the 120 second tool timeout, and that timeout stopped waiting without stopping the thread. A client could start several expensive queries and keep the server's worker threads busy long after each call had returned.

**Fix.** Each query runs in a forked worker that shares the graph and is killed shortly after the 60 second deadline, with a 1 GiB memory cap on Linux. At most two queries run per server and one per principal; extra calls fail at once with a busy error. Where `fork` is not available (Windows) queries run in a thread under the same limits.

**Before upgrading.** Deny `sparql_query` in the policy for principals that don't need it.

## CLOUDG-2026-008: session ids not always bound to their principal

On the SDK and fastmcp flavors, MCP session ids were bound to the principal that created them, with gaps: ids from the legacy HTTP+SSE transport were never bound, and once 10,000 ids had been seen the oldest bindings were dropped and an unbound id was accepted from any caller. Another authenticated principal holding such an id could use that session.

**Fix.** With tokens configured, a request whose session id is not bound to its caller (unknown, dropped, or another principal's) gets 404, which makes a client start a new session. SSE session ids are bound too, and the number of bindings follows the session cap.

**Before upgrading.** Give each client its own token and prefer the streamable HTTP transport over `sse`.

## Hardening in the same release

Two changes that are not vulnerabilities on their own:

- `--registry` only calls a `Registry` subclass, or a function annotated `-> Registry` or marked `cloudg_registry_factory = True`. Before, it called any zero-argument callable it was pointed at, which needs local operator access to exploit but was a bad default.
- An `--auth-token` that contains whitespace is refused instead of being split into two tokens.
