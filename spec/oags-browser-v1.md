# OAGS Browser Governance Profile v1

The identifier is `oags-browser-v1`. MUST, MUST NOT, SHOULD and MAY state
requirements, prohibitions, recommendations and options. This profile covers
the Rust core, the Chromium pipe adapter and the command-line guard in v0.1.0.
The [wire freeze](wire-compatibility.md) defines compatibility.

## 1. Authority and scope

```text
Agent ── typed tools ──> Guard ── private CDP pipes ──> Chromium
                          │                              │
Operator <── approvals ───┤                        HTTPS CONNECT
         <── checkpoints ─┤                              │
                          ├── signed ledger       Guard proxy ──> pinned IP
                          └── policy and budgets
```

The issuer controls authority. The operator supplies trusted issuer keys,
reviews requests and stores checkpoints outside the ledger. The guard MUST
keep its session key, proxy credential, browser control channel and operator
socket out of agent and page access. The agent, page, downloaded data, DNS
answers and proposed tool arguments are untrusted. A page can cause requests,
display misleading text or submit a form during a read. Each request MUST
pass policy even when a permitted tool caused it.

A local installation trusts the OS, guard, clock sources, installed browser
and operator. A privileged host or same-user process with access to guard
memory can defeat this boundary. An isolated deployment MAY place the guard,
keys and enforcement components inside a microVM or enclave. It MUST separately
protect the control and egress paths and verify evidence before claiming an
attested session. The core performs no I/O and supplies no isolation runtime.
The CLI does not attest the host. A signature alone cannot prove isolation.

The guard wraps an unmodified browser. It does not implement a browser engine,
general JavaScript execution for agents, page truth assessment, human approval
UI, TLS interception or a guarantee that a server treats GET as harmless.

## 2. Signed JSON and cryptography

Implementations MUST parse UTF-8 JSON before schema conversion. Reject duplicate
decoded names at any depth, invalid Unicode, positional arrays for records,
unknown or missing fields, and type mismatches. Signed objects use the integer
subset of [RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785).
Reject fractions, exponents, negative zero and integers outside
−9007199254740991 through 9007199254740991 on this wire. Unsigned fields
also reject negative values. Body previews have separate rules in section 5.

JCS MUST recursively sort unescaped property names by unsigned UTF-16 code
units, preserve array order and Unicode without normalization, and emit UTF-8
without extra whitespace or a BOM. Escape quotes, backslashes and controls
as in ECMAScript JSON.stringify, using short control escapes where available
and lowercase four-digit Unicode escapes for the others. Leave slash unescaped.
Use ECMAScript 6 number serialization. For this integer subset it emits ordinary
decimal digits with an optional minus sign. Reject canonicalization beyond
depth 128 with the root at depth zero.

Let H(bytes) be `sha-256:` followed by 64 lowercase hexadecimal digits of
SHA-256. D(object) is H(JCS(object)), including all signatures. Base64 uses
the standard alphabet and required padding with zero unused bits and no
whitespace. Public keys are 32 bytes and signatures are 64 bytes.

```text
unsigned = object with only its top-level signature_b64 removed
preimage = UTF8(expected schema) || 0x00 || JCS(unsigned)
signature_b64 = Base64(Ed25519.Sign(signing_key, preimage))
```

The verifier MUST select the domain from the expected record type, require
the matching schema string below and use strict Ed25519 verification on the
preimage bytes. Reject malformed signatures, noncanonical scalars and weak
keys or small-order R points. Keep nested signatures in the preimage. The
issuer signs grants and approvals. The session key signs genesis and receipts.

## 3. Exact record schemas

Each table lists the complete key set. Each name in a grouped row is a
separate required key. Only types marked `?` permit JSON null. A null key
MUST still be present. S means string, U means unsigned safe integer, D means
digest string and brackets denote arrays. Times are Unix seconds. An ID
matches `^[A-Za-z0-9_.-]{1,128}$`.

### Grant

| Keys | Type and rule |
|---|---|
| schema | S, `oags.browser.grant.v1` |
| grant_id, issuer_kid | Nonempty S |
| audience_sha256 | D, H(raw session public key) |
| session_nonce | S, 32 lowercase hex digits |
| allowed_origins | [normalized HTTPS origin], nonempty |
| allowed_subresource_origins | [normalized HTTPS origin] |
| allowed_read_path_prefixes | [path prefix] |
| allowed_ip_cidrs | [canonical private CIDR] |
| allowed_actions | [tool name], no duplicates |
| max_tool_calls, max_navigations, max_mutations | U |
| max_snapshot_bytes | U, at most 65536 |
| issued_at_unix, expires_at_unix | U |
| signature_b64 | S, issuer signature |

Generate a fresh session key and 16 random nonce bytes. Send the handshake
object with exactly `session_pubkey_b64`, `audience_sha256` and `session_nonce`.
The CLI exchanges one newline-terminated JSON message per direction on a
local Unix socket. It bounds replies to 131072 bytes and the exchange to
15 seconds. The operator returns the grant directly. Authenticate it with
the trusted key selected by issuer_kid. Require the exact handshake audience
and nonce and a positive lifetime of at most 3600 seconds. Check literal
addresses, origins and prefixes at acceptance. Empty arrays confer no entries.

For a live grant or approval, reject an issue or approval time more than
30 seconds ahead of the wall clock and expiry at or before now. At acceptance
set the monotonic end to start plus 1000 times the remaining whole seconds.
Reject overflow and times outside [start, end). Wall-clock changes MUST NOT
extend the accepted deadline.

### Approval

| Keys | Type and rule |
|---|---|
| schema | S, `oags.browser.approval.v1` |
| approval_id, nonce, pause_handle | Nonempty S |
| issuer_kid, session_nonce | S, equal to grant fields |
| grant_sha256 | D, D(signed grant) |
| audience_sha256 | D, equal to the grant audience |
| action_digest | D, section 5 |
| approved_at_unix, expires_at_unix | U |
| signature_b64 | S, same issuer as the grant |

Require a positive lifetime of at most 60 seconds, expiry no later than
grant expiry and approval no earlier than 30 seconds before grant issue.
Live verification MUST bind the handle and digest to the pending request.
Each nonce can authorize only one release in the session.

### Genesis

| Keys | Type and rule |
|---|---|
| schema | S, `oags.browser.genesis.v1` |
| ledger_id | ID |
| seq | U, zero |
| prev_receipt_sha256 | Always null |
| audience_sha256, session_pubkey_b64, session_nonce | Handshake digest, key and nonce |
| grant | Signed grant object? |
| grant_sha256, readonly_policy_sha256 | D? |
| attestation_ref | S? |
| signature_b64 | S, session signature |

Issuer-anchored genesis MUST contain the grant and D(grant) and a null
readonly_policy_sha256. Unanchored read-only genesis MUST have null grant
and grant_sha256 and D(local policy) in readonly_policy_sha256. That policy
contains exactly allowed_origins and allowed_read_path_prefixes. The CLI
uses the session nonce as ledger_id. The verifier accepts any valid ID.

### Receipt

| Keys | Type and rule |
|---|---|
| schema | S, `oags.browser.receipt.v1` |
| ledger_id | ID, equal to genesis |
| seq | U, previous sequence plus one |
| prev_receipt_sha256 | D(previous complete signed record) |
| tool_call_id | ID? |
| origin | Normalized HTTPS origin? |
| action_digest, tool_call_digest | D? |
| outcome | S, enumeration below |
| reason_code | S?, enumeration below |
| approval | Signed approval object? |
| signature_b64 | S, session signature |

Outcomes are `intent`, `executed`, `denied`, `approval_required`, `aborted`,
`uncertain` and `session_terminated`. Reasons are `BACKGROUND_REQUEST_DENIED`,
`UNSUPPORTED_HTTP_METHOD`, `UNINSPECTABLE_REQUEST_BODY`, `READ_ONLY`,
`PENDING_LIMIT`, `INVALID_APPROVAL`, `EXPIRED`, `BUDGET_EXCEEDED`,
`ACTION_DENIED`, `STALE_ELEMENT`, `SECRET_FIELD`, `URL_DENIED` and
`INVALID_REQUEST`. The CLI emits null origin and tool_call_digest.
Section 8 defines the conditional requirements.

## 4. URL and connection policy

Only HTTPS destinations are allowed. Reject missing hosts, user information,
controls, spaces, backslashes, wildcards, empty DNS labels and trailing dots.
Signed origins MUST equal the URL parser's ASCII origin serialization,
including IDNA conversion, lowercase host, brackets for IPv6 and omission of
default port 443. No path, trailing slash, query or fragment is part of an origin.

Check raw and normalized paths. Reject malformed percent escapes, encoded
percent, slash or backslash, invalid decoded UTF-8, controls and dot segments
with semicolon parameters. Prefixes MUST start with slash and contain no
escapes, query, fragment or dot segments. Match the decoded normalized path
exactly or at a slash boundary. A prefix ending in slash covers its descendants.
Check every navigation and redirect. A document read requires a primary
origin and prefix. Subresource reads can use either origin list at any path.
Mutations require a primary origin and separate approval. Read prefixes do
not authorize mutations.

Canonicalize IPv4-mapped IPv6 to IPv4 before any address test. A mapped
address cannot bypass an IPv4 denial. Apply these rules to literals and
every DNS result.

* Deny IPv4 ranges `0/8`, `100.64/10`, `127/8`, `169.254/16`, `192.0.0/24`,
  `192.0.2/24`, `192.88.99/24`, `198.18/15`, `198.51.100/24`,
  `203.0.113/24`, `224/4` and `240/4` (omitted octets are zero).
* For public IPv6 allow only `2000::/3` except `2001::/23`, `2001:db8::/32`,
  `2002::/16` and `3fff::/20`. Loopback, link-local and the link-local
  metadata address `169.254.169.254` cannot be enabled by a grant.
* Deny RFC 1918 and ULA by default. v0.1.0 permits an issuer to include a
  canonical network wholly within `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16` or `fc00::/7` in allowed_ip_cidrs. Require zero host
  bits. Only matching private addresses pass. This exception also applies
  after mapped address conversion. A deployment requiring unconditional
  private-network denial MUST issue grants with an empty list. The filter
  does not identify arbitrary metadata services by name or function.

The proxy listens on ephemeral IPv4 loopback. Require exactly one
`Proxy-Authorization` value equal to Basic plus a space and Base64 of
`guard:` followed by Base64 of a fresh 256-bit session secret. Challenge
missing or invalid credentials with 407. Supply credentials via
`Fetch.authRequired` only if `authChallenge.source == "Proxy"`. Cancel every
other challenge. Never send proxy credentials to a destination server.

Accept only CONNECT with a canonical host and explicit decimal port 1–65535.
Reject Content-Length, Transfer-Encoding and Upgrade. Check authority against
the origin lists, resolve once per connection and reject empty results or
any denied result. Connect directly to the first validated socket address
without resolving again. The tunnel carries TLS. CDP enforces paths and
methods before requests continue.

## 5. Tools, methods and approval

`BrowserTransport` exposes capabilities, typed execute, shutdown and the
following closed set of helpers. The MCP tool name supplies the action.
Reject extra arguments and raw CDP or script requests.

| Action | Arguments |
|---|---|
| browser.navigate | url string |
| browser.snapshot, browser.screenshot | none |
| browser.scroll | delta_x and delta_y, signed 32-bit integers |
| browser.wait | timeout_ms from 0 to 15000 |
| browser.click, browser.submit | element reference |
| browser.fill | element reference and value string |

An adapter without request-body pause MUST reject click, fill and submit.
Local read-only mode also rejects screenshots and all network mutations.
Check resolved fill metadata before use. Reject secret-like names, password
fields and sensitive autocomplete hints. The pipe permits text-like inputs
and text areas only. Use one active call and one gate per session. Reserve
one tool unit per admitted call and one navigation unit for navigate. Refund
only when execution did not start and no mutation was released.

Reject background requests. Inspect each paused request including redirects.
POST, PUT, PATCH and DELETE are mutations. GET, HEAD and OPTIONS are reads
only with an empty body, no X-HTTP-Method-Override or X-Method-Override,
no form submission and no active submit tool. Deny all other methods.
Treat unexpected document requests as possible forms. Only an expected
browser navigation or its tracked redirect can qualify as a document read.

An unavailable, oversized or uninspectable body MUST fail closed with
`UninspectableRequestBody`. If CDP supplies both postDataEntries and
postData and their bytes disagree, the adapter denies with `InvalidApproval`. Both source bytes and serialized
structured preview are limited to 8192 bytes. Never truncate. An empty
body yields `{"empty":true}`. Otherwise require UTF-8 and one of the
following media types, case insensitive, with at most one optional charset
parameter equal to UTF-8, optionally double quoted.

* `application/json` yields `{"json":value}`. Reject duplicate names and
  numbers outside the safe magnitude bound. A fractional or exponent
  token MUST retain its exact decimal value both in binary64 and in the
  serialized preview. For example, 1.25 passes and 0.1 fails.
* `application/x-www-form-urlencoded` yields `{"form":[[key,value],...]}`.
  Split nonempty ampersand-separated fields at the first equals sign.
  Default a missing value to the empty string. Convert plus to space and
  percent-decode valid UTF-8. Preserve order and repeated keys.

Compute action_digest as D of the following object. Names are literal.
Method and URL are the held request strings with query intact. Hash the
original body bytes. Use the initiating normalized origin and active call ID.

```json
{
  "method": "POST",
  "url": "https://example.org/save?draft=1",
  "semantic_headers": {
    "content_type": "application/json",
    "x_http_method_override": null,
    "x_method_override": null,
    "has_authorization_header": false
  },
  "body_sha256": "sha-256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
  "initiating_origin": "https://example.org",
  "tool_call_id": "call-1"
}
```

The example body is `{}`. The first three header values are strings or null.
Include only the boolean presence of Authorization. No other headers enter
this digest.

1. Hold at most 64 pending mutations. Assign a session-local `pause-N`
   handle with a 60-second monotonic lifetime. Record approval_required.
   Send type `ApprovalRequired` and request with exactly pause_handle,
   action_digest, method, full_url_with_query, semantic_headers and
   structured_body_preview. Require a signed approval in reply.
2. Verify the approval. Remove the pause on release, compare the form and
   subresource classifications, recompute the held request digest, recheck
   signatures, binding and deadlines, consume the nonce and reserve one
   mutation unit. A release ticket alone gives no permission to resume.
3. Append and sync an intent with the approval. Send a synchronous
   `{"type":"checkpoint","receipt_seq":N,"head_digest":D}` message where N
   and D denote the current sequence and head. Require exactly
   `{"type":"ack","durable":true,"receipt_seq":N,"head_digest":D}` with
   the same pins after durable storage.
4. Call `ReleaseTicket::dispatch` with a fresh monotonic time after the
   acknowledgment. Recheck both grant and approval deadlines immediately
   before continuation. Commit the reservation and continue only on success.
   On checkpoint failure or expiry, fail the paused request. Refund only
   after confirmed abort and record aborted. Stop on audit failure. An
   acknowledged continuation yields executed. This does not establish
   server-side success. Leave unresolved intents uncertain.

## 6. Snapshot contract

Treat all output as untrusted page data. The adapter supplies visibility
metadata. The core removes hidden and aria_hidden subtrees and tags script,
style, noscript, template, comment and #comment after trimming and case
folding. Replace opaque embeds and iframes without an allowed origin with
a placeholder without children or a reference. The CDP adapter maps ignored
accessibility nodes to hidden and uses role and accessible name. It does
not independently measure CSS visibility or viewport position. An adapter
that excludes off-screen content MUST mark it hidden before filtering.
Visible text can still contain prompt injection.

Default limits are 1048576 input bytes, 4096 nodes, depth 32, 4096 bytes
per string and 65536 output bytes. Use the smaller of the output limit
and max_snapshot_bytes for the complete serialized envelope. The core helper
`Limits::from_grant` (and the adapter's `with_snapshot_limit(session.max_snapshot_bytes)`)
bind this cap. Return an empty incomplete snapshot on
invalid input or limit failure. Reject if even the empty envelope cannot fit.
The envelope contains untrusted_page_data set to true, origin, doc_epoch,
incomplete, stripped_hidden_node_count and nodes. Nodes carry tag, text,
children and an optional ref_id omitted when absent.

Clients MUST treat ref_id as opaque. It contains session_id, frame_id,
doc_epoch and the backend node_id. The adapter generates it from the current
page and snapshot. Require matching session, frame, navigation generation
and membership in the retained reference set. Clear references on navigation,
advance the generation on main-frame commit and reject stale elements.
References are scoped identifiers and convey no independent authority.

## 7. Chromium transport

The supervisor MUST set both core dump limits to zero (`RLIMIT_CORE=0`),
discard inherited descriptors at startup, use a fresh locked profile and
retain the browser sandbox. Verify the launcher SHA-256 when a pin is supplied.
The digest covers the executable only. A pinned script launcher is rejected.

Use `--remote-debugging-pipe` with child FD 3 for input and FD 4 for output,
NUL-delimited CDP messages and no TCP debugging listener. Before auto-attach,
query `Browser.getBrowserCommandLine` and fail closed on missing, repeated,
altered or unknown switches. Require the launcher flags and the exact
session proxy. Only explicitly recognized browser additions are accepted.
Disable QUIC, extensions and proxy bypass for loopback. The proxy socket
is separate from debugging.

Auto-attach with debugger wait. Arm request interception and authentication,
bypass service workers, block ws and wss URLs and install a non-writable,
non-configurable throwing WebSocket constructor and a disabled sendBeacon
before resuming supported targets. Install the protection for new documents.
Close unsupported or unarmed targets and fail if containment fails. The
`doctor` command probes the constructor and checks runtime flags. These
checks do not establish total network isolation against a compromised browser.

## 8. Ledger verification and conformance

The core accepts a nonempty JSON array up to 16 MiB. The CLI also accepts
newline-delimited records with a required final newline and writes canonical
records in that form. A writer reserves 2048 bytes for termination.

1. Verify genesis, its key, nonce, audience and signature. Authenticate the
   embedded grant and digest for issuer-anchored mode. For historical data
   check signed lifetime constraints without testing expiry against today's
   clock. Use `--issuer-pubkey` for one trusted Base64 key or a file with that key,
   or `--issuer-keyring` for a JSON map from key IDs to Base64 keys. The
   CLI requires an anchor by default. Unanchored read-only mode
   requires `--allow-unanchored-readonly` and no supplied issuer keys.
2. Require each record's exact schema, ledger ID, sequence, predecessor
   digest and session signature. Verify the first receipt against D(genesis).
   Reject records after session_terminated. A terminal record is optional.
3. Require a signed approval exactly for intent. Verify its issuer, grant,
   session, lifetime, digest and unused nonce. Require tool_call_id and
   action_digest. Count open intents per (tool_call_id, action_digest).
   An executed or aborted receipt with a digest MUST close one matching
   intent. Without a digest it MUST NOT refer to a call with open intents.
   Other outcomes do not remove intents. Report remaining call IDs as
   uncertain even if the chain verifies.
4. Enforce supplied `--expected-ledger-id`, `--expected-min-seq` and
   `--expected-head-digest` pins. An intact prefix can pass without an
   external checkpoint. Report trust_mode, head_digest, receipt_seq,
   uncertain and attested. An attestation verifier MUST authenticate the
   measurement, fresh challenge, nonce and exact session key. A reference
   alone is insufficient. The CLI has no verifier and fails closed with
   `--require-attestation`.

Implementations MUST reproduce the [golden vectors](vectors/) using the
[verification procedure](wire-compatibility.md). The workspace exercises
them with `cargo test --locked -p oags-browser-core`.
