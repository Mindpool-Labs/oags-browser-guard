# Wire compatibility for v0.1.0

## Frozen contract

The [v1 profile](oags-browser-v1.md) defines the exact fields and validation
rules for `oags.browser.grant.v1`, `oags.browser.approval.v1`,
`oags.browser.genesis.v1` and `oags.browser.receipt.v1`. The schema string
also selects the signing domain. Package and schema versions are independent.

Readers MUST reject duplicate, unknown and missing keys, including in
embedded signed records. Rust uses `#[serde(deny_unknown_fields)]` together
with a duplicate-aware parser and exact object-key checks. A nullable value
MUST retain its key. Grants and approvals have no nullable fields. Genesis
requires a null predecessor and the applicable policy fields. Receipts
require every key even when no approval, reason, origin or call data applies.
Omission and null produce different signed bytes. Never insert defaults
before verification.

## Golden vectors

| Fixture | Required comparison |
|---|---|
| [jcs_utf16_sort.json](vectors/jcs_utf16_sort.json) | UTF-16 ordering of supplementary and private-use characters |
| [jcs_string_escaping.json](vectors/jcs_string_escaping.json) | Control escapes, quote, reverse solidus, slash and Unicode |
| [grant_v1.json](vectors/grant_v1.json) | Issuer signature, session binding and signed grant digest |
| [approval_v1.json](vectors/approval_v1.json) | Issuer signature, grant binding and canonical action digest |
| [ledger_chain_v1.json](vectors/ledger_chain_v1.json) | Genesis, one intent and its executed receipt |

Independent implementations MUST perform these checks.

1. Parse each fixture strictly. For the two JCS cases compare JCS(object)
   byte for byte with the UTF-8 bytes of the decoded canonical string.
2. For each signed wrapper, including each ledger array item, compare
   JCS(object) with decoded canonical_b64 and its SHA-256 digest with digest.
   Rebuild the domain, zero byte and unsigned canonical object. Compare the
   bytes with decoded preimage_b64. The wrapper is outside the signed object.
3. Repeat seed_byte 32 times to form the test Ed25519 seed. Derive the key,
   verify signature_b64 and reproduce the signature when testing a signer.
   Never use these public test seeds in a session. Hash the approval fixture's
   action with JCS and compare with action_digest.
4. Extract the ledger objects in order. Verify the chain with the fixture
   issuer key, including embedded signatures, digest links and nonce use.
   Expect issuer anchoring, sequence 2, the last wrapper's digest as head
   and no open intents. Verify these as historical records. A changed domain,
   missing null key or altered predecessor MUST fail.

## Version policy

* **v0.1.x** MUST preserve the four key sets, field types, nullability, enum
  values, semantics, integer limits, JCS bytes, signature inputs, digest
  links and existing vectors. Implementations MAY fix validation defects,
  add tests, improve diagnostics or add local options that preserve the wire.
  Even an optional new signed key breaks strict v1 readers.
* **v0.2.0** MAY introduce separate capabilities or a new schema. Any
  incompatible change MUST use a distinct versioned schema, signing domain
  and vectors. Publish migration rules and select the version explicitly.
  A v1 reader MUST reject unknown versions. A reader supporting both MUST
  preserve v1 verification and MUST NOT silently downgrade or reinterpret
  signed data.

## WebDriver BiDi in v0.2.0

The `webdriver_bidi_readonly` profile permits reads only. Until BiDi can
pause requests for full body inspection, the adapter denies mutating tools
and page writes without requesting approval. The signed `oags.browser.*.v1`
schemas and signing domains are unchanged.
The endpoint must report `bodySize: 0` for an empty request. The adapter
denies missing or null sizes because they can also indicate unknown length.
