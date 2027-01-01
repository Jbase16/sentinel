# Native VAL acceptance of URL-driven account preparation

The shared URL account coordinator is **lab-attested** for creating two accounts,
reusing their retained sessions, and logging into those same accounts after
genuine server-side session expiry. The test invokes the production scan start
route with a URL and `account_flow: true`, without an explicit program handle or
persona list. No target-specific production code or VAL source change was
needed for this acceptance.

This record supplements the
[account-flow implementation contract](H1_URL_ACCOUNT_FLOW_2026-12-30.md).
The commit also includes the accumulated authenticated-resource and workspace
handoff implementation on which that flow depends; their earlier acceptance
records retain their own evidence boundaries.

## Execution and observed results

The opt-in case is
`tests/acceptance/test_val_account_flow_native.py::test_val_url_account_creation_reuse_and_expired_session`.
It uses a new isolated backend, vault, recipe store, authorization store, and a
fresh source-matched background native app. The target is the existing owned
VAL HTTPS origin, `https://app.sentinel-lab.test:8443`, using its ordinary signup,
verification-link, login, settings, and identity routes.

| Run | Observed account behavior | Independent VAL evidence |
| --- | --- | --- |
| Create | A URL resolves through the saved target association and current H1 admission. Two missing identities are allocated, signed up, email-confirmed, independently verified, and retained in distinct native windows. | Two signup POSTs; two recipient-bound confirmation links; user count increases by exactly two. |
| Reuse | The same account IDs and native session IDs pass fresh anonymous/authenticated identity controls. | No new signup or login POST. |
| Expiry recovery | VAL's supported clock advances 3,601 seconds beyond its 3,600-second session lifetime. Each expired owned window is retired and its recorded login is replayed with the saved credentials. | Expired-session identity responses are 401; two login POSTs; no extra signup; the same account IDs acquire distinct replacement native sessions. |

All three successful account phases reach the existing scan/election/reasoning
handoff. The test checks request counts in VAL's independent ledger, rather than
inferring success from a window, a job label, or a successful form click.
It links expiry to both original server-session references and requires two
fresh authenticated server sessions and two distinct replacement native
sessions. Each result is bound to its own scan session ID.

Cleanup stops only the isolated native app and backend, selectively removes the
run's two verification emails, and restores the captured VAL runtime and table
counts. The verified restored state has three seeded users, zero sessions,
zero verification records, zero signup-audit records, and no outstanding lab
cleanup obligation. Pre-existing mailbox messages are preserved. The archived
independent ledger is bound to the evidence record by its SHA-256 digest.

The signup recipe uses Foundry's existing email-link challenge. The local mail
operator in the test selects the message by the generated persona's exact
recipient, opens that owned verification link, and resolves the challenge.
Sentinel then performs its ordinary independent identity verification through
the retained native cookie. This does not claim an automatic production mailbox
integration or remove the existing interactive challenge contract. VAL's masked
address display does not require weakening the separate email-code recipe's
full-address assertion.

## Verification environment

- Native lifecycle acceptance: one case passed in 22.67 seconds on the final
  test source, including the pre-reset refusal of non-seed accounts, sessions,
  verification records, signup audit records, and armed/consumed faults.
- Authoritative run: `val-account-flow-705efe24d24c`. The archived VAL ledger is
  `var/ledger/ledger-20270101T053211790114.jsonl`, with SHA-256
  `06c9e7e116436f1b064eaa5bac48f2cf846666d02b0f3067f956ed7a4e51865a`.
- Isolated native bundle: `com.sentinel.SentinelForge.VALH1AccountFlow20270101`.
- Build: `xcodebuild build-for-testing`, exit 0. The manifest records all 67
  Swift/project source hashes and the binary hash; source hashes still matched
  after the selected native tests.
- Native request/retirement regression: six tests passed, zero failed or skipped.
  They cover URL/profile request construction, conflicting manual inputs,
  existing election/signup selection, signed peer URLs, and exact pending and
  retained window retirement.
- Complete Python regression: **7,490 passed, 26 skipped, two warnings** in
  606.19 seconds, exit 0. Native/live opt-ins were disabled and the data directory
  was isolated. The separately executed native case above is one of those
  intentional opt-in skips. Both final warnings are `ldap3`/`pyasn1` deprecations.
- Required local security gate passed: 537 Python files compiled; no new
  prohibited constructs, hardcoded-secret patterns, Bandit findings, or Ruff
  findings. Existing lint baseline findings remain unchanged.

The first full-suite invocation used the analysis interpreter but omitted its
`bin` directory from `PATH`. Its only failure was the security-gate baseline
test being unable to find Bandit; 7,489 other cases passed. The failed case passed
after correcting `PATH`, followed by the successful complete rerun recorded
above. A SQLite worker shutdown warning in the first run did not recur in the
final suite or an isolated five-case Nexus check. No production change or gate
weakening was used to correct the environment.

The final full-suite command, with a fresh isolated `SENTINEL_DATA_DIR` and
native/live opt-ins removed, was equivalent to:

```sh
PATH="/Users/jason/Developer/sentinelforge/.analysis-venv/bin:$PATH" \
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest -q
```

The final regression log is
`/tmp/sentinel-val-account-flow-unit-final-20270101.log`; the original invocation
and focused environment correction are retained separately.

The native acceptance invocation is:

```sh
SENTINEL_RUN_NATIVE_VAL_ACCOUNT_FLOW=1 \
SENTINEL_VAL_H1_APP_PATH=/private/tmp/sentinel-val-account-flow-20270101/Build/Products/Debug/SentinelForge.app \
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest -q \
  tests/acceptance/test_val_account_flow_native.py \
  --basetemp=/private/tmp/sentinel-val-account-flow-proof-20270101-final
```

Build evidence is in
`/private/tmp/sentinel-val-account-flow-20270101/native-build-evidence.json`;
native results are in that directory's `native-account-flow-tests.xcresult`.
The acceptance writes a sanitized `account-flow-evidence.json` under its pytest
case directory. Credentials remain in the isolated local vault and are not
included in the committed evidence record.

## Scope of the proof

HackerOne program, scope, and exclusion responses are synthetic fixtures for
the owned VAL origin. The production URL resolver, H1 admission checks, signed
parent/child envelopes, target profiles, Foundry replay, native browser traffic,
identity controls, account reuse, expiry handling, and account-to-scan wiring
are real. This is not a new live HackerOne API or external-program attestation.

The test stops unrelated vulnerability discovery at the reasoning handoff;
it does not demonstrate a new vulnerability, completed report, submission, or
payout. It needs recorded target recipes and a supported identity endpoint and
does not learn arbitrary unfamiliar signup forms from a URL. Existing scope,
account budget, provenance, and independent verification checks remain binding.

In plain terms: once the target's recorded account flow is configured, a new
scan can create the missing test accounts. A later scan uses those same accounts;
if their sessions have expired, Sentinel logs back in instead of registering
duplicates. The same production coordinator performed this on VAL without an
Airtable-specific account implementation.

This acceptance adds regression evidence and preserves offensive capability,
target-traffic authority, and execution authority. Its traffic is limited to
the owned VAL and local mailbox. The included account-flow implementation
automates bounded signup/login traffic under the existing current scope and
signed authorization; it adds no vulnerability family or finding authority.
