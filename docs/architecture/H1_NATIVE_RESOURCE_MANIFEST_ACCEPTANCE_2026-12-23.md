# H1 native resource manifest implementation and acceptance

Follow-up on 2026-12-26: the remaining Airtable rendering condition and the
subsequent two-account signup/verification path are completed in the
[Airtable acceptance record](H1_AIRTABLE_SIGNUP_RENDERING_ACCEPTANCE_2026-12-26.md).
The observations below retain the original checkpoint result.

This record covers the implementation of the
[native resource manifest work order](H1_NATIVE_RESOURCE_MANIFEST_WORK_ORDER_2026-12-23.md).
It is separate from the prior owned-VAL derived-artifact proof and does not
claim a completed external account signup or vulnerability report.

## Implemented production flow

The HTTP entry observer and the new bounded native-page observer retain exact cross-origin script,
stylesheet, image, and font declarations alongside the actual source document
hash. An operator selects observed resources; the resource-review endpoint
checks the complete current structured H1 scope, including exclusions. Source
receipts expire after 15 minutes, are researcher-bound, and cannot transfer
resource declarations to another page. Opaque redirect contexts remain hidden
and cannot issue resource manifests.

A versioned immutable manifest binds the program, current scope review, primary
origin, exact source/top page, document hash, and at most 32 resource entries.
Canonical URLs, exact resource types, strict keys, bounded sizes, and an
independently checked canonical digest are enforced in Python and Swift.
The full manifest lives in existing private recipe provenance; its separate
digest is required in the signed envelope and the existing complete-recipe
token covers the provenance.

Production callers now carry this binding through recipe review, signup
admission, background signup, pre-submit scope revalidation, no-submit
readiness, provisioned login, pending-signup resume, and native retention.
The native window installs the reviewed resource rules before navigation and
keeps the manifest immutable. Capture revalidates current H1 scope, supplies
the expected session and digest, and includes the same resource rules in its
second WebKit rule list. Capture stop/restart and retained-persona rekey keep
the same manifest. Manual persona capture uses the same binding path.

Foundry has an explicit resource-observation and selection control in both
signup recipe authoring and provisioned login. An admitted login URL need not
be separately named in program instructions: its distinct resource-only
observation mode has no signup-link or recipe-authoring authority. It clears
signup candidates before storage as well as in the response. Existing signup
entry-discovery restrictions remain intact.

Resource permissions do not enter navigation, replay, action-target, or finding
scope. Exact URL/type/top-page rules reject neighboring paths, changed queries,
redirect destinations, wrong page contexts, and use as raw fetch/XHR, frames,
WebSockets, or top-level navigation. Existing challenge profiles and sessions
without a manifest preserve their existing behavior.

## Operator path

1. In Foundry's signup recipe authoring or provisioned-login sheet, enter the
   exact target page and program. Signup recipe authoring retains its existing
   signup-entry review requirement.
2. Expand **Review page resources** and choose **Observe this page's resources**.
   The app obtains a fresh resource-only review, signs a zero-account observation
   envelope, reads the actual native page, and closes the temporary window.
3. Select current scope-eligible declarations and choose **Review selected page
   resources**. Ineligible declarations remain visible but cannot be selected.
4. Save the signup recipe or complete the existing provisioned-login review.
   The existing signing controls include the reviewed manifest digest. Later
   capture reads the retained window binding and checks current scope before
   installing its capture rules; the operator does not edit capture settings.

A changed source page, scope review, manifest, or session requires a fresh
review rather than silently reusing stale resource permission. This path does
not remove the existing actual-selector, account verification, or submit gates.

## Verification scope

Focused backend checks cover strict serialization, current-scope drift,
unsigned or altered manifests, exact recipe/provenance binding, pre-launch and
pre-submit rejection, native capture/session drift, manual capture, pending
resume, and the resource-only login observation boundary.

The real HTTPS loopback WebKit probe observed the exact approved script on
initial load, with capture's second rule list, and after capture restart. Only
the approved script and approved redirect source reached the resource server;
the redirect destination and disallowed URL/type/context requests did not.
The original no-manifest WebKit regression also passed.

Native XCTest exercises the actual window and production registry transitions:
launch, pending retention, rekey, and post-rekey capture retain the same window
and manifest. Other cases cover capture restart, pre-traffic binding refusal,
resource selection/provenance, and the distinct login resource-only mode.

Two earlier full Python runs were intentionally interrupted as integration
review and live execution exposed the remaining caller and representation
issues. Neither partial result is a final-suite claim. The final integrated
result is recorded below. A completed intermediate run found one
source-text test still searching for `private func retainBrowser`; the method
is now module-visible so native XCTest can exercise the production registry
transition. The lookup was corrected without changing its session-isolation
assertions, and all 12 tests in that contract file passed before the final rerun.


## Live staging observations

Current authenticated H1 review admitted only the staging target; its marker
remained `h1_active_review_sha256:d34e8965490d3e448a84652f480fc8004e3e3aa14eb425067e1e81fba517647e`.
The HTTP production-route observation used three target GETs: documented
account discovery and the retained signup page. It selected three in-scope
resources. A separately signed native no-submit inspection installed that
manifest but showed zero forms, inputs, and controls.

That inspection exposed a representation mismatch: the HTTP page declared a
header/footer hydrator while WebKit received the multistep signup entrypoint.
The implementation was completed with a native resource observer rather than
carrying an unobserved URL into the manifest. It uses a fresh resource-only
review and a zero-account envelope; earlier HTTP signup-entry envelopes cannot
authorize native execution. Native observations hash a bounded DOM locally and
return only resource declarations, document hash, source URL, and byte count.
Raw HTML and input values are not returned.

The final run used the actual production native-observation and resource-review
routes, then a separately signed native inspection. It observed nine exact
declarations and reviewed four current in-scope resources: two staging
stylesheets, the staging polyfill, and the actual multistep signup bundle.
The installed native-source manifest digest was
`h1_native_resource_sha256:588602aa51919ae970cae77987d07945b85cba23852102c5507ebaaccf659943`.

The final live page still returned **zero forms, zero inputs, and zero controls**.
Five declared scripts remain outside the current structured resource scope:
three on `static.airtable.com` (PerimeterX, regenerator runtime, and jQuery),
one on `accounts.google.com`, and one on `transcend-cdn.com`. Their declarations
do not establish that all are required, and this run does not prove the cause
of the remaining blank page. No outside-scope resource exception or anti-bot
bypass was introduced.

The final run performed one native observation navigation and one subsequent
inspection navigation. Native subresource/request totals were not measured;
the API explicitly reports an unknown total, rather than calling a navigation
one HTTP request. The earlier native attempt adds one separate navigation.
There were no field fills, clicks, form submissions, account actions, external
proof experiments, or report submissions. Both native runs stayed behind the
operator's windows and shut down their isolated app/backend processes.

The code and local/native enforcement gates are distinct from Airtable form
readiness. The live form-rendering acceptance condition remains open. Its next
concrete dependency is to diagnose the remaining render failure and establish
any separately justified resource-only basis needed for a required dependency
outside the test scope; a resource declaration alone must not grant it active
target authority.

This implementation expands reviewed native static-resource loading and native
page observation. It adds explicitly signed resource permissions; navigation,
replay, proof target scope, account-submission gates, and report submission
remain unchanged. No vulnerability-family or model changes were made.


## Final validation and durable evidence

- Full Python suite: **6,555 passed, 25 skipped, two warnings**, 485.01 seconds,
  exit zero. The warnings are the existing ldap3/pyasn1 `tagMap` and `typeMap`
  deprecations. The command was `python -m pytest -q tests` using the repository
  analysis venv and an isolated temporary `SENTINEL_DATA_DIR`.
- Native build-for-testing passed; **12 focused XCTest cases passed**, zero
  failures and skips. This includes actual window capture restart, production
  retention/rekey, bounded native snapshots, exact-session close, and the
  resource-only UI/client contract.
- Standalone native content-rule tests, the final real HTTPS WebKit resource
  and snapshot probe, and the existing no-manifest WebKit regression passed.
- `scripts/local-security-check.sh` passed: 525 Python files compiled, no new
  prohibited constructs or suspected hardcoded secrets, no new Bandit or Ruff
  findings. Existing baseline counts remain 24 Bandit and 262 Ruff findings.
- Final diff and relative documentation-link checks passed.

Evidence is retained at
`/Users/jason/Library/Application Support/SentinelForge/acceptance-evidence/h1-native-resource-manifest-20261223T0055Z/`.
The archive contains 38 indexed files, with all hashes verified. Index SHA-256:
`7822e2ce84c32e24ab7cc5899d457a98567c6e7200662cb9468cac29e3ead98e`.
The source manifest binds all 30 changed implementation/test files to their
exact tested working-tree bytes. Final native debug dylib SHA-256:
`37fa509deb18f74f3d46ddaa96221985015cbd0a7b37d70ebcf362a8438f27c7`.

Independent shutdown verification found both final-run processes absent and
its backend port closed. The foreground app matched the initial app. API
tokens, vaults, raw DOM, reusable authorization envelopes, and private runtime
data are excluded. Two public-body diagnostic values containing ephemeral
page-view nonces were replaced with hashes and byte counts.
