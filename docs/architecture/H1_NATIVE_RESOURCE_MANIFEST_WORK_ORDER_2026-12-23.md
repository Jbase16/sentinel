# H1 native resource manifest work order

Follow-up on 2026-12-26: the remaining Airtable rendering condition and the
subsequent two-account signup/verification path are completed in the
[Airtable acceptance record](H1_AIRTABLE_SIGNUP_RENDERING_ACCEPTANCE_2026-12-26.md).
The observations below retain the original checkpoint result.

Status: **implemented; full Python suite and native enforcement checks passed.
Airtable's live form-rendering acceptance remains open.** See the
[implementation and acceptance record](H1_NATIVE_RESOURCE_MANIFEST_ACCEPTANCE_2026-12-23.md).
This work order follows the verified `7f6b263` entry-discovery implementation
and the [live staging observation](H1_ENTRY_DISCOVERY_ACCEPTANCE_2026-12-23.md).
It defines requirements and sequencing; it does not itself authorize target
traffic, account submission, or resource exceptions.

## Concrete problem and outcome

Sentinel can now discover and review Airtable's real staging signup URL through
the native Foundry controls. A separate no-submit native inspection reached
that URL but displayed a blank page with zero controls under single-origin
lockdown. The page declares its multistep application entrypoint and polyfills
on `static.staging.airtable.com`, which is covered by the program's published
staging wildcard. It also declares resources on other origins. Declarations
establish candidates to review; they do not prove necessity or permission.

Implement a reusable, signed, exact-resource manifest for the native browser.
The same reviewed resource binding must survive signup, provisioned login,
persona retention, and capture. A signup-only host exception is incomplete:
capture currently installs another origin-only content-rule list and would
block those resources again.

The acceptance outcome is a real native page using approved dependencies,
with observed form controls available for the existing reviewed recipe flow.
The manifest must not expand navigation, replay, action-target, or finding
scope. Account creation and independent identity verification remain separate
existing operations.

## Contract

1. Retain a bounded observation of exact HTTPS resource URLs, resource types,
   source page, permitted top-page context, current program review digest,
   and source evidence. Model output and page declarations remain proposals.
2. Review eligible static resources against the complete current structured
   scope using a resource-specific predicate. Preserve the primary-origin
   predicate used by navigation, replay, and active proofs. Do not turn the
   staging wildcard into a session-wide navigation allowance.
3. Bind the exact immutable manifest digest in the existing signed envelope
   basis. Bind the full manifest/reference in signup recipe provenance so the
   existing exact recipe token covers it. Use existing private artifact-store
   conventions and explicit size/count limits.
4. Allow only the reviewed static resource types and exact URLs in the reviewed
   top-page context. Exclude document/frame navigation, raw fetch/XHR,
   WebSocket, and action/replay use. A redirect or changed URL must not inherit
   permission from the original resource.
5. Install the resource policy before navigation. A changed manifest requires
   a new reviewed window. Preserve its digest through retention/rekey, and
   verify the expected binding before capture installs its own rule list.
6. Compile the same applicable resource permissions into both the window and
   capture rule lists. Preserve resource-only enforcement after capture stops
   or restarts.

The initial implementation must not infer permission for production or
third-party resources merely because the page references them. If a required
dependency lacks H1 resource-scope permission, identify that exact dependency
and the separately justified resource-only basis needed to use it. Do not
disable anti-bot behavior, reuse a challenge profile for unrelated resources,
or silently promote a resource host to an active target.

## Existing production integration points

- `core/bounty/h1_active_admission.py`: resource-specific evaluation against
  the current reviewed scope, without weakening `_url_admitted`.
- `core/server/routers/h1_signup_entry.py`: bounded source observation and
  resource candidates, with no automatic grants.
- Existing recipe review, signup dispatch, readiness, and provisioned-login
  callers: verify the signed resource binding and current policy before
  launching the native window. An implemented manifest with no such caller
  is not complete.
- `core/foundry/driver_native.py` and
  `ui/Sources/Services/DriverBridgeClient.swift`: forward the reviewed manifest
  and expected binding through the existing native protocol.
- `ui/Sources/Core/GhostCaptureOrigin.swift`: reuse the existing resource-type
  and top-page WebKit rule mechanism. Keep resource URLs out of navigation,
  replay, and action-target predicates.
- `ui/Sources/Views/Ghost/GhostBrowserWindow.swift`: retain the immutable
  binding and preserve its resource rules during `startNetworkCapture`.
- `core/server/routers/driver.py`: verify the window's expected manifest
  digest before capture. Reuse the existing session and retention lifecycle.

## Verification and completion

Begin with focused backend and native tests, then the existing real-WebKit
local probe in `ui/Tests/GhostContentRules/local_probe.swift`. Prove all of:

- An exact approved static resource loads; neighboring paths, changed queries,
  lookalike hosts, unapproved redirects, and wrong top-page contexts fail.
- The same URL remains unavailable as navigation, replay, raw fetch/XHR,
  frame, WebSocket, or action target.
- Loading remains correct during capture, after capture restart, and after
  retained-persona rekey.
- Scope, recipe, manifest, or native binding drift refuses before traffic.
- Existing no-manifest sessions and challenge profiles retain their tested
  behavior; old envelopes do not gain resource authority.

Then perform one current-scope, signed, no-submit Airtable observation in the
background. Record actual controls and dependency evidence, not just declared
script URLs. Only after the page renders may the existing exact-recipe signup
and independent verification workflow proceed for the owned test accounts.

Keep this as one coherent implementation/proof commit. Do not mix it with
graph UI work, new vulnerability families, model changes, or target-specific
endpoint guesses. The next project result remains the same external
scan-bound lifecycle, with account acquisition as its immediate dependency.
