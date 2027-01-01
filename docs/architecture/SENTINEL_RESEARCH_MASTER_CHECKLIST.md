# Sentinel research master checklist

This is the current discovery strategy for the URL-to-report product goal. The
[One-Click Bounty Master Execution Plan](ONE_CLICK_BOUNTY_MASTER_EXECUTION_PLAN.md)
still defines evidence vocabulary and canonical identifiers. Existing Carbon
work remains an integration reference. A completed integration task is not, by
itself, evidence of a discovery advantage.

The unit of research is a **controlled counterexample** to a target-specific
security rule: an observed or explicitly supplied rule; a valid baseline; one
minimal change to actor, artifact, operation, state, or time; an independently
observed effect; and a receipt that can support a report. The backward compiler
finds prerequisites for the experiment. It does not infer the security rule or
certify the effect.

## Decision rules

- Prefer unique, independently verified effects per admitted request and time
  over endpoint count, graph size, or model confidence.
- An agent or model may propose rules and experiments. Deterministic scope,
  ownership, budget, execution, evidence, and promotion contracts decide what
  may run and what is proven.
- Test every new experiment type on vulnerable and secure twins with wrong-
  artifact, wrong-actor, and no-effect controls. Do not count fixture awareness
  or a response-code difference as a finding.
- Compare with available Burp AT, XBOW, and open baselines under the same scope,
  accounts, clock, and request budget. Without a runnable commercial baseline,
  report the limitation and make no superiority claim.
- Exercise one current-build, currently authorized HackerOne program as soon as
  the selected experiment can be admitted end to end. Historical external runs
  and local lab evidence do not stand in for that observation. Report
  acceptance and payout are separate later outcomes.

## Priority checklist

### First research bet: authority through derived artifacts

- [ ] Preserve issuer, subject, audience, resource, tenant, operation, origin,
      lifetime, use count, and revocation constraints when an observed value
      becomes an invitation, export handle, signed URL, or related artifact.
      Unknown or ambiguous provenance stays inconclusive. The production
      lineage extractor now rejects duplicate JSON keys in captured producer
      and consumer bodies; issuer, tenant, and lifetime still need explicit
      observed target evidence before this broad contract can close.
- [x] Compile an exact producer-to-consumer candidate from captured operations
      and value lineage without retaining reusable raw secrets in public plans.
      Trace its recorded prerequisites across accounts when capture order is
      established.
- [x] Use an ordinary local application workflow to test one controlled
      derivation and independently read its effect. Verify cleanup and produce
      a durable, non-promoting receipt. This is lab proof, not live proof.
- [x] On owned VAL S24, derive one fresh reviewed export-handle profile from
      ordinary native observations of a complete secure exemplar, without an
      operator-supplied request recipe. The [native exemplar record](VAL_S24_EXEMPLAR_PROFILE_NATIVE_2026-12-04.md)
      covers secure no-finding execution, explicit discard, and vulnerable
      exemplar refusal; it does not establish a general website compiler.
- [x] On owned VAL S25, capture issuance and a one-use artifact's first read
      across two retained native accounts. The [native capture record](VAL_S25_ONE_USE_NATIVE_CAPTURE_2026-12-04.md)
      includes secure and vulnerable twin controls and owner cleanup.
- [x] On owned VAL S25, spend a reviewed ten-phase one-use replay experiment
      after the captured first read. The [native experiment record](VAL_S25_ONE_USE_EXPERIMENT_NATIVE_2026-12-04.md)
      binds secure and vulnerable receipts, independent evidence, clean owned
      state, and a redacted canonical report only for the vulnerable twin.
- [x] On owned VAL S25, derive a fresh one-use profile from ten ordinary
      secure-exemplar observations, separately review and run it, and refuse a
      vulnerable exemplar. The [current native record](VAL_S25_EXEMPLAR_PROFILE_NATIVE_2026-12-04.md)
      also proves explicit proposal discard and zero outstanding owned state
      on the exact compiler bytes it identifies. A later
      [S24/S25 renewal](VAL_S24_S25_CONSTRAINT_RENEWAL_2026-12-04.md) passed
      both owned VAL exemplar paths after the recipient and operation evidence
      change.
- [x] Expose a generic H1 one-use exemplar API that binds server-retained
      capture and ten operator-guided native phases to current admission,
      provisioned accounts, and a fresh capture. The
      [observation contract](H1_ONE_USE_EXEMPLAR_OBSERVATION_CONTRACT_2026-12-04.md)
      and H1 runner's 18-request account differential are focused-tested;
      neither has been exercised on an external one-use target.
- [x] Supply a mounted, operator-guided H1 S24 capture path for the missing
      creation record, six secure exemplar phases, a distinct fresh capture,
      and separate signed profile review. The
      [guided handoff](H1_DERIVED_GUIDED_EXEMPLAR_HANDOFF_2026-12-04.md)
      is focused-tested through both secure/no-finding and simulated
      vulnerable/report outcomes. The current scan-lead continuity code retains
      the originating scan through both captures, reviewed profile, one-shot
      effect, and parent report in hermetic tests. The later
      [actual native UI walkthrough](H1_SCAN_BOUND_NATIVE_UI_WALKTHROUGH_2026-12-22.md)
      proves the operator-control path on frozen `8606367` against the owned
      vulnerable VAL twin; a complete external H1 lifecycle remains open.
- [x] Continue the original URL scan through bounded, reviewed owner and peer actions
      when a page load alone produces no artifact. Bind each action and its
      captured request to the original scan, current program scope, native
      account sessions, per-request conduct rules, and a cleanup plan before
      compiling a producer-to-consumer lead. The initial zero-candidate scan
      remains unchanged; a separate guided receipt and v2 manifest retain the
      interactive lead and its open cleanup obligation. The
      [interactive discovery work order](H1_SCAN_BOUND_INTERACTIVE_DISCOVERY_WORK_ORDER_2026-12-20.md)
      is implemented through its nonexecuting lead stop; the
      [owned VAL acceptance](H1_SCAN_BOUND_INTERACTIVE_DISCOVERY_ACCEPTANCE_2026-12-22.md)
      proves zero page-load leads followed by one guided lead, without a finding.
- [x] Verify retirement of the guided initial resource, close its durable cleanup
      obligation from an independent owner read, and continue the retained lead
      through the existing proof workflow. The
      [initial retirement acceptance](H1_SCAN_BOUND_INITIAL_RETIREMENT_ACCEPTANCE_2026-12-22.md)
      records both complete background native paths: the vulnerable twin yields
      one original-scan report draft and the secure twin yields none. Both close
      initial cleanup, retain the original zero-candidate scan history, and end
      with a clean lab. This is owned-VAL evidence with a synthetic H1 snapshot.
- [x] Walk the actual native controls from zero-lead URL scan through guided
      discovery, verified retirement, exemplar/fresh capture, profile review,
      bounded effect, cleanup, and original-scan report. The
      [December 22 walkthrough](H1_SCAN_BOUND_NATIVE_UI_WALKTHROUGH_2026-12-22.md)
      uses background Accessibility actions on frozen `8606367`, yields one
      lab report draft, and independently verifies all three cleanup
      obligations and final lab restoration. Failed setup and a cancelled
      Standard scan are retained separately from the successful proof.
- [x] Prove the same export-handle revocation experiment distinguishes a
      vulnerable twin from a secure twin through the owned VAL native path.
- [x] Refuse wrong actor, wrong artifact, expired or replayed authority, and
      widened operation or scope across the complete experiment. The native
      S24 run has pretraffic wrong-actor, wrong-artifact, expired-authority,
      off-origin, changed-operation, and completed-report replay controls.
      Its repeated report request added no VAL target request.
- [x] Carry the owned VAL confirmed effect through a canonical finding and a
      redacted, non-replayable report draft on the identified native build.
      The current [S24 evidence record](VAL_S24_DERIVED_ARTIFACT_NATIVE_2026-12-04.md)
      and [report sample](VAL_S24_CANONICAL_REPORT_SAMPLE_2026-12-04.md) bound
      this local result; a live-program report still needs its own proof.
- [ ] Run the bounded experiment on one fresh authorized program with current
      scope and conduct rules. A no-finding result is valid product-path proof,
      not vulnerability-discovery proof.
- [x] Invoke the accountless Share create-and-paired-read experiment from a
      real URL scan attempt. Bind each one-use receipt to the server-created
      scan session, signed envelope, current H1 review, exact Share origin, and
      per-attempt proof budget. Expose denial and abort as no-finding results;
      require independent effect and cleanup proof before any promotion.
      The [current-build live URL-scan record](H1_DOPPLER_SHARE_URL_SCAN_2026-12-19.md)
      covers one admitted denial with no finding; it does not establish an
      independent target cleanup or a successful bypass.

### Next experiments, admitted only after the first bet is measured

- [ ] Multi-person duty rules: requester, approver, role changes, transfer,
      recovery, and the smallest violating coalition among owned accounts.
- [ ] Revocation across time and surfaces: measure whether the same owned
      resource remains accessible through API, search, export, or admitted
      streaming surfaces after a controlled transition.
- [ ] Business-value relations: infer and test conserved quantities such as
      credit, quota, entitlement, and approval requirements across equivalent
      owned workflows.
- [ ] Distributed obligations: bind verification, approval, callback, and
      background-job events to the exact person and transaction they authorize.
- [ ] Release-change selection: compare semantic operations and rules between
      observations, then target changed trust boundaries; measure request and
      time savings against a full rescan.

Each later item needs its own secure/vulnerable controls and a measured gain
before it becomes a production feature. A visualization, deobfuscator, or
archive miner gets priority only when it raises experiment coverage or finding
yield under this evaluation.

## First implementation sequence

1. **Use a current baseline.** Work from the reviewed main descendant and
   preserve other worktrees and untracked documents. Keep one verified work
   order per commit.
2. **Close only the admission seams needed by the first experiment.** Bind
   structured HackerOne assets and instructions to the scan, enforce the
   resulting scope on every behavioral request, and fail before native capture
   where that capture cannot enforce a path-specific rule. Bind the current
   program policy, submission state, and report-category exclusions before a
   live pilot. Keep a clear reason for every refused run.
3. **Build and test the authority-conservation contract.** Use existing
   semantic catalog, value lineage, backward planning, PolicyExecutor, and
   receipt machinery. The first executable profile is an owned, bounded
   producer-to-consumer effect, not a generic synthetic request body.
4. **Run the controlled benchmark and current live pilot.** Record exact SHA,
   accounts, policy snapshot, allowed action classes, request budget, traffic,
   cleanup, candidate, and report result. Do not infer accepted-bounty status
   from a generated report.
5. **Make the go/no-go decision.** Continue this bet only if it produces
   independently verified effects absent from or materially cheaper than the
   strongest runnable baseline, with no promoted secure-twin findings. Otherwise
   revise the mechanism or move to the next bet.

## Open gates

The [H1 URL artifact lineage scan](H1_URL_ARTIFACT_LINEAGE_SCAN_2026-12-04.md)
exposes a focused-tested **H1 leads** choice in Bug Bounty mode. The entered
URL routes through a signed, current-H1, two-account native witness and
returns a private, scan-bound lead manifest and hashed backward-source
references. A selected lead can enter the
[guided exemplar handoff](H1_DERIVED_GUIDED_EXEMPLAR_HANDOFF_2026-12-04.md)
to recapture a complete candidate and release a separately reviewed profile.
A completed zero-candidate scan can also retain a separate guided initial lead,
verify retirement of its initial resource, and continue through that existing
proof workflow while preserving the original zero-candidate scan history.
A one-use local intent permits
receipt-only outcome reconciliation and linking an already promoted child
after restart without new target traffic. The
[continuity record](H1_SCAN_BOUND_REPORT_CONTINUITY_2026-12-20.md)
sets out the implementation and restart limit.

The December 22
[initial retirement acceptance](H1_SCAN_BOUND_INITIAL_RETIREMENT_ACCEPTANCE_2026-12-22.md)
records complete background native VAL runs against both a vulnerable-from-start
twin and a secure twin. Both begin with zero page-load candidates, retain one
guided initial lead, verify and close its cleanup obligation, and carry the
same lead through exemplar observations, a distinct fresh capture, signed
profile review, active proof, cleanup, and original-scan report lookup. The
vulnerable twin yields one report draft; the secure twin yields none. The
identified source also passes nine focused native XCTest cases and the full
Python suite. These are lab-attested native browser and backend paths with a
synthetic H1 snapshot. The subsequent
[actual native UI walkthrough](H1_SCAN_BOUND_NATIVE_UI_WALKTHROUGH_2026-12-22.md)
closes the operator-control boundary on frozen `8606367`: one displayed report
draft, four completed receipts, all three cleanup obligations verified, and
independently clean lab state before and after restoration. The full external
H1 derived-artifact lifecycle remains open. The walkthrough's frozen subject is
separate from the subsequent Airtable and signup-entry changes.

The [entry discovery acceptance](H1_ENTRY_DISCOVERY_ACCEPTANCE_2026-12-23.md)
records the completed scope-classification and entry-observation work: 6,455
Python tests passed, four native client tests passed, and the real Airtable
staging login page supplied an exact signup link for reviewed recipe authoring.
The native public signup inspection then identified the next concrete boundary:
the form's declared application script is on a separate staging asset origin,
and the existing single-origin resource policy leaves the form blank. No
Airtable account or external artifact proof is claimed by that observation.
The entry/link-review controls themselves were observed successfully against
live staging in the background native app. The subsequent
[native resource implementation](H1_NATIVE_RESOURCE_MANIFEST_ACCEPTANCE_2026-12-23.md)
now carries explicitly signed resource permissions through signup, login,
manual and automated capture, pending resume, and persona rekey. Real WebKit
proof covers exact-resource loading, capture restart, and refusal of unreviewed
URLs, contexts, redirects, and non-resource use. A native-source observer fixes
the live HTTP/WebKit representation mismatch. That checkpoint's zero-control
Airtable result is superseded by the
[December 26 signup acceptance](H1_AIRTABLE_SIGNUP_RENDERING_ACCEPTANCE_2026-12-26.md).
Bounded static-module discovery and exact continuation contexts resolved the
rendering failure. Both owned accounts completed signup, email confirmation,
independent identity verification, and backend recovery with valid evidence
capsules. The signup/form-readiness condition is closed.

The [December 29 authenticated handoff acceptance](H1_AIRTABLE_AUTHENTICATED_HANDOFF_ACCEPTANCE_2026-12-29.md)
now carries the hydration identity check into the existing guided/proof callers
and implements authenticated resource observation plus a separately signed,
session-preserving resource-policy transition. Both existing owned accounts
completed fresh login, independent verification, native workspace observation,
and a live handoff of three directly observed resources. The final Python suite
passed 7,184 tests; all 34 selected native/client tests passed. That slice stopped
at the workspace's larger module graph without approving a partial result.

The [December 30 larger-workspace acceptance](H1_AIRTABLE_LARGE_WORKSPACE_ACCEPTANCE_2026-12-30.md)
closes that collection and handoff boundary. The separately authorized resumable
collector completed 655 unique source GETs across six batches, recovered the
completed graph with zero further source GETs, and selected 656 startup resources.
The live native handoff preserved Alice's verified session; reconciliation also
passed after the original short observation deadline. The Python suite passed
7,263 tests. Its separate page-load capture stopped cleanly but remained blank;
that rendering result is superseded by the
[December 30 workspace-rendering acceptance](H1_AIRTABLE_WORKSPACE_RENDERING_ACCEPTANCE_2026-12-30.md).
Corrected retained-window diagnostics exposed three exact classic-library
permissions and a lazy startup module's missing static dependencies. The module
reader now accepts up to 8 MiB per source within the existing aggregate/request
budgets. Both owned accounts completed fresh independently verified login with
712-resource profiles and rendered normal authenticated onboarding. Bob's
three-context profile and clean 32-record capture confirmed successful loading
of the previously fatal lazy module, with no fatal UI-crash or failed-module
metrics. Alice's separate capture metrics are recorded in the acceptance.
Onboarding completion and a workspace dashboard/lifecycle are not yet claimed.
The unsupported-browser banner remains, and Orion still falls back when IndexedDB
is unavailable; full Orion features and every application workflow are not
claimed. The next substantive boundary is onboarding completion and the existing
paired scan and owned-resource proof
workflow. The full external derived-artifact lifecycle remains open; rendering,
resource collection and handoff do not establish a vulnerability finding or report.

The separate owned VAL S26 URL-scan acceptance covers secure and vulnerable
twins, independently clean state, and no-finding reports; that accountless path
does not exercise the H1-only guided lineage. The December 20 Doppler URL scan
with two freshly verified owned accounts completed as a bounded live no-finding
observation. Its two native records per principal produced zero artifact
candidates, so that historical run did not enter the scan-bound guided handoff.

The earlier [locked native attempt](VAL_S24_CURRENT_BUILD_LOCKED_RERUN_2026-12-04.md)
was superseded by a [current-build renewal](VAL_S24_CURRENT_BUILD_NATIVE_RENEWAL_2026-12-04.md)
after the macOS console unlocked. The owned VAL native exemplar partition
passed two tests; the separate S24 experiment partition passed one test across
secure and vulnerable twins, promoted one redacted local report only for the
vulnerable twin, and ended with independently clean owned state. These are
lab-attested native bridge and backend paths, not a walkthrough of the H1
guided sheet or live H1 proof.

A December 20 Doppler recovery established two distinct, independently
verified accounts in current live native sessions and positioned both at their
exact owned workspace pages. The page-load witness exposed no S24 producer-to-
consumer operation. Krisp's two approved alias submissions remain counted and
unverified; its [pilot record](KRISP_STAGING_SIGNUP_PILOT_2026-12-04.md)
tracks the challenge probe and later read-only account-state check. The
[Mender staging pilot](MENDER_STAGING_PILOT_2026-12-04.md) is historical:
a fresh authenticated H1 read now returns `h1_active_program_closed`, and the
current default store has no Mender recipe or envelope. Privy and SMTP2GO
remain open, no-hold admission candidates but have no verified account pair
or S24 workflow capture. Privy's current program requires a different H1
alias domain than the existing vault personas. No external pilot has a current
active S24 result.

A fresh authenticated H1 API review identified two programs that explicitly
offer researcher credentials. [Syfe](https://hackerone.com/syfe_bbp) points to
its H1 Credentials section for nonproduction accounts; its current UAT web
origin passes active admission without a report hold, but the policy does not
state how many distinct accounts this researcher may claim. Syfe requires
confirmed production impact for bounty eligibility. [Credit Karma](https://hackerone.com/creditkarma)
states that two credential sets are available, but the checked consumer web
origins do not pass Sentinel's current native active admission. The available
H1 browser is logged out, so credential claim eligibility and any actual
credentials remain unobserved. [H1's credential documentation](https://docs.hackerone.com/en/articles/8505567-asset-based-credential-management)
describes its claim gate. Separately, the current Braze dashboard's explicit
root-slash URL now passes active admission after a focused-tested parser fix;
its policy directs researchers to self-register and use an attribution header.
None of these API reads contacted a target or established a verified account
pair or a target-specific S24 workflow.

Exact artifact leads appear in production shadow output. Sequential native URL
capture exposes cross-account exact-value leads and their recorded backward
dependency closure. A successful capture retains the ordered records in a
private, size-bounded, fifteen-minute in-memory handoff. The native bridge
removes automated pair/single raw JSONL after loading it and sweeps files
stranded by a dead creator process on startup. Manual captures retain their
files until the operator removes them; the S24 acceptance removes its own
manual navigation files. The [native rerun](VAL_S24_DERIVED_ARTIFACT_NATIVE_2026-12-04.md)
observed no automated files after execution and an empty isolated capture
directory after test cleanup. An operator-only OpenAPI draft
endpoint can match routes from an in-scope captured document without target
traffic. The owned VAL S24 page now creates a document and export handle through
ordinary owner actions, then opens that handle in a separate member window.

The derived-artifact route accepts a separately reviewed authorization envelope
created after capture, when the dynamic handle and exact profile are known. The
original envelope remains bound to the private capture and its two native
sessions. Before active traffic, the route checks both approved envelopes,
exact account and origin correspondence, current native session binding,
captured lineage, exact request URLs, and a shared thirteen-request proof budget.
Two account identity reads precede the nine proof actions and two follow them
before the receipt completes. The native S24 acceptance observed the vulnerable
stale-export effect and secure revocation in owned VAL, with clean owned-state
cleanup in both twins. The current runner reads the same owner document URL
before and after cleanup; the earlier dated native runs used seven proof actions.
A private recorder compares all nine governed responses
with the receipt's phase hashes and reruns the evaluator against reviewed denial
and cleanup assertions. The vulnerable result reached one canonical finding and
a redacted evidence-attestation report; the secure result did not promote.
Private response bodies are absent from the redacted receipt and report; raw
native capture JSONL retention is tracked separately. The explicit operator profile still
supplies revocation and cleanup operations. Its reviewed, sanitized route
templates now appear in the fresh-object report guidance without exposing
the captured handle, marker, or account identities. Five altered native S24
requests were refused before target traffic, and completed report replay was
refused without another target request. A separate current-build native
signup run created and verified two fresh owned VAL accounts through Foundry.
The newer exemplar route derives a fresh profile from ordinary native VAL
observations and retains it privately for separate review. Its secure-twin
native run produced no finding, and its vulnerable-exemplar control refused
profile creation while leaving clean owned state. The specific
[exemplar evidence record](VAL_S24_EXEMPLAR_PROFILE_NATIVE_2026-12-04.md)
identifies the earlier tested dirty build and the UI interaction boundary. The
[owner cleanup contract record](DERIVED_ARTIFACT_OWNER_CLEANUP_2026-12-04.md)
identifies the nine-phase native reruns on the current dirty worktree.

The HackerOne client fetches all structured-scope pages, program conduct and
submission state, and report-category exclusions for a handle-based active
Scan. Its signed review marker binds the fetched digests before session creation.
Active Scan rechecks those sources at later phase boundaries and stops on API
failure or drift. Every admitted request and redirect hop remains under the
scope predicate. The durable session stores a bounded report-review record;
canonical H1 Scan observations carry its digest, and report drafting refuses a
missing, changed, or prohibited review. Caller-supplied normalized scope JSON
is labeled legacy input and its report path is held. Asset instructions and
policy prose remain review material, not inferred execution authority.

A confirmed derived-artifact effect under H1 report-category exclusions can
now enter the canonical ledger while its draft remains held. The separate
[finding-specific category review](H1_FINDING_CATEGORY_REVIEW_2026-12-04.md)
binds a human decision to the exact finding, current H1 digests, and a new
signed envelope. Only reviewed `inapplicable` decisions for every current
category release that finding's draft; `applicable`, `unknown`, policy drift,
and non-category prohibitions remain held. The review sends no target traffic
and does not grant automatic submission authority.

The direct native H1 witness path now requires the current review marker,
provisioned accounts, exact-origin capture, and an HTTPS-only content rule that
blocks WebSockets. A fresh reviewed profile can run the bounded derived-artifact
experiment with JSON account identity and an authority-free receipt. The H1
request sender shares a reviewed request interval across both accounts. A
generic reviewed H1 Foundry signup now distinguishes browser replay from
account proof: the [account-truth contract](H1_STAGED_SIGNUP_ACCOUNT_TRUTH_2026-12-04.md)
holds a bounded service-wide attempt slot, records submit uncertainty, and
keeps a completed job unverified until the same native session returns an
anonymous HTTP 401/403 and a credentialed identity read matches the persona.
The pending native window is not registered as a provisioned
persona. Foundry can now refresh the H1 marker and server-computed token for a
stored signup recipe in its operator UI, then sign the exact recipe and selected
owned personas into an envelope. The Mender staging recipe passed that fresh
H1-only review on 2026-12-04 without stage target traffic. Its native own-user
verifier now requires that two-read differential; its local pending-window
rekey has focused and bridge proof, but no authenticated staging observation
yet. A confirmed effect can
create a fresh, durable H1 report-review session after
policy recheck and pass its signed admission into canonical promotion; a held,
drifted, or changed review cannot produce a report. This path has local-twin
integration proof, including a canonical draft, but no external derived-artifact
run in this record. URL/path-specific assets are not widened to all-origin
native capture.

The spent H1 experiment now returns its completed receipt, verdict, and
cleanup state even when subsequent assessment persistence or canonical
promotion fails. A receipt-ID-only local reconciliation rechecks fresh H1
review and the private independent phase witness without repeating target
traffic. Its private witness is held in process for 30 minutes; restart or
expiry explicitly prevents reconciliation. This is focused-tested recovery,
not a live H1 report result.

The current build made a bounded anonymous passive attempt against Whatnot's
open public program on 2026-12-03. The exact reviewed scope and policy were
fetched through the HackerOne API and admitted. The target homepage returned
HTTP 403, so the observation phase was refused and no finding was generated.
On the same date, a second pilot against Neon’s explicitly in-scope staging URL
completed its anonymous passive profile under current reviewed scope and policy,
with the required program attribution header, three GET requests, five requests
per second rate ceiling, fifteen-request total ceiling, zero discovered pages,
and zero findings. Its status was `passive_visibility_observed`; ordinary tools,
adaptive experiments, and report promotion did not run. The exact count was
observed in the live process. A subsequent database change persists bounded
behavioral phase summaries for future runs; the completed pilot predates that
change, so its count is not durable in that session row. This is live passive
path proof, not a completed active research pilot. The dated
[pilot record](NEON_STAGING_PASSIVE_PILOT_2026-12-03.md) retains the reviewed
digests and evidence limits. A live
derived-artifact pilot now needs two permitted owned test accounts, obtained
from existing vault logins, program-provided credentials, or a reviewed signup
recipe, plus a reviewed reversible profile on an admitted program. The owned VAL path
establishes the corresponding native execution and reporting mechanics without
claiming an external finding.

The 2026-12-04 account-source revision removed the old zero-provisioned
election refusal. A signed signup source can create the first account before
passive owner capture, and a second only after an owner-bearing indication.
For H1, a separate signed signup execution envelope and current program review
precede the attempt; independent account verification and the exact native
session are required before capture. Repeated scans reuse a pending job or
surface a counted attempt for recovery, without another signup submit. The
macOS scan UI now selects the two envelopes and links a pending job to Foundry.
Focused scan, vault, and witness tests pass, and a fresh app/backend passed
owned VAL native signup and S24 acceptance; the separate zero-account scan
acceptance remains the next local gate. Current candidate research favors
Neon's same-origin staging signup, but the recipe and identity endpoint have
not been observed and its program attribution rule needs an exact execution
mapping before a native account attempt.

The [2026-12-30 URL-driven Foundry account flow](H1_URL_ACCOUNT_FLOW_2026-12-30.md)
connects the native scan entry to current HackerOne program resolution, durable
target configuration, existing-account selection, recorded login recovery,
missing-account signup, and independent identity verification before the existing
paired-account election. This opt-in path is shared across targets and retains
provided identities and account attempts across reruns and recipe revisions.
Focused production-composition tests and an isolated native build/test run cover
the integration. The subsequent
[native VAL account lifecycle acceptance](H1_URL_ACCOUNT_FLOW_VAL_ACCEPTANCE_2027-01-01.md)
exercises the shared coordinator from a URL with zero saved accounts, creates
two verified accounts, reuses their retained sessions, then recovers both after
real lab-clock expiry without duplicate signup. All three runs reach the scan
handoff. This closes the new coordinator's native VAL account gate; unfamiliar
site-flow learning and fresh external HackerOne API evidence remain separate
claims.

The subsequent [account-to-research/report acceptance](H1_ACCOUNT_RESEARCH_REPORT_ACCEPTANCE_2027-01-01.md)
connects that coordinator to the existing H1 derived-artifact workflow when the
saved target profile selects it. Both native VAL twins created fresh verified
accounts, retained the same pair through guided capture and proof, verified
cleanup, and returned the outcome through the original URL scan: one canonical
draft report for the vulnerable twin, zero for the secure twin. Native handoffs
carry the acquired account context into the existing research sheets. This is
lab-attested guided composition; the harness supplies the operator actions and
synthetic H1 scope. Full report continuation after reuse/recovery and autonomous
unfamiliar-site workflow discovery are not claimed by these two cases.

The [production recorded-research acceptance](H1_RECORDED_RESEARCH_ACCEPTANCE_2027-01-01.md)
then moves the initial create/issue/member-read and owner-baseline/retire/absence
actions into the URL scan itself. Both VAL twins execute that reviewed sequence
with their acquired accounts, retain one original-scan lead, and verify cleanup
before scan completion. The test no longer supplies those six actions. Existing
guided continuation from those production-created leads still produces one
confirmed draft report for the vulnerable twin and zero for the secure twin;
the later exemplar/profile-review/proof actions remain guided in this slice.

The [owned VAL S25 native experiment](VAL_S25_ONE_USE_EXPERIMENT_NATIVE_2026-12-04.md)
now demonstrates the separate one-use path: a captured first read, ten governed
control/replay/cleanup actions, independent receipts on both twins, and one
redacted canonical report only for the vulnerable twin. Its reviewed profile
was assembled from the captured lead and target-specific operations; this is
lab-attested evidence, not external-program proof. The newer
[S25 exemplar rerun](VAL_S25_EXEMPLAR_PROFILE_NATIVE_2026-12-04.md) instead
inferred the profile from a complete secure native exemplar and a separate
fresh capture on the current compiler bytes. It returned a secure no-finding
receipt, refused the vulnerable exemplar before fresh creation, verified
explicit discard of a second secure proposal, and left zero outstanding owned
documents. A generic H1 observation route is mounted and focused-tested for
the same ten-phase source contract, but its phases are manually triggered in
existing windows. It refuses path-specific scopes where the origin-only native
fence cannot enforce them before a request. The H1 S25 reviewed runner now
requires anonymous-denied and authenticated-own-email identity checks before
and after its ten proof phases, within an 18-request budget; VAL keeps 14.
The S25 runner has not been exercised on an external one-use target. A
separate anonymous Doppler Share pilot later proved one owned first read and
observed an expired-or-nonexistent replay error page; its public replay
classification remains inconclusive, with no finding or report promoted.
A bounded [Privy read-only pilot](PRIVY_STAGING_READ_ONLY_PILOT_2026-12-04.md)
confirmed
current H1 admission and observed an email-first signup surface through scoped
GETs. No accounts were created; account-flow review and a target-specific
experiment remain the active live-pilot work. The
[Faraday H1 admission record](FARADAY_H1_ADMISSION_2026-12-04.md) documents
current API-only scope admission for its application and API origins. Both
snapshots retain two report prohibitions. A later bounded
[signup scope pilot](FARADAY_SIGNUP_SCOPE_PILOT_2026-12-04.md) sent five
same-origin GETs and observed the app redirect to unlisted
`login.faraday.ai`; that request was blocked before send. No Faraday account,
experiment, or report promotion resulted. A separate bounded
[Files.com signup pilot](FILES_H1_SIGNUP_SCOPE_PILOT_2026-12-04.md) sent 25
read-only GETs and blocked a redirect to unlisted `signup.files.com`; its
temporary AI-assistant admission exception was then removed. The
[Krisp staging pilot](KRISP_STAGING_SIGNUP_PILOT_2026-12-04.md) sent 25
read-only GETs and matched the current stage UI to the existing recipe.
Krisp's signup now has focused-tested H1 attempt accounting and independent
account-verification wiring. One owned alias reached a native submit click,
and its attempt remains `submitted_unverified`. A second owned alias also
reached its single approved submit click after a read-only current-build
preflight; the retained page showed a reCAPTCHA timeout, so its attempt is
also `submitted_unverified`. Two later signed, one-use, no-submit native
challenge probes on separate builds observed Google Enterprise `execute`
time out with the script-only resource rule and resolve after an exact
`/recaptcha/enterprise/anchor` child-document exception. This fixes one
observed browser dependency; it does not prove account creation or erase the
two counted attempts. No staging account has been proved. The
[SMTP2GO acquisition pilot](SMTP2GO_H1_ACCOUNT_ACQUISITION_PILOT_2026-12-04.md)
separately sent three explicit read-only GETs, including one durable one-use
read of the policy-named HTTPS pricing page outside structured scan scope.
That page has an inline signup form with phone/SMS and email activation; no
form was submitted, no target account was created, and the exception does not
widen active scan or experiment scope. The unambiguous external one-use replay
gate remains open; the later Doppler dashboard pilot established two owned accounts
and a paired no-finding capture, as recorded below.

The [Doppler Share read-only pilot](H1_DOPPLER_SHARE_READONLY_PILOT_2026-12-04.md)
then admitted an eligible anonymous one-use surface after an exact,
reviewed disjoint GitHub `OTHER` exclusion was bound into a new H1 review
marker. Six bounded GETs observed the homepage and first-party encryption
and form-submission scripts, including one local mistyped asset request that
returned 404.
No share was created or read during those six GETs. The observed accountless flow needs a separate
anonymous bearer experiment and owned secure/vulnerable twin; the S25
two-account runner does not prove that topology.

The [S26 owned VAL HTTP acceptance](VAL_S26_ANONYMOUS_ONE_USE_HTTP_2026-12-04.md)
now exercises the mounted anonymous one-use route against both live lab twins.
Independent ledgers recorded eleven target requests per twin and distinguish
secure replay denial from a vulnerable owned-canary replay. The lab reported
clean final state; the public route receipt remains nonpromoting and marks
cleanup unverified because it has no independent admin witness. The
current-source `44ed188` renewal also passed the mounted S26 owned HTTPS
acceptance: one test, 11 target requests per secure and vulnerable twin,
secure replay denial versus vulnerable owned-canary replay, and clean
independent terminal cleanup. It remains a lab result, not the Doppler effect.

The [Doppler one-shot live discovery](H1_DOPPLER_SHARE_ONE_SHOT_2026-12-04.md)
then dispatched one synthetic encrypted share POST under current signed H1
admission. The target replied with 2xx JSON, but Sentinel refused the unpinned
link schema, aborted its durable one-use receipt, and recorded possible
one-day owned residue. No link or read was retained, and no second POST was
sent. Private response diagnostics and browser-compatible extra-metadata
handling could not recover that discarded response. The later
[December 16 owned Share live effect pilot](H1_DOPPLER_SHARE_LIVE_EFFECT_2026-12-16.md)
used a new reviewed one-share budget, retained a validated private link, and
cryptographically verified the first returned ciphertext against its owned
canary. That response declared the link expired but omitted refreshed CSRF, so
the first effect route stopped before replay. A separately signed continuation
sent one fresh homepage GET and one exact owned-link POST; the target returned
an HTTP 400 page saying the link did not exist or had expired. Its durable
public receipt records `replay_inconclusive`, because that response does not
isolate a one-view denial from a CSRF or session issue. No repeated canary,
bounty finding, report, or independent cleanup was established. A fresh
reviewed share with two receive sessions prepared before the first read is
the next unambiguous replay differential.

The [two-session Share readiness record](H1_DOPPLER_SHARE_TWO_SESSION_READINESS_2026-12-16.md)
now identifies commit `75a220b`: a new one-share creation receipt and an
exact `GET A, GET B, POST A, POST B` route with independent sessions, canary
decryption, current H1 admission, four private response captures, and strict
nonpromoting receipts. Its focused tests pass and retained live responses fit
its page and response parsers. That result is now recorded below. The
later `60eaafd` source also requires the first owned read to report its
one-view exhaustion before a second POST; the final Share partition passed
140 tests. At `91a6307`, Sentinel's own one-day creation wait and eight-entry
private response capacity would have blocked a new share until approximately
December 17, 5:13 p.m. Pacific. These were usage and evidence-custody limits,
not HackerOne or Doppler policy or cleanup proof.
The `44ed188` follow-on requires distinct outgoing POST Cookie headers,
rejects a denial response that also says `success=true`, and adds a signed
one-shot homepage form preflight before creation. It also provides a read-only offline
check of the retained canary and response evidence. The Share partition
passed 221 tests and the local security gate passed. The same committed
source passed renewed owned VAL URL-to-report acceptance (one ordinary case
and seven native cases, clean terminal cleanup). These checks prepare the
next exact-scope Share trial; they do not supply its live two-session result.
The revised v3 contract keeps the exact completed-v2 receipt and one-shot
trial but removes the elapsed wait for a separate synthetic share. Its
response-only diagnostic cap is 16, leaving room for the six retained and
five planned responses while preserving the full-sequence capacity check.
The changed source passed 221 focused Share tests and the repository security
gate. The existing Share data root passed the completed-receipt and five-slot
preflight. The [live two-session result](H1_DOPPLER_SHARE_TWO_SESSION_LIVE_2026-12-16.md)
then completed all seven bounded target requests on `e92902c`: first owned
canary and exhausted view, then a second-session denial. The offline verifier
agreed. No access-control bypass, bounty finding, report, or target cleanup
was established. Same-source owned VAL acceptance passed one ordinary Scan,
seven native cases, and the separate S26 twin. Private-link request logging
was identified and its existing system log secured and redacted. Follow-on
commit `1ec3e6d` suppresses third-party transport logs and secures active and
rotated system logs; related tests, the security gate, and a no-target backend
smoke passed. The VAL and live-effect evidence remain bound to `e92902c`.

The [December 19 paired first-read VAL acceptance](VAL_S26_PAIRED_FIRST_READ_HTTP_2026-12-19.md)
observed both lab twins receive an overlapping pair: the secure twin allowed
one owned read and denied the other, while the vulnerable twin returned the
owned canary twice. That controlled result does not establish target server
overlap on Doppler. The [separate Doppler paired live trial](H1_DOPPLER_SHARE_PAIRED_LIVE_2026-12-19.md)
created one synthetic one-view Share and dispatched two independent receive
GETs and paired POSTs on `118041c`. One POST returned the owned canary; the
other returned a target denial that the route's then-current parser did not
recognize, so its durable receipt aborted. On `2467695`, the corrected parser
and read-only verifier classified the retained private responses as one owned
read plus one denial without changing that receipt or sending more target
traffic. No bypass, finding, report, or independent cleanup was proved.
The [current-build Share URL scan](H1_DOPPLER_SHARE_URL_SCAN_2026-12-19.md)
then entered the accountless creation and paired-read experiment from
`/v1/scans/start` on `54bb7e9`, with scan-bound receipts, current H1 review,
exact-origin scope, and six budgeted application requests. One paired read
returned the owned canary and the other a target denial. The scan completed
`completed_no_finding` with zero findings and report items. Independent target
cleanup, target-server overlap, and wire-session binding remain unproved.

The [Doppler dashboard account pilot](H1_DOPPLER_ACCOUNT_PILOT_2026-12-04.md)
used three counted HackerOne-alias signup submissions, independently verified
two owned accounts in their native sessions, and completed one admitted paired
capture. The capture recorded two HTTP observations per principal and
`completed_no_finding`, with zero canonical candidates, findings, or bounty
report items. This is a live two-account path and honest no-finding stop, not
an external one-use effect or a bounty report. After a host restart, the
existing-account recovery path re-established the third account's identity
with a fresh anonymous control and authenticated own-user read. One recovery
attempt for the second account returned to `/login` after its email code; its
owner recheck failed, with the target reason unknown. A later fresh
existing-account login completed its email, password, and MFA stages, then
passed a separate two-GET own-user proof and issued a new active native
session. This recovery did not create another account. The third account
reached a filled final workspace-deletion form, but no deletion was submitted:
the operator chose to keep that workspace. Both owned-workspace cleanup
obligations remain open. The third account's recovered window ended at a later
host restart; any further target action must use a live verified session and
current HackerOne admission.

The [December 16 current-build Doppler pilot](H1_DOPPLER_CURRENT_BUILD_PILOT_2026-12-16.md)
recovered both existing owned accounts into independently proved native
sessions and completed a new admitted paired capture on `6336c30`. Its
receipt recorded two HTTP observations per principal, zero derived-artifact
candidates, zero canonical findings, and zero bounty-report items. The run
resolved a restart account-source gap and an exact peer-page precondition.
The dashboard capture did not test a one-use effect or establish an accepted
report. The separate Share pilot above later reached an owned first read and
an inconclusive replay; the first research bet remains open.

An [exact-build Doppler renewal](H1_DOPPLER_CURRENT_BUILD_PILOT_2026-12-16.md#75a220b-exact-build-renewal)
then completed another admitted paired capture on `75a220b` with the same
two verified accounts: zero candidates, findings, evidence items, or reports.
The two owned workspace cleanup obligations remain open by operator choice.
A later [60eaafd exact-build renewal](H1_DOPPLER_CURRENT_BUILD_PILOT_2026-12-16.md#60eaafd-first-view-contract-renewal)
also ended `completed_no_finding` with two observations per account and zero
findings or report items. It did not exercise the separate Share effect.

The [current-source background VAL acceptance](VAL_CURRENT_SOURCE_BACKGROUND_NATIVE_ACCEPTANCE_2026-12-05.md)
passed the seven native zero-account, signup, email-code, S24, and S25 cases
after the Doppler recovery edits on the recorded 1,063-file source manifest
`1c0951946d0cfa79e639839c9422c110194fe2c5f71ac0484d509cb0b0b9e3b2`.
The first post-pilot attempt failed 6–1 because a completed setup owner read
reached the lab ledger after the pretraffic baseline; the harness now waits
for those exact reads before that assertion, and the full rerun passed 7–0.
The denied-call assertion was unchanged. The rerun ended with zero outstanding
owned state, and the native app stayed behind the operator's windows. This
lab-attested proof is specific to the recorded source and build; it does not
establish a live H1 one-use effect or an accepted bounty report.

The later [75a220b URL-to-report renewal](VAL_URL_TO_REPORT_NATIVE_ACCEPTANCE_2026-12-16.md#75a220b-two-session-source-renewal)
passed the ordinary S05/S06 Scan and all seven native cases on unchanged
source with clean owned state; the external Share effect was then open.

The [60eaafd VAL renewal](VAL_URL_TO_REPORT_NATIVE_ACCEPTANCE_2026-12-16.md#60eaafd-first-view-contract-renewal)
again passed S05/S06 URL-to-report and all seven native cases with clean owned
state and unchanged source; the Share two-session live result was then open.
