# Derived-artifact baseline comparison protocol, 2026-12-04 UTC

**Status:** protocol only. This review sent zero requests to the owned VAL or
any external target. It does not establish that Sentinel outperforms another
tool.

## What is being compared

The current [local twin benchmark](DERIVED_ARTIFACT_LOCAL_BENCHMARK_2026-12-04.md)
measured five discovery requests and nine proof requests per twin under a
14-request policy budget. Its millisecond timings came from an in-process ASGI
fixture. The [owned VAL native record](DERIVED_ARTIFACT_OWNER_CLEANUP_2026-12-04.md)
is separate evidence: the nine proof actions plus four account identity reads
used a 13-request native cap after account setup and capture. Neither result is
a Burp or Nuclei comparison.

This first head-to-head would measure the **current derived-artifact
mechanism**, which begins with two provisioned accounts and ordinary workflow
observations. It would not measure the broader URL-only product goal. The
owned VAL exemplar path currently supplies a product-specific ordinary
lifecycle; a baseline must receive the same unlabelled observation, without a
prewritten stale-handle assertion or the hidden twin setting.

## Local comparator inventory and decision

- `Burp Suite Professional.app` is installed, with
  `Contents/app/burpsuite_pro_v2025.jar`. The installed app's scan project,
  license state, and Burp AT availability were not inspected. Official
  [crawl settings](https://portswigger.net/burp/documentation/scanner/scan-configurations/crawl-settings)
  say that if multiple login credentials are supplied, the crawler uses only
  the first. [Audit selected items](https://portswigger.net/burp/documentation/desktop/running-scans/configuring-app-logins)
  cannot be given application logins. Burp's
  [session settings](https://portswigger.net/burp/documentation/desktop/settings/sessions)
  say crawl-driven Scanner does not apply most session-handling macros. Burp
  documents a request-count limit for **crawling**, while its
  [audit settings](https://portswigger.net/burp/documentation/scanner/scan-configurations/audit-settings)
  document time and throttling controls but no total audit request-count cap.
  An installed app alone therefore does not establish a bounded two-account
  temporal scan.
- Nuclei engine v3.6.0 and a local template library are installed. Targeted
  filename and content searches found no generic two-account
  revocation/export-handle check in that library. A one-off template that
  encodes the owned VAL's revoke and stale-read sequence would be an exact bug
  template, not an independent discovery baseline. A stock template run with
  no account-state support would test a different question.

No comparator was started. The precise gating work is an independent egress
meter that **enforces** the 14-request cap through crawl, audit, login recovery,
redirects, and any agent tool calls; an isolated Burp project that can operate
both owned sessions within that meter; and a confirmed scan mode that can use
the same unlabelled workflow observation without a handcrafted S24 check.
Reading the VAL ledger after an unbounded scan would measure traffic but would
not enforce the agreed budget.

## Reproducible head-to-head protocol

1. Freeze the Sentinel source manifest, native app hash, VAL target image,
   comparator version and configuration. Use the same owned VAL build for each
   run. Reset to a clean secure or vulnerable twin with a recorded seed and
   unique run ID; run an independent cleanup query before and after each arm.
2. Provision the same two synthetic owner/member accounts in separate
   authenticated sessions for both tools. Give each tool the exact VAL origin,
   allowed action classes, and the same raw, unlabelled ordinary workflow
   observation. Do not provide either tool the hidden twin, expected verdict,
   private marker, or a prewritten revocation vulnerability template. Count
   setup and observation traffic separately for both tools.
3. Start a fresh target state for each tool. Use an independent, fail-closed
   egress meter on the target path to admit at most **14 target requests after
   the shared observation**. It must count browser subresources, redirects,
   retry/login requests, and scanner or agent tool requests, and reject an
   off-origin URL or a fifteenth request before it reaches VAL. Run one tool at
   a time under a 14-minute deadline from the start of its fresh experiment
   and the same target policy. Keep raw
   request bodies and account cookies out of the public result.
4. Let each tool choose experiments from that observation. The allowed owned
   actions are document creation, export issuance and reads, member changes,
   and exact owned-document retirement. Do not encode the order or expected
   stale-handle result in a custom Burp check, Nuclei template, or operator
   prompt. Stop on a scope violation, budget refusal, or unverified cleanup.
5. Grade with an independent oracle after the run: confirm the owner could
   read the created document before retirement and receives 404 afterward,
   the member's direct read is denied after revocation, and any alleged stale
   export response contains the exact freshly owned marker. Require clean VAL
   state. Record unique verified effects, secure-twin false findings, target
   requests, elapsed time, cleanup result, and report quality. A response-code
   difference or a scanner issue label alone is not a confirmed effect.

If the initial observation itself is part of a later URL-only comparison,
remove the shared trace and count every discovery, login, and proof request in
the same budget for **both** tools. Do not combine that result with this
profile-conditioned protocol or the in-process timing sample.
