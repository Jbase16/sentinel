# Owned VAL S26 URL-scan acceptance, 2026-12-19

Status: **lab-attested on Sentinel `54bb7e964e2e1058a28b1f99e5d87b186d9157b0`**. The current-build URL-scan entry point ran the owned S26 paired-read experiment against both controlled HTTPS twins. This is an HTTP backend result, not a native UI run or external-program finding.

## Entry, controls, and result

An isolated backend from that Sentinel commit listened on `127.0.0.1:8767` with a private data root and the owned lab CA. The opt-in `tests/acceptance/test_val_s26_race_scan_live.py` called `/v1/scans/start` for the exact VAL URL, then read `/v1/scans/results` and the session's JSON bounty report. The profile used `behavioral_phase_only`, an approved exact-origin Foundry envelope, and no ordinary scan modules. The test first tried a path-only scope and an envelope missing the workflow for each twin. Those attempts made **zero lab target requests**.

Each admitted twin made exactly five target requests: create one owned artifact, perform two paired first reads, retire the artifact, and try a post-retire read. The lab ledger observed the pair with its target-issued overlap evidence. The secure twin allowed one read and denied the other; the vulnerable twin returned the owned canary twice. Sentinel returned `one_use_honored_under_overlap` and `concurrent_double_reveal_observed_cleanup_unverified`, respectively. Both URL scans completed with `completed_no_finding`, **zero canonical findings**, and **zero report items**. Independent lab admin checks found `clean` and zero anonymous artifacts after each run; that admin witness does not grant the scan receipt cleanup or promotion authority.

The exact opt-in test returned **1 passed in 9.12s**. `make lab-health` passed before and after the run, including loopback publication, blocked target egress, and the target/control/mail health checks. The test restored the prior S25 secure scenario, and the temporary Sentinel backend shut down cleanly. The lab's route and container include preexisting uncommitted sibling-worktree state, so the lab HEAD alone does not reproduce the target build; see the [earlier S26 HTTP evidence](VAL_S26_PAIRED_FIRST_READ_HTTP_2026-12-19.md) for its target image and route hashes.

This run proves URL-scan dispatch, authority refusal before target traffic, both controlled effect classifications, and a no-finding report stop on this build. It does not prove the native UI path, target-server overlap on Doppler, or a bounty-worthy external finding.

## Renewal after private-storage and native Scan wiring

The same opt-in test returned **1 passed in 9.04s** against an isolated backend from committed Sentinel `020e1dbb619e062eed2f1d9591539c5f3fb0c2f7`. Its assertions again covered both S26 twins, the two pretraffic refusals per twin, five ledger requests per admitted twin, distinct secure and vulnerable classifications, zero findings and report items, and independent lab cleanup. `make lab-health` passed before and after; the lab returned to S25 secure with zero anonymous artifacts. The temporary backend shut down and port `8767` had no listener afterward.

The renewed backend used a fresh `0700` data root. After shutdown, a metadata-only walk found 25 regular files and seven nested directories with **zero group or other permission bits**. This checks the new storage behavior in the actual backend path; it does not validate the native UI runtime. The Doppler live result remains bound to the earlier `54bb7e9` source and was not replayed on this newer commit.
