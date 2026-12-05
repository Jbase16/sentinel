# Local derived-artifact twin benchmark, 2026-12-04 UTC

This is a controlled, in-process ASGI measurement of the first
authority-through-derived-artifacts experiment. The target fixture exposes
ordinary workspace, invitation, membership, and export operations. Its secure
and vulnerable twins differ at the post-revocation export read. No external
target or owned VAL container was contacted for this measurement.

This is a historical measurement of the seven-phase runner identified by the
file hashes below. The later [owner cleanup contract](DERIVED_ARTIFACT_OWNER_CLEANUP_2026-12-04.md)
uses nine proof requests, so the command and timing numbers here do not
describe the current dirty worktree.

## Build and method

- Sentinel branch `codex/authority-conservation`, base commit
  `97775c5c5684860e49a1ca89e790e0dd21f97065`, dirty worktree. The base
  commit does not identify this run's full source tree. At measurement time,
  SHA-256 was `a14e382b5e3eb24c23a9165db70ef4c81a99c2aa5ea23d052fadcbe9d60d6a70`
  for `tests/benchmarks/test_derived_artifact_experiment.py`,
  `d9edb009bcfaddda7688825501526f6c1531f2457a1be127f1f59c5b035e80a6`
  for `tests/benchmarks/authority_conservation_fixture.py`, and
  `b331f1e58ff09a94bf13907eb878d657df0558b1ebef07375fb31d4c80a23157`
  for `core/behavior/derived_artifact_experiment.py`.
- Python 3.12.14 on arm64 macOS; `httpx.ASGITransport` sent requests directly
  to separate in-memory secure and vulnerable target instances. One measured
  run was made per twin, both with fixture seed 129. Random account tokens,
  export handles, and owned canaries were not printed.
- The experiment's `ProofBudget.max_total_requests` was 12, and each target
  fixture's independent request cap was 24. The capture performed creation,
  invitation, acceptance, export issuance, and one authorized export read.
  The runner then performed the seven governed proof actions. Timings use
  `time.perf_counter`: capture time includes target construction and capture;
  proof time starts immediately before `runner.run` and ends after its result.

## Results

| Twin | Discovery requests | Proof requests | Total | Capture | Proof | Verdict | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Secure | 5 | 7 | 12 | 19.75 ms | 4.53 ms | `secure_revocation_honored` | Verified |
| Vulnerable | 5 | 7 | 12 | 7.89 ms | 4.84 ms | `vulnerable_stale_artifact_effect` | Verified |

Both results retained `finding_authority=false` and
`promotion_authority=false`. The measurement observes the bounded experiment
and its authority-free receipt; it does not establish canonical report
promotion. The measured times are single in-process samples, not network
latency estimates or a statistically meaningful speed comparison.

The complete hermetic benchmark partition passed with:

```sh
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python -m pytest -q tests/benchmarks --durations=10 --tb=short
```

Result: **60 passed in 0.93s**. The direct measurement used
`_prepared_experiment` from the benchmark partition, timed its preparation and
`runner.run` separately, and read the target fixture's `requests_sent` counter
and the sender's raw-call list. It asserted the expected twin verdict, verified
cleanup, and checked that the target request cap was not exceeded.

The direct measurement command was:

```sh
/Users/jason/Developer/sentinelforge/.analysis-venv/bin/python - <<'PY'
import asyncio
import tempfile
import time
from pathlib import Path
from tests.benchmarks.test_derived_artifact_experiment import _prepared_experiment

async def main():
    for vulnerable in (False, True):
        with tempfile.TemporaryDirectory(prefix="sentinel-derived-benchmark-") as temp:
            start = time.perf_counter()
            twin, client, runner, plan, envelope, ledger, calls, marker, handle = await _prepared_experiment(
                Path(temp), vulnerable=vulnerable, budget_limit=12
            )
            prepared = time.perf_counter()
            try:
                capture_count = twin.requests_sent
                result = await runner.run(plan, envelope=envelope, ledger=ledger)
                finished = time.perf_counter()
                expected = "vulnerable_stale_artifact_effect" if vulnerable else "secure_revocation_honored"
                assert result.verdict == expected
                assert result.cleanup_verified
                assert twin.requests_sent <= twin.max_requests
                print({
                    "twin": "vulnerable" if vulnerable else "secure",
                    "verdict": result.verdict,
                    "capture_requests": capture_count,
                    "proof_requests": len(calls),
                    "total_requests": twin.requests_sent,
                    "fixture_cap": twin.max_requests,
                    "capture_ms": round((prepared - start) * 1000, 2),
                    "proof_ms": round((finished - prepared) * 1000, 2),
                    "finding_authority": result.receipt.outcome["finding_authority"],
                    "promotion_authority": result.receipt.outcome["promotion_authority"],
                })
            finally:
                await client.aclose()

asyncio.run(main())
PY
```

## Owner-cleanup proof rerun

The later owner pre/post-cleanup check changed the measured experiment. On the
same in-process twin fixture, the current runner used five discovery requests
and nine proof requests per twin, with a 14-request `ProofBudget` and the same
independent 24-request fixture cap. Source SHA-256 at this rerun was
`4fb44e7c361bce6b16ab81e8ea4fb717478e3eb462ddd41e3421f249ce4da854`
for `core/behavior/derived_artifact_experiment.py`,
`9587d605adf4471e95d16a305559499cfa508542be0b7e78fded88717be04f6a`
for the experiment benchmark test, and the unchanged fixture hash above.

| Twin | Discovery | Proof | Total | Capture | Proof time | Verdict | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Secure | 5 | 9 | 14 | 16.08 ms | 4.66 ms | `secure_revocation_honored` | Verified |
| Vulnerable | 5 | 9 | 14 | 6.22 ms | 4.03 ms | `vulnerable_stale_artifact_effect` | Verified |

These are again single in-process samples. Both receipts retained
`finding_authority=false` and `promotion_authority=false`. The benchmark
partition passed **62 tests in 0.76s** after the change. The extra two reads
establish that the owner could read the document before cleanup and could not
read it afterward; separate negative tests keep an invalid owner baseline or
a retained document inconclusive.

No Burp AT, XBOW, or other competing baseline was configured or run under the
same accounts, scope, clock, and request budget. This record makes no relative
effectiveness or speed claim. The next comparison must use a runnable baseline
under a shared protocol before treating these request and time counts as a
competitive advantage.
