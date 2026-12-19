"""Observed Share HTML denial must not be confused with a CSRF or challenge page."""

from __future__ import annotations

import pytest

from core.server.routers.h1_doppler_share_effect import _html_expired_denial


_HEADERS = {"content-type": "text/html; charset=utf-8"}
_EXPIRED_PAGE = (
    "<!doctype html><html><head><title>Share Something | Doppler Share</title>"
    "</head><body class=\"page_not_found\">"
    "<main class=\"main-content-container\"><div class=\"error-container\">"
    "<h1 class=\"error\">This link does not exist or has expired.</h1>"
    "</div></main></body></html>"
).encode()
_NOT_FOUND_PAGE = _EXPIRED_PAGE.replace(
    b"This link does not exist or has expired.", b"Share secret not found.",
)


def test_exact_observed_expired_or_not_found_page_is_a_response_denial():
    assert _html_expired_denial(400, _HEADERS, _EXPIRED_PAGE)
    assert _html_expired_denial(400, _HEADERS, _NOT_FOUND_PAGE)
    assert _html_expired_denial(
        400, {"content-type": "text/html"}, _EXPIRED_PAGE,
    )


@pytest.mark.parametrize(
    ("status", "headers", "body"),
    [
        (403, _HEADERS, _EXPIRED_PAGE),
        (403, _HEADERS, _NOT_FOUND_PAGE),
        (400, {"content-type": "application/json"}, _EXPIRED_PAGE),
        (400, _HEADERS, _EXPIRED_PAGE + b" " * (16 * 1024)),
        (400, _HEADERS, _EXPIRED_PAGE + b"\xff"),
        (400, _HEADERS, _EXPIRED_PAGE.replace(b"Share Something", b"Bad Request")),
        (400, _HEADERS, _EXPIRED_PAGE.replace(b"has expired", b"is invalid")),
        (400, _HEADERS, _NOT_FOUND_PAGE.replace(b"not found", b"unavailable")),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b'<body class="page_not_found">', b'<body class="challenge">',
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b'<h1 class="error">', b'<h1 class="error" class="error">',
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b"</div></main>", b"</div></main><form></form>",
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b"</div></main>", b"</div></main><p>CSRF token invalid</p>",
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b"</div></main>", b"</div></main><p>CAPTCHA challenge</p>",
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b"</div></main>", b"</div></main><p>Rate limit reached</p>",
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b"</div></main>",
                b"</div></main><script>sentinel-owned-share-secret</script>",
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b"</div></main>", b"</div></main><p>encrypted_secret</p>",
            ),
        ),
        (
            400, _HEADERS,
            _EXPIRED_PAGE.replace(
                b"<h1 class=\"error\">This link does not exist or has expired.</h1>",
                b"<script>This link does not exist or has expired.</script>",
            ),
        ),
    ],
)
def test_other_html_or_mixed_errors_are_not_expiry_observations(
    status: int, headers: dict[str, str], body: bytes,
):
    assert not _html_expired_denial(status, headers, body)

