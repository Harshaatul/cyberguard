"""
XSS sandbox: a fake blog comment box.

Vulnerable mode puts the comment into the page as raw HTML. Safe mode escapes it first,
so "<script>" becomes the harmless text "&lt;script&gt;".

Two separate things happen on each run:
1. The SERVER decides whether the comment would execute code, by parsing the HTML and
   looking for script tags, on...= event handlers and javascript: links. That decision
   is what completes the lesson step - never the browser.
2. The learner sees the result in an isolated preview page (/sandbox/xss/<token>). That page:
   - is loaded in an <iframe sandbox="allow-scripts"> WITHOUT allow-same-origin, so it gets
     an "opaque" origin: it cannot read CyberGuard's cookies, storage or page;
   - has its own strict Content-Security-Policy: no network requests at all, so a payload
     cannot send data anywhere;
   - replaces alert()/prompt()/confirm() with a visible red banner.
"""

import html
import secrets
import threading
import time
from html.parser import HTMLParser

MAX_INPUT = 500
PREVIEW_TTL_SECONDS = 600
_previews: dict[str, tuple[float, str]] = {}
_lock = threading.Lock()

EXECUTABLE_TAGS = {"script", "iframe", "object", "embed"}


class _VectorFinder(HTMLParser):
    """Collects reasons why a piece of HTML would run JavaScript."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.vectors: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in EXECUTABLE_TAGS:
            self.vectors.append(f"<{tag}> tag")
        for name, value in attrs:
            if name.startswith("on"):
                self.vectors.append(f"{name}= event handler on <{tag}>")
            if name in ("href", "src", "action", "formaction") and value and \
                    value.strip().lower().replace("\t", "").startswith("javascript:"):
                self.vectors.append(f"javascript: URL in {name}")


def find_vectors(markup: str) -> list[str]:
    finder = _VectorFinder()
    try:
        finder.feed(markup)
        finder.close()
    except Exception:  # malformed HTML should never crash the lesson
        pass
    return finder.vectors


def _store_preview(page: str) -> str:
    token = secrets.token_urlsafe(16)
    now = time.monotonic()
    with _lock:
        for key in [k for k, (t, _) in _previews.items() if now - t > PREVIEW_TTL_SECONDS]:
            del _previews[key]
        if len(_previews) > 500:  # never let memory grow without limit
            _previews.pop(next(iter(_previews)))
        _previews[token] = (now, page)
    return token


def get_preview(token: str) -> str | None:
    with _lock:
        item = _previews.get(token)
    if item is None or time.monotonic() - item[0] > PREVIEW_TTL_SECONDS:
        return None
    return item[1]


PREVIEW_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
               "img-src data:; base-uri 'none'; form-action 'none'")

_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<style>
 body{{margin:0;font:14px/1.5 system-ui,sans-serif;background:#f7f5f0;color:#222}}
 header{{background:#2b2d42;color:#fff;padding:10px 16px;font-weight:600}}
 main{{padding:14px 16px}} h2{{font-size:16px;margin:0 0 4px}} .meta{{color:#777;font-size:12px}}
 .comment{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:10px 12px;margin-top:10px}}
 .who{{font-weight:600;font-size:13px;margin-bottom:4px}}
 #pwned{{display:none;background:#e11d48;color:#fff;padding:10px 16px;font-weight:600}}
</style>
<script>
 function __cgPwned(kind, msg){{var b=document.getElementById('pwned');if(!b){{return}};
   b.style.display='block';b.textContent='\\u26a0 Script executed in the victim page: '+kind+'('+String(msg)+')';}}
 window.alert=function(m){{__cgPwned('alert',m)}};window.prompt=function(m){{__cgPwned('prompt',m)}};
 window.confirm=function(m){{__cgPwned('confirm',m);return true}};
</script></head><body>
<div id="pwned"></div>
<header>Daily Byte - the company blog</header>
<main><h2>Five tips for safer passwords</h2><div class="meta">Posted by the IT team</div>
<div class="comment"><div class="who">priya</div>Great post, thanks!</div>
<div class="comment"><div class="who">you</div>{comment}</div></main>
</body></html>"""


def run(inputs: dict, mode: str, **_ctx) -> dict:
    comment = str(inputs.get("comment", ""))[:MAX_INPUT]
    safe = mode == "safe"

    rendered = html.escape(comment) if safe else comment  # the one line that matters
    vectors_in_page = find_vectors(rendered)
    vectors_in_input = find_vectors(comment)

    achieved = []
    if not safe and vectors_in_page:
        achieved.append("script_executed")
    if safe and vectors_in_input and not vectors_in_page:
        achieved.append("payload_neutralised")

    token = _store_preview(_PAGE.format(comment=rendered))
    if vectors_in_page:
        message = "This comment runs JavaScript in every visitor's browser: " + ", ".join(vectors_in_page)
    elif vectors_in_input:
        message = "Neutralised: the HTML was escaped, so the browser shows it as plain text."
    else:
        message = "Plain comment. Nothing executable."

    return {
        "rendered_html": f'<div class="comment">{rendered}</div>',
        "executable": bool(vectors_in_page),
        "vectors": vectors_in_page,
        "preview_url": f"/sandbox/xss/{token}",
        "message": message,
        "achieved": achieved,
    }
