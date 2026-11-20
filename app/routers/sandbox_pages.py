"""
The isolated XSS preview page: GET /sandbox/xss/<token>

This is the ONE page in CyberGuard that deliberately runs untrusted HTML. It is safe because:
- the lesson loads it inside <iframe sandbox="allow-scripts"> with no allow-same-origin,
  so the browser treats it as a foreign, empty origin with no access to our cookies or pages;
- it sends its own Content-Security-Policy that forbids every network request;
- the content expires after 10 minutes and is only reachable by its random token.
"""

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from app.academy.sandboxes.xss_comment import PREVIEW_CSP, get_preview

router = APIRouter(include_in_schema=False)


@router.get("/sandbox/xss/{token}")
def xss_preview(token: str):
    page = get_preview(token)
    if page is None:
        raise HTTPException(status_code=404, detail="Preview expired. Run the sandbox again.")
    return HTMLResponse(page, headers={
        "Content-Security-Policy": PREVIEW_CSP,
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
    })
