"""Bound report request bodies before JSON parsing; do not echo invalid input."""
from starlette.responses import JSONResponse

MAX_REPORT_BYTES = 8 * 1024 * 1024


class ReportBodyLimit:
    def __init__(self, app, max_bytes=MAX_REPORT_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] not in ("/v1/reports", "/v1/reports/analyze"):
            return await self.app(scope, receive, send)
        headers = dict(scope["headers"])
        try:
            declared = int(headers.get(b"content-length", b"0"))
        except ValueError:
            declared = -1
        if declared < 0:
            return await JSONResponse({"detail": "Invalid content length"}, 400)(scope, receive, send)
        if declared > self.max_bytes:
            return await JSONResponse({"detail": "Report too large"}, 413)(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.max_bytes:
                return await JSONResponse({"detail": "Report too large"}, 413)(scope, receive, send)
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        received = False

        async def replay():
            nonlocal received
            if not received:
                received = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        return await self.app(scope, replay, send)
