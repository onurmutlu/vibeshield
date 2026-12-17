"""Run on a CI runner with playwright and Chromium/Chrome installed. Uses fake storage."""
import json
import secrets
import shutil
import threading
import time
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

import uvicorn
from playwright.sync_api import sync_playwright

from main import app


def main():
    tenant, rid = uuid4(), uuid4()
    report = {"schema_version": 1, "findings": [{"engine": "semgrep", "severity": "HIGH",
              "rule_id": "test.rule", "path": "src/app.py", "line": 12}], "scanner_error_count": 0}
    rows = []

    def save(t, r):
        rows.append({"id": rid, "created_at": datetime.now(timezone.utc),
                     "finding_count": len(r["findings"]), "scanner_error_count": 0})
        return {"id": rid, "created_at": rows[-1]["created_at"]}

    with patch("tenant_store.authenticate", return_value=tenant), \
         patch("tenant_store.list_reports", side_effect=lambda *args: rows), \
         patch("tenant_store.save_report", side_effect=save), \
         patch("tenant_store.get_report", return_value={"id": rid, "created_at": datetime.now(timezone.utc), "report": report}):
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8765, log_level="error"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            assert server.started
            with sync_playwright() as p:
                chrome = shutil.which("google-chrome") or shutil.which("chromium")
                browser = p.chromium.launch(executable_path=chrome)
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto("http://127.0.0.1:8765/dashboard")
                page.locator("#key").fill("vs_" + secrets.token_urlsafe(32))
                page.get_by_role("button", name="Bağlan", exact=True).click()
                page.locator("#workspace").wait_for(state="visible")
                page.locator("#heroUpload").click()
                page.locator("#file").set_input_files({"name": "report.json", "mimeType": "application/json",
                                                        "buffer": json.dumps(report).encode()})
                page.get_by_role("button", name="Kaydet ve analiz et").click()
                page.get_by_role("button", name="Aç", exact=True).click()
                page.locator("#detail").wait_for(state="visible")
                assert "test.rule" in page.locator("#findings").inner_text()
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.locator("#menu").click()
                page.locator("#logout").click()
                page.locator("#login").wait_for(state="visible")
                assert page.locator("#detail").is_hidden()
                assert not errors, errors
                browser.close()
                print("Browser smoke test passed: login, import, history, detail, mobile navigation, logout.")
        finally:
            server.should_exit = True
            thread.join(5)


if __name__ == "__main__":
    main()
