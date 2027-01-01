"""Same-origin browser entry point and local dashboard assets."""

from pathlib import Path

from starlette.responses import FileResponse, HTMLResponse, RedirectResponse

ROOT = Path(__file__).resolve().parents[2]
POLICY = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChainForensics dashboard</title><link rel="stylesheet" href="/dashboard/styles.css">
<script defer src="/_gateway/dashboard.js"></script></head>
<body><main><h1>ChainForensics dashboard</h1>
<form id="sign-in"><label for="token">Access token</label>
<input id="token" type="password" autocomplete="off" required><button>Sign in</button></form>
<p id="status" role="status"></p>
<section id="feeds" hidden><h2>Overview and recent incidents</h2><pre id="stats"></pre>
<section id="alerts" hidden><h2>Live alerts</h2><pre id="alert-state"></pre></section>
<h2>Incident replay</h2><label for="incident">Incident</label><select id="incident"></select><pre id="replay"></pre>
<h2>Prevention</h2><pre id="prevention"></pre>
<h2>Simulator</h2><pre id="chain"></pre>
<form id="simulate"><label for="scenario">Scenario</label><select id="scenario" required></select>
<label for="intensity">Packet intensity</label><input id="intensity" type="number" min="1" max="1000000" value="450" required>
<label><input id="commit" type="checkbox" checked>Commit on-chain</label><button>Execute scenario</button></form>
<form id="trigger"><label for="type">Attack type</label><input id="type" value="DoS" maxlength="100" required>
<label for="packets">Packet count</label><input id="packets" type="number" min="1" max="1000000" value="400" required>
<label for="source">Source IP</label><input id="source" value="198.51.100.42" maxlength="45" required>
<label for="destination">Destination IP</label><input id="destination" value="10.0.0.5" maxlength="45" required>
<label for="port">Destination port</label><input id="port" type="number" min="1" max="65535" value="80" required>
<button>Trigger pipeline</button></form><pre id="result" aria-live="polite"></pre></section></main></body></html>"""


def browser_response(path, *, policy_enabled=False):
    if path in {"/", "/v2", "/dashboard", "/dashboard/v2"}:
        return RedirectResponse("/dashboard/")
    if path in {"/dashboard/", "/dashboard/v2/"}:
        page = PAGE
        if policy_enabled:
            page = page.replace('<h1>ChainForensics dashboard</h1>',
                                '<h1>ChainForensics dashboard</h1><a href="/dashboard/policy/">Policy approvals</a>')
        return HTMLResponse(page, headers={"Content-Security-Policy": POLICY})
    if path in {"/docs", "/redoc"}:
        return HTMLResponse('<!doctype html><title>ChainForensics API</title><a href="/openapi.json">OpenAPI schema</a>',
                            headers={"Content-Security-Policy": POLICY})
    if path in {"/dashboard/styles.css", "/dashboard/v2/styles.css"}:
        return FileResponse(ROOT / "dashboard/v2/styles.css", media_type="text/css")
    if path == "/_gateway/dashboard.js":
        return FileResponse(Path(__file__).with_name("dashboard.js"), media_type="text/javascript")
    return None
