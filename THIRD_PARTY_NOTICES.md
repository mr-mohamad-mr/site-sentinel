# Third-party notices

## Retire.js vulnerability signatures

`src/site_sentinel/data/js_signatures.json` is a subset of the Retire.js signature repository
(https://github.com/RetireJS/retire.js, `repository/jsrepository.json`, commit
874e8320515a5352df8756f6b4bc9bf2159999c9), converted by `scripts/update_js_signatures.py`.
Retire.js is licensed under the Apache License, Version 2.0
(https://www.apache.org/licenses/LICENSE-2.0). The data is used offline; no vulnerability API
is contacted at scan time.

## htmx

`src/site_sentinel/ui/static/htmx.min.js` is htmx 2.0.4 (https://github.com/bigskysoftware/htmx),
licensed under the Zero-Clause BSD licence. It is served from this application (no CDN); the
dashboard's `<meta name="htmx-config">` disables script tags, `eval` and cross-origin requests.
