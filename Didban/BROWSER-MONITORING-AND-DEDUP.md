# Didban display de-duplication and browser upload monitoring

## Selected behaviour

- Repeated Windows audit events are grouped in the presentation layer only.
- Raw `events` rows, event keys, XML, and archive records are not deleted or rewritten.
- Default grouping window: 120 seconds. Event ID is part of the grouping key, so event 5140 is never merged with 5145.
- Browser monitoring is intended for Chrome, Edge, Firefox, Safari, Opera, Brave, and Vivaldi.
- Browser telemetry stores metadata only. It must never collect file bytes, passwords, cookies, authorization headers, form values, or URL query strings.

## Code added

`monitoring_features.py` provides:
- `collapse_repeated_events(events, window_seconds=120)`: returns display groups with first/last timestamps and occurrence count.
- `ensure_monitoring_schema(db)`: creates the additive `browser_uploads` table.
- `record_browser_upload(db, payload)`: validates and stores one browser observation idempotently.
- `list_browser_uploads(db, ...)`: returns recent metadata.

These helpers are additive. They are not yet wired into the production event API, dashboard renderer, sender installer, or browser extension. Do not describe browser upload monitoring as deployed until those integrations are completed and tested.

## Browser capture architecture

Use a signed, organization-managed browser extension with a shared WebExtension codebase and browser-specific packaging for Chromium (Chrome/Edge/Brave/Opera/Vivaldi) and Firefox. Safari needs a separate Safari Web Extension build and deployment profile.

Capture only metadata:
1. Detect file selection/drop and form submission in the page context.
2. Observe permitted request metadata where browser APIs expose it.
3. Correlate a local file-selection event with the destination origin and timestamp.
4. Send the observation to the Didban sender over an authenticated local IPC/HTTPS channel.
5. The sender adds the authenticated endpoint identity (host/user) and forwards it to Didban.
6. Mark the event `observed`, not `confirmed`. A successful HTTP response alone may not prove that the server stored the file. Only a trusted server-side integration may set `confirmed`.

Important limits:
- Browser APIs do not expose every upload body or every upload result. Some sites use fetch/XHR, chunked uploads, service workers, native applications, or cross-origin flows.
- A content script can see page DOM activity but cannot reliably prove that the server accepted the file.
- For stronger confirmation, correlate with an approved reverse proxy, secure web gateway, DLP, or destination application audit log.
- Browser extension deployment must be disclosed and approved by the organization. Apply role-based access and retention limits to upload metadata.

## Dashboard integration required

1. Apply `collapse_repeated_events` only after the normal event query and before rendering. Add `repeat_count`, `first_ts`, and `last_ts` to each displayed group. Keep a drill-down action that loads the original raw events.
2. Add a Browser Uploads view backed by `list_browser_uploads`.
3. Add authenticated ingest route with strict schema validation, per-device credentials, rate limiting, and request-size limits. Never trust host/user values supplied by the browser; obtain them from the enrolled sender identity.
4. Add a sender service endpoint or local named-pipe bridge. Do not expose the database directly to endpoints.
5. Add signed extension packages and installation/update scripts for supported browsers.
6. Add tests for grouping, retention, authorization, duplicate ingestion, and browser coverage.

## Database

The new table is created lazily by `ensure_monitoring_schema`. For PostgreSQL deployment, add an equivalent migration with `BIGSERIAL` (or identity), `DOUBLE PRECISION`, unique `event_key`, and indexes on `ts` and `(host, ts)`. Do not modify the existing `events` table.

## Tests

Run from the `Didban` directory:

```powershell
py -3.11 -m unittest discover -s tests -v
```
