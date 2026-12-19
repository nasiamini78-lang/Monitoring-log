# Didban monitoring integration status

## Implemented in this branch

- Display-only grouping helper in `monitoring_features.py`; raw rows are untouched.
- SQLite-compatible browser-upload metadata storage helpers.
- PostgreSQL additive migration for browser-upload metadata.
- Chromium and Firefox extension source for file selection, drag/drop and form-submit observations.
- Windows Native Messaging bridge and installer skeleton.
- Unit tests for grouping, URL redaction and upload status trust.

## Not yet integrated / not production-ready

The repository's application source is currently stored in ZIP archives at the repository root; the live Python/JS modules are not present as editable files on the default branch. The current pull request therefore cannot safely wire the helpers into the live API, event query, dashboard page or sender installer.

Before production:
1. Extract and commit the actual application source tree (without data, secrets, TLS private keys or live databases).
2. Import `collapse_repeated_events` into the event-list query path after raw SQL pagination is handled correctly. The UI must show count and first/last time, and offer raw-event drill-down.
3. Add an authenticated `POST /api/browser-uploads` route. Derive host/device from the sender token, validate payloads, rate-limit, and enforce role-based access.
4. Add a sender-side queue/retry path so telemetry is not lost when the server is offline.
5. Apply the PostgreSQL migration as part of the deployment migration runner.
6. Build/sign browser extensions and deploy via enterprise policy. Firefox and Chromium are covered by source; Safari needs a separate macOS Web Extension target.
7. Test on representative upload forms and correlate with proxy/DLP/application logs. A browser event is an observation, not proof of successful remote storage.

## Privacy and security

- Never collect file bytes, form values, passwords, cookies, auth headers, or upload request bodies.
- URL query strings and fragments must be removed before persistence.
- Keep device credentials on the endpoint, not in extension JS.
- Use HTTPS with normal certificate validation.
- Set retention and RBAC for upload metadata.
- Inform users and obtain organizational authorization before deployment.
