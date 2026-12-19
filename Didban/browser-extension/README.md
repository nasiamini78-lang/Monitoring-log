# Didban Browser Monitor

## Supported builds

- Chromium: Chrome, Edge, Brave, Opera and Vivaldi (use `manifest.json`).
- Firefox: use `manifest.firefox.json` and package the same JS files as a Firefox add-on.
- Safari requires a separate macOS Safari Web Extension build and is not included in this package yet.

## What is recorded

The extension reports a file-selection/drop observation, file name, size, browser, page origin/path and form destination origin/path. It strips URL query strings and fragments. It does not read file bytes, form values, passwords, cookies, authorization headers or request bodies.

A record means **upload observed/attempted**, not upload accepted by the destination. Browser APIs cannot prove that a remote application stored the file. To confirm success, correlate with an approved reverse proxy, DLP gateway or destination application audit log.

## Native host

The extension sends metadata only through Native Messaging to `com.didban.browser_monitor`. Install the Windows host using `../windows/install-browser-monitor.ps1`. The sender configuration is read from:

`%ProgramFiles%\DidbanSender\browser-monitor.json`

Example configuration (create locally; never commit this file):

```json
{
  "endpoint": "https://didban.example.org/api/browser-uploads",
  "device_token": "PER_DEVICE_TOKEN",
  "verify_tls": true
}
```

The endpoint must accept authenticated JSON POST requests and derive the host identity from the enrolled device credential. It must not trust a hostname supplied by the extension.

## Deployment

1. Build/sign the extension through the organization's browser management channel.
2. Configure the extension ID in the host installer.
3. Install the Native Messaging host on managed Windows endpoints.
4. Configure the per-device endpoint and token in the protected sender directory (ACL: SYSTEM and Administrators; service identity read-only).
5. Pilot on test sites. Verify metadata and server-side correlation before broad rollout.

Do not force-install this extension on personal or unmanaged browsers. Provide notice and obtain organizational approval before monitoring.