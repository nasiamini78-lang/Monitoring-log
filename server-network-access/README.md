# Didban network-access web tab

Adds «دسترسی به کامپیوترهای شبکه» under File and Sharing. Displays Windows event time, receipt time, user, source IP, source workstation when a matching network logon supplies one, destination host, UNC evidence and event ID. Supports the site's existing filters, pagination, CSV export, live refresh and per-account section permissions.

The report includes remote 5140 share access and IPC$/srvsvc-related 5145 checks. The parser now retains human-account IPC$ 5140 events and their logon ID; the existing machine-account and PRINT$ exclusions and configured ignored IP policy remain. Exact XML duplicate protection remains, but distinct 5140 events no longer share the 120-second generic suppression. The tab records SMB evidence, not exact Explorer clicks or the original typed path. Event 5140 is normally first access per session; sessions may be reused, automated RPC may create events, and failed DNS/offline destinations will not necessarily generate them. A reported source workstation may be missing, and is not inferred from IP. Loopback IPs are excluded. Existing shared-folder report v2 is preserved.

## Install on central server

Use the Python executable normally used by Didban. Run `Apply-Network-Access-Tab.py --root "C:\DidbanWeb\Didban"` first (preflight only). Stop the dashboard using its existing launch method, repeat with `--apply`, and restart it. Refresh the browser. The tool updates five files in place using guarded anchors, backs up all changed files in a timestamped directory, and preserves unrelated changes. It never writes the database, client settings or cursor. If necessary, stop the dashboard and restore the exact files from the printed backup directory, then restart it.

On monitored destination hosts, enable Audit File Share success. Detailed File Share success is optional for more IPC$/srvsvc checks; it can generate high volumes. Configure centrally through the organization's GPO when applicable. The existing sender includes 5140 in SecurityExtra and 5145 in SecurityFiles. If there is a backlog or ignored IP/invalid optional query, check delivery separately. No client patch is included.

Example on destination Windows computer (administrator):
```powershell
auditpol /set /subcategory:"File Share" /success:enable
Get-WinEvent -FilterHashtable @{LogName='Security';Id=5140} -MaxEvents 10 |
 Select-Object TimeCreated,RecordId,Message
```

Open `\\ws123` from a different client; verify the destination log and new web tab. Both destination auditing and sender delivery are required. The exact action is not guaranteed to emit a fresh event when a connection already exists.

Administrators and accounts with unrestricted tabs will see this tab. Grant it explicitly if a restricted account needs it. The installer preserves shared-folder v2; it does not install v2 if it was not already applied.

Validation performed: Python syntax, Node syntax, mocked SQLite report, parser and access-control tests, UNC rendering, idempotent installation against the v2 snapshot, and v2 regression tests. Production PostgreSQL and Windows event generation still require validation. Test script accepts the project root as the first argument.
