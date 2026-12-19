# Strict shared-file report (server only)

The earlier report included local 4663 operations if their path matched an inventory entry, even without any SMB evidence. A C$ inventory root therefore admitted much of drive C. This patch removes inventory-only inference. The share report keeps non-administrative SMB events, plus file operations correlated with event 5145 by host, user, session, path and a 60-second window. For a copy hint, either source or destination can match. Administrative shares A$–Z$, ADMIN$, IPC$ are omitted from this report; custom hidden shares e.g. Finance$ are retained. The drive filter continues to operate on the displayed path. Raw events, other tabs and database are untouched. Real repeated SMB events are not collapsed; the correlation is evidence, not proof of each action.

## Deploy

On the Didban server, with the Python executable normally used by Didban, run the script once without --apply to check compatibility. Stop the dashboard using its existing launch method; run again with --apply, and restart the dashboard using its existing launch method. Default path is C:\DidbanWeb\Didban. Use --root if installed elsewhere. The script refuses unrecognized report code, creates a timestamped backup, checks syntax, and atomically replaces didban.py. It does not stop or start the dashboard or touch database, audit policy, clients, or cursors.

Rollback: stop the dashboard, restore the exact backup path printed by the tool to didban.py, restart.

The patch and report were tested with Python compilation and synthetic SQLite data. PostgreSQL production behavior and actual server version must still be verified. Test script: `python Test-Strict-Share-Filter.py path/to/patched/didban.py`.
