# Didban Sender: file queue optimization (pilot)

This candidate is based on the 29,069-byte Sender embedded in `Update-Didban-Client__5_.cmd` and `Fix-Didban__1_.cmd` (December 16 version). Deploy to one workstation first. No server API or schema changes.

## Install on ws80709

Download `Apply-Sender-Optimization.ps1` from this branch. Open Windows PowerShell as Administrator in the downloaded file's directory. Do not start a manual Sender while upgrading.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Apply-Sender-Optimization.ps1
```

The installer verifies the installed SHA-256, verifies the payload and parses it with the local Windows PowerShell parser, waits for an active scheduled sender without killing it, atomically replaces the script and preserves the original. It does not edit `sender.json`, `cursor.json`, or audit rules. It refuses to overwrite an unrecognized version. Do not deploy to other workstations until the pilot is verified.

## Roll back

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Apply-Sender-Optimization.ps1 -Rollback
```

Rollback restores the verified original script, not the older cursor. Do not manually reset or delete the cursor.

## Changes

- Reads the file-event stream in ascending order with a native EventLogReader (batch size 512), rather than materializing an entire array up front.
- Up to 24,000 raw file records per run (previously 1,200), within a 25-second file-processing budget and the existing 45-second loop budget. An in-progress query, network call, or final flush may exceed those soft budgets.
- Sends up to 50 **useful** events per network batch; noise-only ranges are checkpointed after 1,000 raw records rather than 50. The existing Test-Noise logic and IP query fallback are unchanged.
- Advances the file cursor only after the buffered useful records are accepted by the existing HTTP sender. Read-ahead for queue status never advances it. As before, a crash between server acceptance and cursor persistence can lead to replays.
- Diagnose samples at most 1,000 raw file records and reports sample saturation; it is not an exact full-backlog measurement.
- Existing SecurityUsb and other stream definitions and server protocol are unchanged. USB/Share operation streams are not split, because delete correlation and deduplication at the server have not been verified. No new exclusions have been added.
- The two text-based updater/fix wrappers in this branch embed the optimized payload. Historical ZIP packages are unchanged. Use the guarded pilot installer rather than those legacy wrappers for the first deployment.

## Pilot validation

1. Confirm `Didban-Sender` is enabled; create and delete distinct test files on the USB and on the machine that hosts the share.
2. Check local Security events for those files and the Didban Trace panel. Confirm both create and delete are present.
3. Record `SecurityFiles` before and after each scheduled execution and compare the oldest time reported by `-Run -Diagnose`. Do not treat raw Record ID differences as the number of unprocessed file events.
4. Check `LastTaskResult`, `last-error.txt`, CPU, and delivery latency for at least 15 minutes. If the task fails or load is excessive, roll back.
5. On a domain-managed machine, confirm the applicable audit policies remain enabled after policy refresh.

```powershell
& 'C:\Program Files\DidbanSender\Install-DidbanSender.ps1' -Run -Diagnose
Get-ScheduledTaskInfo -TaskName Didban-Sender
Get-Content 'C:\Program Files\DidbanSender\cursor.json' -Raw
```

The supplied test script exercises the batching logic with mocked records, including network failure and read-ahead. Run it on Windows from this directory:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-SenderOptimization.ps1
```

This candidate has not been run against the production Windows client or server. Throughput and compatibility require a real pilot. Existing optional stream XPath expressions using `contains()` are not modified by this change; they require separate work and regression tests.
