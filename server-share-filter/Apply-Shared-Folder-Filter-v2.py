"""Guarded named-share Didban server report patch v2. No database or audit changes."""
import argparse
import datetime
import hashlib
import os
from pathlib import Path
import shutil
import tempfile

V1_BLOCK = '    elif tab == \'shares\':\n        # Didban strict SMB report v1: inventory describes location, not network access.\n        # Only actual SMB events or session/user/path/time-correlated file evidence qualify.\n        admin_names = (\'ADMIN$\', \'IPC$\') + tuple(chr(c) + \'$\' for c in range(65, 91))\n\n        def share_name(column):\n            return ("CASE WHEN instr(" + column + ",\' | AccessMask=\') > 0 "\n                    "THEN substr(" + column + ",1,instr(" + column + ",\' | AccessMask=\')-1) "\n                    "ELSE " + column + " END")\n\n        def regular_share(column):\n            name = share_name(column)\n            # Windows 5145 ShareName normally starts with the literal \\\\*\\ prefix.\n            bare = ("CASE WHEN substr((" + name + "),1,4) = char(92)||char(92)||\'*\'||char(92) "\n                    "THEN substr((" + name + "),5) ELSE (" + name + ") END")\n            excluded = \',\'.join("\'" + n + "\'" for n in admin_names)\n            return ("(coalesce((" + bare + "),\'\') NOT IN (\'\',\'-\') AND "\n                    "upper((" + bare + ")) NOT IN (" + excluded + "))")\n\n        smb = """\n            SELECT """ + share_name(\'peer.detail\') + """ AS matched_share FROM events peer\n            WHERE peer.host = events.host AND peer.user = events.user\n              AND peer.kind = \'share_check\' AND peer.id = 5145 AND peer.session = events.session\n              AND peer.ts BETWEEN events.ts - 60 AND events.ts + 60\n              AND (didban_path(peer.path) = events.np OR\n                   (events.kind = \'copy\' AND events.nd <> \'\' AND didban_path(peer.path) = events.nd))\n              AND """ + regular_share(\'peer.detail\') + """\n            ORDER BY peer.ts DESC, peer.key DESC LIMIT 1\n        """\n        heavy = ("((kind IN (?,?,?,?) AND " + regular_share(\'events.detail\') + ") OR "\n                 "(kind IN (?,?,?,?,?,?,?) AND path <> \'\' AND "\n                 "session NOT IN (\'\',\'-\',\'0x0\') AND user NOT IN (\'\',\'-\') AND EXISTS (" + smb + ")))")\n        heavy_args = [*SHARES, \'deleted\', \'delete_use\', \'write\', \'read\', \'copy\', \'acl\', \'upload_hint\']\n        share_columns = (", CASE WHEN kind IN (\'share_add\',\'share_edit\',\'share_remove\',\'share_check\') "\n                         "THEN " + share_name(\'events.detail\') + " ELSE coalesce((" + smb + "), \'\') END AS share, mask")\n'
V1_ANCHOR = "    if tab == 'shares':\n        db.execute('CREATE TEMP TABLE IF NOT EXISTS _m(event_key TEXT, event_ts DOUBLE PRECISION, PRIMARY KEY(event_key,event_ts))')\n"
ORIGINAL_BLOCK = '    elif tab == \'shares\':\n        in_share = r"""\n            SELECT i.share FROM inventory i\n            WHERE lower(i.host) = lower(events.host) AND i.path <> \'\'\n              AND (didban_path(events.path) = didban_path(i.path)\n                   OR instr(didban_path(events.path), didban_path(i.path) || char(92)) = 1\n                   OR (events.kind = \'copy\' AND\n                       (didban_path(events.detail) = didban_path(i.path)\n                        OR instr(didban_path(events.detail), didban_path(i.path) || char(92)) = 1)))\n            ORDER BY length(i.path) DESC, i.share LIMIT 1\n        """\n        smb = """\n            SELECT peer.detail FROM events peer\n            WHERE peer.host = events.host AND peer.user = events.user\n              AND peer.kind = \'share_check\' AND peer.session = events.session\n              AND peer.ts BETWEEN events.ts - 60 AND events.ts + 60\n              AND didban_path(peer.path) = didban_path(events.path)\n            ORDER BY peer.ts DESC LIMIT 1\n        """\n        in_share = (in_share.replace(\'FROM inventory i\', \'FROM _inv i\').replace(\'didban_path(i.path)\', \'i.np\')\n                    .replace(\'didban_path(events.path)\', \'events.np\').replace(\'didban_path(events.detail)\', \'events.nd\'))\n        smb = smb.replace(\'didban_path(events.path)\', \'events.np\')\n        heavy = ("""(kind IN (?,?,?,?) OR\n             (kind IN (?,?,?,?,?,?,?) AND path <> \'\' AND\n              (EXISTS (""" + in_share + """) OR (session NOT IN (\'\',\'-\',\'0x0\') AND\n               user NOT IN (\'\',\'-\') AND EXISTS (""" + smb + """)))))""")\n        heavy_args = [*SHARES, \'deleted\', \'delete_use\', \'write\', \'read\', \'copy\', \'acl\', \'upload_hint\']\n        share_columns = (", CASE WHEN kind IN (\'share_add\',\'share_edit\',\'share_remove\',\'share_check\') "\n                         "THEN CASE WHEN instr(detail,\' | AccessMask=\') > 0 "\n                         "THEN substr(detail,1,instr(detail,\' | AccessMask=\')-1) ELSE detail END "\n                         "ELSE coalesce((" + in_share + "), "\n                         "CASE WHEN session NOT IN (\'\',\'-\',\'0x0\') AND user NOT IN (\'\',\'-\') "\n                         "THEN (SELECT CASE WHEN instr(check_detail,\' | AccessMask=\') > 0 "\n                         "THEN substr(check_detail,1,instr(check_detail,\' | AccessMask=\')-1) "\n                         "ELSE check_detail END FROM (" + smb.replace(\'SELECT peer.detail\', \'SELECT peer.detail AS check_detail\') +\n                         ")) END, \'\') END AS share, mask")\n'
ORIGINAL_INVENTORY = '        db.execute(\'CREATE TEMP TABLE IF NOT EXISTS _inv(host TEXT, path TEXT, share TEXT, np TEXT)\')\n        db.execute(\'DELETE FROM _inv\')\n        db.execute("INSERT INTO _inv SELECT host, path, share, didban_path(path) FROM inventory WHERE path <> \'\'")\n'
NEW_BLOCK = '    elif tab == \'shares\':\n        # Didban named-share report v2: real named folders (local or SMB), never root-wide admin inference.\n        admin_names = (\'ADMIN$\', \'IPC$\') + tuple(chr(c) + \'$\' for c in range(65, 91))\n\n        def share_name(column):\n            return ("CASE WHEN instr(" + column + ",\' | AccessMask=\') > 0 "\n                    "THEN substr(" + column + ",1,instr(" + column + ",\' | AccessMask=\')-1) "\n                    "ELSE " + column + " END")\n\n        def regular_share(column, allow_drive=False):\n            name = share_name(column)\n            # Windows 5145 ShareName normally starts with the literal \\\\*\\ prefix.\n            bare = ("CASE WHEN substr((" + name + "),1,4) = char(92)||char(92)||\'*\'||char(92) "\n                    "THEN substr((" + name + "),5) ELSE (" + name + ") END")\n            excluded = \',\'.join("\'" + n + "\'" for n in ((\'ADMIN$\', \'IPC$\') if allow_drive else admin_names))\n            return ("(coalesce((" + bare + "),\'\') NOT IN (\'\',\'-\') AND "\n                    "upper((" + bare + ")) NOT IN (" + excluded + "))")\n\n        smb = """\n            SELECT """ + share_name(\'peer.detail\') + """ AS matched_share FROM events peer\n            WHERE peer.host = events.host AND peer.user = events.user\n              AND peer.kind = \'share_check\' AND peer.id = 5145 AND peer.session = events.session\n              AND peer.ts BETWEEN events.ts - 60 AND events.ts + 60\n              AND (didban_path(peer.path) = events.np OR\n                   (events.kind = \'copy\' AND events.nd <> \'\' AND didban_path(peer.path) = events.nd))\n              AND """ + regular_share(\'peer.detail\', allow_drive=True) + """\n            ORDER BY peer.ts DESC, peer.key DESC LIMIT 1\n        """\n        in_share = """\n            SELECT i.share FROM _inv i\n            WHERE lower(i.host) = lower(events.host)\n              AND (events.np = i.np OR instr(events.np, i.np || char(92)) = 1\n                   OR (events.kind = \'copy\' AND events.nd <> \'\' AND\n                       (events.nd = i.np OR instr(events.nd, i.np || char(92)) = 1)))\n            ORDER BY length(i.np) DESC, i.share LIMIT 1\n        """\n        heavy = ("((kind IN (?,?,?,?) AND ((kind = \'share_check\' AND id = 5145 AND " + regular_share(\'events.detail\', allow_drive=True) + ") OR (kind <> \'share_check\' AND " + regular_share(\'events.detail\') + "))) OR "\n                 "(kind IN (?,?,?,?,?,?,?) AND path <> \'\' AND "\n                 "(EXISTS (" + in_share + ") OR "\n                 "(session NOT IN (\'\',\'-\',\'0x0\') AND user NOT IN (\'\',\'-\') AND EXISTS (" + smb + ")))))")\n        heavy_args = [*SHARES, \'deleted\', \'delete_use\', \'write\', \'read\', \'copy\', \'acl\', \'upload_hint\']\n        share_columns = (", CASE WHEN kind IN (\'share_add\',\'share_edit\',\'share_remove\',\'share_check\') "\n                         "THEN " + share_name(\'events.detail\') + " ELSE coalesce("\n                         "CASE WHEN session NOT IN (\'\',\'-\',\'0x0\') AND user NOT IN (\'\',\'-\') THEN (" + smb + ") END, "\n                         "(" + in_share + "), \'\') END AS share, mask")\n'
NEW_INVENTORY = '        # Only explicit, non-administrative folder shares qualify for local path matching.\n        # Drive roots are never used as implicit matches, even if a custom name points there.\n        db.execute(\'CREATE TEMP TABLE IF NOT EXISTS _inv(host TEXT, path TEXT, share TEXT, np TEXT)\')\n        db.execute(\'DELETE FROM _inv\')\n        db.execute("INSERT INTO _inv SELECT host, path, share, didban_path(path) FROM inventory "\n                   "WHERE path <> \'\' AND length(didban_path(path)) > 2 AND " + regular_share(\'share\'))\n'

def patch(source):
    if NEW_BLOCK in source and NEW_INVENTORY in source:
        return source
    if source.count(V1_BLOCK) == 1 and source.count(V1_ANCHOR) == 1:
        return source.replace(V1_BLOCK, NEW_BLOCK).replace(V1_ANCHOR, V1_ANCHOR.split('\n')[0] + '\n' + NEW_INVENTORY + V1_ANCHOR.split('\n', 1)[1])
    if source.count(ORIGINAL_BLOCK) == 1 and source.count(ORIGINAL_INVENTORY) == 1:
        return source.replace(ORIGINAL_BLOCK, NEW_BLOCK).replace(ORIGINAL_INVENTORY, NEW_INVENTORY)
    raise ValueError('Unrecognized report implementation. No files changed; provide the current report() function.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'C:\DidbanWeb\Didban'))
    parser.add_argument('--apply', action='store_true', help='Write the verified patch and create a backup.')
    args = parser.parse_args()
    target = args.root / 'didban.py'
    raw = target.read_bytes()
    bom = raw.startswith(b'\xef\xbb\xbf')
    newline = '\r\n' if b'\r\n' in raw else '\n'
    original = raw.decode('utf-8-sig').replace('\r\n', '\n')
    updated = patch(original)
    compile(updated, str(target), 'exec')
    if updated == original:
        print('Already patched. No changes.')
        return
    print('Compatible server source; Python syntax check passed.')
    if not args.apply:
        print('Preflight only. No changes. Repeat with --apply while the dashboard is stopped.')
        return
    output = updated.replace('\n', newline).encode('utf-8-sig' if bom else 'utf-8')
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    backup = target.with_name('didban.py.before-named-share-v2-' + stamp + '.bak')
    shutil.copy2(target, backup)
    if backup.read_bytes() != raw:
        raise RuntimeError('Backup verification failed. No replacement performed.')
    tmp = None
    try:
        # Keep staging on the same volume so replacement is atomic.
        fd, tmp = tempfile.mkstemp(prefix='didban-named-share-v2-', suffix='.tmp', dir=target.parent)
        with os.fdopen(fd, 'wb') as f:
            f.write(output)
            f.flush()
            os.fsync(f.fileno())
        shutil.copymode(target, tmp)
        if target.read_bytes() != raw:
            raise RuntimeError('Server source changed during update. No replacement performed.')
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            Path(tmp).unlink(missing_ok=True)
    print('Backup:', backup)
    print('Updated:', target)
    print('Only named-share report filtering changed. Restart the dashboard using its existing launch method.')
    print('SHA256:', hashlib.sha256(output).hexdigest())


if __name__ == '__main__':
    main()
