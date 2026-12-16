#!/usr/bin/env python
"""Didban: copy ALL data from a SQLite backup into the PostgreSQL database 'didban'.

  --dry     read the SQLite file only: check/convert every row, touch nothing (no PostgreSQL, no password)
  (default) real load in ONE transaction. Commit only if every check passes, otherwise nothing is kept.
  --wipe    empty the PostgreSQL tables first (needed to re-run a rehearsal)
  --src     SQLite file to read (default: the verified backup on E:). The live database is never opened.

Examples (PowerShell, one line):
  python migrate_sqlite_to_pg.py --dry
  python migrate_sqlite_to_pg.py
"""
import argparse, getpass, random, sqlite3, sys, time

DEFAULT_SRC = 'E:/Didban/Backups/didban-before-postgres.sqlite3'

# table -> (columns and PostgreSQL types, primary-key columns); order = foreign-key safe load order
T, F, I4, I8 = 'text', 'float8', 'int4', 'int8'
SCHEMA = {
 'accounts':         ({'name': 'citext', 'role': T, 'salt': T, 'digest': T, 'tabs': T}, ['name']),
 'devices':          ({'name': 'citext', 'owner': T, 'department': T, 'created': F}, ['name']),
 'sender_access':    ({'name': 'citext', 'enrollment': T, 'expires': F, 'secret': T, 'last': F}, ['name']),
 'sender_status':    ({'name': 'citext', 'log_received': F, 'log_occurred': F, 'queue_at': F, 'queue_json': T}, ['name']),
 'sessions':         ({'token': T, 'name': 'citext', 'expires': F}, ['token']),
 'audit_log':        ({'id': I8, 'ts': F, 'actor': T, 'ip': T, 'action': T, 'detail': T}, ['id']),
 'cases':            ({'id': I8, 'key': T, 'ts': F, 'host': T, 'user': T, 'kind': T, 'score': I4, 'title': T,
                       'status': T, 'assignee': T, 'note': T, 'updated': F, 'closed': F}, ['id']),
 'case_assignments': ({'case_id': I8, 'name': 'citext'}, ['case_id', 'name']),
 'custom_rules':     ({'id': I8, 'name': T, 'target': T, 'pattern': T, 'kinds': T, 'score': I4, 'enabled': I4,
                       'hits': I8, 'created': F}, ['id']),
 'rules':            ({'id': T, 'enabled': I4}, ['id']),
 'settings':         ({'name': T, 'value': T}, ['name']),
 'state':            ({'channel': T, 'bookmark': T, 'checked': F, 'error': T, 'gap': T}, ['channel']),
 'integrity':        ({'day': T, 'total': I8, 'digest': T, 'prev': T, 'created': F}, ['day']),
 'daily_stats':      ({'day': T, 'host': T, 'kind': T, 'n': I8, 'alerts': I8, 'high': I8}, ['day', 'host', 'kind']),
 'rollup_days':      ({'day': T}, ['day']),
 'seen_ids':         ({'day': T, 'channel': T, 'id': I4, 'n': I8, 'last': F}, ['day', 'channel', 'id']),
 'logon_cache':      ({'host': T, 'session': T, 'ip': T, 'ws': T, 'ts': F}, ['host', 'session']),
 'inventory':        ({'host': T, 'share': T, 'path': T, 'ts': F, 'acl': T}, ['host', 'share']),
 'inventory_scans':  ({'host': 'citext', 'ts': F, 'names': T}, ['host']),
 'file_permissions': ({'host': 'citext', 'share': 'citext', 'path': 'citext', 'ts': F, 'acl': T}, ['host', 'share', 'path']),
 'archive_queue':    ({'key': T, 'received': F, 'channel': T, 'xml': T, 'batch': T}, ['key']),
 'events':           ({'key': T, 'ts': F, 'host': T, 'user': T, 'sid': T, 'ip': T, 'id': I4, 'kind': T, 'score': I4,
                       'path': T, 'session': T, 'handle': T, 'pid': T, 'detail': T, 'mask': I8, 'xml': T}, ['key', 'ts']),
 'event_receipts':   ({'event_key': T, 'received': F}, ['event_key']),
}
ORDER = list(SCHEMA)
FK_CHECKS = [  # (child table, child col, parent table, parent col)
    ('sender_access', 'name', 'devices', 'name'), ('sender_status', 'name', 'sender_access', 'name'),
    ('sessions', 'name', 'accounts', 'name'), ('case_assignments', 'case_id', 'cases', 'id')]
IDENTITY = ['audit_log', 'cases', 'custom_rules']
BIG = 200000      # tables bigger than this are verified by sampling instead of full comparison


def q(name):
    return '"' + name + '"'


class Converter:
    def __init__(self):
        self.nul = 0
        self.badutf8 = 0

    def text_factory(self, raw):                      # used by sqlite3 for every TEXT value
        try:
            s = raw.decode('utf-8')
        except UnicodeDecodeError:
            self.badutf8 += 1
            s = raw.decode('utf-8', 'replace')
        if '\x00' in s:
            self.nul += 1
            s = s.replace('\x00', '')
        return s

    def make(self, udt):
        if udt in ('text', 'citext'):
            def conv(v):
                if v is None or isinstance(v, str):
                    return v
                if isinstance(v, (bytes, bytearray)):
                    return self.text_factory(bytes(v))
                return str(v)
        elif udt == 'float8':
            def conv(v):
                return None if v is None else float(v)
        else:
            def conv(v):
                if v is None:
                    return None
                if isinstance(v, float):
                    if v != int(v):
                        raise ValueError('non-integer value %r in an integer column' % v)
                return int(v)
        return conv


def out(msg=''):
    print(msg, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--src', default=DEFAULT_SRC)
    ap.add_argument('--dry', action='store_true')
    ap.add_argument('--wipe', action='store_true')
    a = ap.parse_args()
    started = time.time()

    lite = sqlite3.connect('file:' + a.src + '?mode=ro', uri=True)
    cv = Converter()
    lite.text_factory = cv.text_factory
    tables = {r[0] for r in lite.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    if tables != set(ORDER):
        out('STOP: tables differ. Only in SQLite: %s ; only expected: %s' % (sorted(tables - set(ORDER)), sorted(set(ORDER) - tables)))
        return 2
    counts = {}
    for t in ORDER:
        counts[t] = lite.execute('SELECT count(*) FROM %s' % q(t)).fetchone()[0]
    out('SQLite source: %s' % a.src)
    out('Rows per table: ' + ', '.join('%s=%d' % (t, counts[t]) for t in ORDER if counts[t]))

    problems = []
    for t in ORDER:                                       # primary-key NULLs
        for col in SCHEMA[t][1]:
            n = lite.execute('SELECT count(*) FROM %s WHERE %s IS NULL' % (q(t), q(col))).fetchone()[0]
            if n:
                problems.append('%s.%s has %d NULL values but is part of the primary key' % (t, col, n))
    for child, ccol, parent, pcol in FK_CHECKS:           # orphan rows
        n = lite.execute('SELECT count(*) FROM %s WHERE %s IS NOT NULL AND %s NOT IN (SELECT %s FROM %s)'
                         % (q(child), q(ccol), q(ccol), q(pcol), q(parent))).fetchone()[0]
        if n:
            problems.append('%s.%s: %d rows point to a missing %s.%s' % (child, ccol, n, parent, pcol))
    if problems:
        out('\nPROBLEMS FOUND IN THE DATA (nothing was loaded):')
        for p in problems:
            out('  - ' + p)
        return 3

    convs = {t: [cv.make(SCHEMA[t][0][c]) for c in SCHEMA[t][0]] for t in ORDER}
    cols = {t: list(SCHEMA[t][0]) for t in ORDER}
    for t in ORDER:                                       # SQLite columns must match what we expect
        have = [r[1] for r in lite.execute('PRAGMA table_info(%s)' % q(t))]
        if set(have) != set(cols[t]):
            out('STOP: columns of %s differ: SQLite=%s expected=%s' % (t, have, cols[t]))
            return 2

    def rows_of(t, where=''):
        return lite.execute('SELECT %s FROM %s %s' % (', '.join(q(c) for c in cols[t]), q(t), where))

    def convert(t, row):
        return [f(v) for f, v in zip(convs[t], row)]

    if a.dry:
        out('\nDRY RUN: converting every row (nothing is written)...')
        for t in ORDER:
            n = 0
            cur = rows_of(t)
            while True:
                chunk = cur.fetchmany(5000)
                if not chunk:
                    break
                for r in chunk:
                    try:
                        convert(t, r)
                    except Exception as exc:
                        out('STOP: table %s, bad value: %s\n  row: %s' % (t, exc, repr(r)[:300]))
                        return 3
                n += len(chunk)
                if n % 200000 < 5000 and counts[t] > BIG:
                    out('  %s: %d / %d' % (t, n, counts[t]))
            out('  OK %-18s %10d rows' % (t, n))
        ev = lite.execute('SELECT min(ts), max(ts) FROM events').fetchone()
        out('\nevents ts range: %s -> %s' % ev)
        out('NUL characters removed: %d strings; invalid UTF-8 repaired: %d strings' % (cv.nul, cv.badutf8))
        out('DRY RUN FINISHED OK in %.0f s. The data can be loaded.' % (time.time() - started))
        return 0

    import psycopg
    pw = getpass.getpass('Password for didban_app: ')
    pg = psycopg.connect(host='127.0.0.1', port=5432, dbname='didban', user='didban_app', password=pw)
    cur = pg.cursor()
    cur.execute('SET synchronous_commit = off')
    for t in ORDER:                                       # target structure must match
        cur.execute("SELECT column_name, udt_name FROM information_schema.columns WHERE table_schema='public' AND table_name=%s", (t,))
        got = dict(cur.fetchall())
        want = {c: ('float8' if ty == 'float8' else ty) for c, ty in SCHEMA[t][0].items()}
        if got != want:
            out('STOP: PostgreSQL table %s differs from the plan: %s vs %s' % (t, got, want))
            pg.rollback()
            return 2
    nonempty = []
    for t in ORDER:
        cur.execute('SELECT EXISTS (SELECT 1 FROM public.%s)' % q(t))
        if cur.fetchone()[0]:
            nonempty.append(t)
    if nonempty and not a.wipe:
        out('STOP: PostgreSQL tables already contain data: %s. Use --wipe to empty them first.' % nonempty)
        pg.rollback()
        return 2
    if a.wipe:
        cur.execute('TRUNCATE TABLE %s RESTART IDENTITY CASCADE' % ', '.join('public.' + q(t) for t in ORDER))
        out('Target tables emptied.')

    lo, hi = lite.execute('SELECT min(ts), max(ts) FROM events').fetchone()
    if lo is not None:
        days = int((hi - lo) // 86400) + 9
        cur.execute('SELECT didban_ensure_event_partitions(%s, %s)', (float(lo), days))
        out('Event partitions ready (%d new).' % cur.fetchone()[0])

    for t in ORDER:
        t0 = time.time()
        collist = ', '.join(q(c) for c in cols[t])
        n = 0
        cr = rows_of(t)
        try:
            with cur.copy('COPY public.%s (%s) FROM STDIN' % (q(t), collist)) as cp:
                while True:
                    chunk = cr.fetchmany(5000)
                    if not chunk:
                        break
                    for r in chunk:
                        try:
                            vals = convert(t, r)
                        except Exception as exc:
                            raise RuntimeError('bad value: %s | row: %s' % (exc, repr(r)[:300]))
                        cp.write_row(vals)
                    n += len(chunk)
                    if counts[t] > BIG and n % 100000 < 5000:
                        out('  %s: %d / %d (%.0f s)' % (t, n, counts[t], time.time() - t0))
        except Exception as exc:
            out('STOP while loading table %s: %s' % (t, exc))
            out('Nothing was kept (rolled back). Send me this message.')
            pg.rollback()
            return 3
        out('  loaded %-18s %10d rows  (%.0f s)' % (t, n, time.time() - t0))

    for t in IDENTITY:                                    # keep numbering after the highest id (and SQLite's own counter)
        seq = lite.execute('SELECT seq FROM sqlite_sequence WHERE name=?', (t,)).fetchone()
        mx = lite.execute('SELECT max(id) FROM %s' % q(t)).fetchone()[0] or 0
        nxt = max(seq[0] if seq else 0, mx) + 1
        cur.execute("SELECT setval(pg_get_serial_sequence(%s, 'id'), %s, false)", ('public.' + t, nxt))

    out('\nVERIFYING (row counts, full comparison of small tables, random sample of events)...')
    bad = []
    for t in ORDER:
        cur.execute('SELECT count(*) FROM public.%s' % q(t))
        got = cur.fetchone()[0]
        if got != counts[t]:
            bad.append('%s: SQLite %d rows, PostgreSQL %d rows' % (t, counts[t], got))
    collist = {t: ', '.join(q(c) for c in cols[t]) for t in ORDER}
    for t in ORDER:
        if counts[t] == 0 or counts[t] > BIG:
            continue
        mine = sorted((tuple(convert(t, r)) for r in rows_of(t)), key=repr)
        cur.execute('SELECT %s FROM public.%s' % (collist[t], q(t)))
        theirs = sorted((tuple(r) for r in cur.fetchall()), key=repr)
        if mine != theirs:
            diff = [(x, y) for x, y in zip(mine, theirs) if x != y][:2]
            bad.append('%s: content differs, e.g. %s' % (t, repr(diff)[:300]))
    for t in ORDER:
        if counts[t] <= BIG:
            continue
        ids = [r[0] for r in lite.execute('SELECT rowid FROM %s' % q(t))]
        pick = random.sample(ids, min(2000, len(ids)))
        for rid in pick:
            row = lite.execute('SELECT %s FROM %s WHERE rowid=?' % (collist[t], q(t)), (rid,)).fetchone()
            want = tuple(convert(t, row))
            kcols = SCHEMA[t][1]
            cur.execute('SELECT %s FROM public.%s WHERE %s' % (collist[t], q(t), ' AND '.join('%s = %%s' % q(c) for c in kcols)),
                        [want[cols[t].index(c)] for c in kcols])
            got = cur.fetchone()
            if got is None or tuple(got) != want:
                bad.append('%s: sampled row differs or is missing: key=%s' % (t, [want[cols[t].index(c)] for c in kcols]))
                break
        a1 = lite.execute('SELECT kind, count(*) FROM events GROUP BY kind').fetchall()
        cur.execute('SELECT kind, count(*) FROM public.events GROUP BY kind')
        if sorted(a1, key=repr) != sorted(cur.fetchall(), key=repr):
            bad.append('events: per-kind counts differ')
        s1 = lite.execute('SELECT min(ts), max(ts), sum(score) FROM events').fetchone()
        cur.execute('SELECT min(ts), max(ts), sum(score) FROM public.events')
        if tuple(s1) != tuple(cur.fetchone()):
            bad.append('events: min/max ts or score sum differ')
        break
    if bad:
        out('\nVERIFICATION FAILED - rolling back, PostgreSQL stays empty:')
        for b in bad:
            out('  - ' + b)
        pg.rollback()
        return 4
    pg.commit()
    out('All checks passed. COMMITTED.')
    pg.autocommit = True
    cur.execute('ANALYZE')
    out('NUL characters removed: %d strings; invalid UTF-8 repaired: %d strings' % (cv.nul, cv.badutf8))
    out('DONE in %.0f s.' % (time.time() - started))
    return 0


if __name__ == '__main__':
    sys.exit(main())
