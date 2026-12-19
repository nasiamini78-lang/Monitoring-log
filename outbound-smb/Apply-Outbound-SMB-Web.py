"""Install Didban network-access web tab, preserving unrelated server code."""
import argparse
import datetime
import hashlib
import os
from pathlib import Path
import shutil
import tempfile

PATCHES = {'didban.py': [["LIVE_TABS = ('overview', 'files', 'shares', 'alerts',", "LIVE_TABS = ('overview', 'files', 'shares', 'network_access', 'alerts',"], ['if window and kind in DEDUPED and db.execute(', 'if window and kind in DEDUPED and event_id != 5140 and db.execute('], ["(key, ts, host, user, found['sid'], found['ip'], event_id, kind, score, path, '', '', '',", "(key, ts, host, user, found['sid'], found['ip'], event_id, kind, score, path, found.get('session', ''), '', '',"], ["    elif tab == 'files':\n        where.append('kind IN (' + ','.join('?' for _ in FILES) + ')')\n", '    elif tab == \'network_access\':\n        # Network access evidence is separate from the shared-file activity report.\n        # 5140 is an SMB access event; IPC$/srvsvc 5145 is possible share enumeration.\n        where.append("(id=5140 OR (id=5145 AND "\n                     "instr(lower(detail),char(92)||char(92)||\'*\'||char(92)||\'ipc$ | accessmask=\')=1 AND "\n                     "replace(lower(path),char(92),\'\') IN (\'\',\'srvsvc\',\'pipesrvsvc\')))") \n        where.append("coalesce(replace(lower(ip),\'::ffff:\',\'\'),\'\') NOT IN (\'\',\'-\',\'::1\',\'127.0.0.1\',\'0.0.0.0\',\'::\')")\n        # Source workstation is optional evidence from a matching network logon.\n        # Never substitute destination host or guess from a DNS lookup.\n        share_columns = (", CASE WHEN session NOT IN (\'\',\'-\',\'0x0\') THEN "\n                         "(SELECT substr(peer.detail,16) FROM events peer "\n                         "WHERE peer.host=events.host AND peer.user=events.user AND peer.session=events.session "\n                         "AND peer.id=4624 AND peer.ts BETWEEN events.ts-86400 AND events.ts "\n                         "AND replace(lower(peer.ip),\'::ffff:\',\'\')=replace(lower(events.ip),\'::ffff:\',\'\') "\n                         "AND instr(peer.detail,\'Logon Type 3 | \')=1 "\n                         "AND substr(peer.detail,16) NOT IN (\'\',\'-\') "\n                         "ORDER BY peer.ts DESC, peer.key DESC LIMIT 1) END AS source_workstation")\n    elif tab == \'files\':\n        where.append(\'kind IN (\' + \',\'.join(\'?\' for _ in FILES) + \')\')\n'], ["                    if params.get('tab') == ['shares']:\n                        columns += ('Share', 'Access mask')\n                    writer.writerow", "                    if params.get('tab') == ['shares']:\n                        columns += ('Share', 'Access mask')\n                    if params.get('tab') == ['network_access']:\n                        columns += ('Source workstation (reported)',)\n                    writer.writerow"]], 'extras.py': [["        if event_id == 5140:\n            share = data.get('ShareName', '')\n            if machine or not who or share.upper().startswith(('\\\\\\\\*\\\\IPC$', '\\\\\\\\*\\\\PRINT$')):\n                return None\n            admin = share.upper().endswith(('\\\\ADMIN$', '\\\\C$', '\\\\D$'))\n            return _result('share_access', 40 if admin else 0, who, ip=_address(data.get('IpAddress')),\n                           path=data.get('ShareLocalPath', ''), detail=share + (' | اشتراک مدیریتی' if admin else ''))\n", "        if event_id == 5140:\n            share = data.get('ShareName', '')\n            if machine or not who or share.upper().startswith('\\\\\\\\*\\\\PRINT$'):\n                return None\n            admin = share.upper().endswith(('\\\\ADMIN$', '\\\\C$', '\\\\D$'))\n            result = _result('share_access', 40 if admin else 0, who, sid=data.get('SubjectUserSid', ''), ip=_address(data.get('IpAddress')),\n                           path=data.get('ShareLocalPath', ''), detail=share + (' | اشتراک مدیریتی' if admin else ''))\n            result['session'] = data.get('SubjectLogonId', '')\n            return result\n"]], 'accounts.py': [["'files', 'shares', 'folders',", "'files', 'shares', 'network_access', 'folders',"]], 'index.html': [['<button data-tab="shares">پوشه\u200cهای اشتراکی</button>', '<button data-tab="shares">پوشه\u200cهای اشتراکی</button>\n      <button data-tab="network_access">دسترسی به کامپیوترهای شبکه</button>']], 'app.js': [["const LIVE_TABS = new Set(['overview', 'files', 'shares', 'alerts',", "const LIVE_TABS = new Set(['overview', 'files', 'shares', 'network_access', 'alerts',"], ["const PAGED = new Set(['overview', 'alerts', 'files', 'shares', 'auth',", "const PAGED = new Set(['overview', 'alerts', 'files', 'shares', 'network_access', 'auth',"], ["tabs: ['files', 'shares', 'folders', 'permissions', 'trace']", "tabs: ['files', 'shares', 'network_access', 'folders', 'permissions', 'trace']"], ["shares: '📂', folders:", "shares: '📂', network_access: '🖧', folders:"], ["['overview', 'management', 'alerts', 'files', 'shares', 'auth', 'usb', 'trace', 'endpoint', 'identity', 'events'].includes(tab)", "['overview', 'management', 'alerts', 'files', 'shares', 'network_access', 'auth', 'usb', 'trace', 'endpoint', 'identity', 'events'].includes(tab)"], ["  if (tab === 'shares') {\n    content.append(fileDriveToggle(), shareActivity", "  if (tab === 'network_access') {\n    content.append(serverPanel(data, table('دسترسی به کامپیوترهای شبکه',\n      ['زمان رخداد ویندوز', 'زمان دریافت دیدبان', 'کاربر', 'کامپیوتر مبدأ (گزارش\u200cشده)', 'آدرس مبدأ', 'سیستم', 'مسیر / شواهد', 'رخداد', 'شناسه'],\n      data.rows.map(row => {\n        const name = String(row.detail || '').split(' | ')[0].replace(/^\\\\\\\\\\*\\\\/, '');\n        const root = '\\\\\\\\' + row.host;\n        const target = name.toUpperCase() === 'IPC$' ? root : root + (name ? '\\\\' + name : '');\n        const action = row.id === 5140 ? (name.toUpperCase() === 'IPC$'\n          ? 'دسترسی SMB به میزبان (IPC$)' : 'دسترسی به اشتراک شبکه')\n          : 'بررسی IPC$ / سرویس اشتراک (احتمال مرور شبکه)';\n        return [eventTime(row.ts, date), row.received == null ? '—' : date(row.received),\n          drill('user', row.user), row.source_workstation || '—', row.ip, drill('host', row.host),\n          target + (name.toUpperCase() === 'IPC$' ? ' | IPC$' : ''),\n          element('span', action, 'pill'), String(row.id)];\n      }), { server: true })),\n      element('p', 'این گزارش شواهد SMB در میزبان مقصد است، نه ثبت دقیق هر بار تایپ مسیر یا کلیک Explorer. نشست قبلی، سرویس و عملیات خودکار نیز ممکن است رخداد ایجاد کنند. نام سیستم مبدأ فقط در صورت وجود شواهد ورود شبکه نمایش داده می\u200cشود.', 'note'));\n    return;\n  }\n  if (tab === 'shares') {\n    content.append(fileDriveToggle(), shareActivity"]]}
OUTBOUND = {'extras.py': [('import re\n', 'import re\nimport ipaddress\n'), ("    'share_access': 'دسترسی به اشتراک شبکه',", "    'smb_outbound': 'اجازه ارتباط خروجی TCP/445',\n    'share_access': 'دسترسی به اشتراک شبکه',"), ('        if event_id == 5156:\n            return None', "        if event_id == 5156:\n            # WFP allows a TCP connection attempt; it does not prove a successful SMB session.\n            if (data.get('Direction') != '%%14593' or data.get('Protocol') != '6'\n                    or data.get('DestPort') != '445'):\n                return None\n            try:\n                source, destination = (ipaddress.ip_address(data.get(key, ''))\n                                       for key in ('SourceAddress', 'DestAddress'))\n                source = getattr(source, 'ipv4_mapped', None) or source\n                destination = getattr(destination, 'ipv4_mapped', None) or destination\n            except ValueError:\n                return None\n            if (source == destination or any(addr.is_loopback or addr.is_unspecified or addr.is_multicast\n                                             for addr in (source, destination))):\n                return None\n            app = data.get('Application', '')\n            return _result('smb_outbound', 0, ip=str(source), path=str(destination),\n                           detail='TCP/445 | ' + app[:300])")], 'didban.py': [('        where.append("(id=5140 OR (id=5145 AND "', '        where.append("((id=5156 AND kind=\'smb_outbound\') OR id=5140 OR (id=5145 AND "'), ('        share_columns = (", CASE WHEN session NOT IN (\'\',\'-\',\'0x0\') THEN "', '        share_columns = (", CASE WHEN id=5156 AND kind=\'smb_outbound\' THEN host "\n                         "WHEN session NOT IN (\'\',\'-\',\'0x0\') THEN "')], 'app.js': [("'آدرس مبدأ', 'سیستم', 'مسیر / شواهد', 'رخداد', 'شناسه'", "'آدرس مبدأ', 'مقصد (نام یا IP)', 'مسیر / شواهد', 'رخداد', 'شناسه'"), ("      data.rows.map(row => {\n        const name = String(row.detail || '').split(' | ')[0].replace", "      data.rows.map(row => {\n        if (row.id === 5156 && row.kind === 'smb_outbound') {\n          return [eventTime(row.ts, date), row.received == null ? '—' : date(row.received),\n            '—', drill('host', row.host), row.ip, row.path,\n            row.detail, element('span', 'اجازه ارتباط خروجی TCP/445 (احتمال SMB)', 'pill'), String(row.id)];\n        }\n        const name = String(row.detail || '').split(' | ')[0].replace"), ('این گزارش شواهد SMB در میزبان مقصد است، نه ثبت دقیق هر بار تایپ مسیر یا کلیک Explorer. نشست قبلی، سرویس و عملیات خودکار نیز ممکن است رخداد ایجاد کنند. نام سیستم مبدأ فقط در صورت وجود شواهد ورود شبکه نمایش داده می\u200cشود.', '۵۱۴۰ و ۵۱۴۵ شواهد سمت مقصد هستند. ۵۱۵۶ اجازه اتصال خروجی TCP/445 در مبدأ را نشان می\u200cدهد؛ ورود موفق، کاربر انسانی، نام مقصد یا باز کردن فایل را اثبات نمی\u200cکند. نشست قبلی و عملیات خودکار نیز ممکن است باعث تفاوت در رخدادها شوند.')]}

def patch_file(name, source):
    changed = False
    extra = OUTBOUND.get(name, [])
    # For files already upgraded, avoid reapplying earlier overlapping substitutions.
    if extra and all(source.count(new) == 1 for old,new in extra):
        if name.endswith('.py'):
            compile(source,name,'exec')
        return source,False
    for old,new in [*PATCHES[name], *extra]:
        if source.count(new) == 1:
            continue
        if source.count(old) != 1 or new in source:
            raise ValueError(f'{name}: unrecognized source near {old[:90]!r}; no files changed.')
        source = source.replace(old,new,1)
        changed = True
    if name.endswith('.py'):
        compile(source,name,'exec')
    return source,changed


def stage_bytes(target, output):
    fd, filename = tempfile.mkstemp(prefix='didban-network-',suffix='.tmp',dir=target.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(output)
            f.flush()
            os.fsync(f.fileno())
        shutil.copymode(target, filename)
        return Path(filename)
    except BaseException:
        Path(filename).unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path(r'C:\DidbanWeb\Didban'))
    parser.add_argument('--apply',action='store_true',help='Install while the dashboard is stopped.')
    args=parser.parse_args()
    outputs={}
    originals={}
    for name in PATCHES:
        target=args.root/name
        raw=target.read_bytes()
        bom=raw.startswith(b'\xef\xbb\xbf')
        newline='\r\n' if b'\r\n' in raw else '\n'
        src=raw.decode('utf-8-sig').replace('\r\n','\n')
        updated,changed=patch_file(name,src)
        originals[name]=raw
        if changed:
            outputs[name]=updated.replace('\n',newline).encode('utf-8-sig' if bom else 'utf-8')
    if not outputs:
        print('Outbound SMB report already installed. No files changed.')
        return
    print('Compatible files:',', '.join(outputs))
    print('Python syntax check passed. Existing unrelated changes preserved.')
    if not args.apply:
        print('Preflight only. No changes. Stop the dashboard before applying.')
        return
    stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    backup=args.root/('Before-Outbound-SMB-'+stamp)
    backup.mkdir()
    for name in outputs:
        shutil.copy2(args.root/name,backup/name)
        if (backup/name).read_bytes()!=originals[name]:
            raise RuntimeError(f'{name}: backup verification failed.')
    staged={}
    replaced=[]
    try:
        for name,output in outputs.items():
            staged[name]=stage_bytes(args.root/name,output)
        if any((args.root/name).read_bytes()!=raw for name,raw in originals.items()):
            raise RuntimeError('Source changed during update; no files replaced.')
        for name,file in staged.items():
            os.replace(file,args.root/name)
            replaced.append(name)
            print('Updated:',name,hashlib.sha256(outputs[name]).hexdigest())
    except BaseException:
        for name in reversed(replaced):
            if (args.root/name).read_bytes()==outputs[name]:
                temp=stage_bytes(args.root/name,(backup/name).read_bytes())
                os.replace(temp,args.root/name)
            else:
                print('WARNING: concurrent change detected, restore manually:',backup/name)
        raise
    finally:
        for file in staged.values():
            file.unlink(missing_ok=True)
    print('Backup:',backup)
    print('No database, audit policy, settings, or client cursor changes.')
    print('Restart the dashboard using its existing launch method, then refresh the browser.')


if __name__=='__main__':
    main()
