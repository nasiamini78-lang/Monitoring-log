import ast, sqlite3, time, sys
from pathlib import Path
src=Path(sys.argv[1] if len(sys.argv)>1 else 'didban.py').read_text(encoding='utf-8')
tree=ast.parse(src)
names={'report','paging','number_param','normalized_path'}
env={'time':time,'SHARES':('share_add','share_edit','share_remove','share_check'),
     'FILES':('deleted','delete_use','write','read','copy','acl','other','upload_hint'),'LABELS':{},'SEARCH_KIND_WORDS':{}}
exec(compile(ast.Module(body=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in names],type_ignores=[]),'test','exec'),env)
db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row;db.create_function('didban_path',1,env['normalized_path'])
db.executescript('''CREATE TABLE events(key TEXT PRIMARY KEY, ts REAL, host TEXT, user TEXT, sid TEXT,ip TEXT,id INT,kind TEXT,score INT,path TEXT,session TEXT,handle TEXT,pid TEXT,detail TEXT,mask INT,xml TEXT);
CREATE TABLE event_receipts(event_key TEXT,received REAL);
CREATE TABLE inventory(host TEXT,path TEXT,share TEXT,ts REAL,acl TEXT);''')
now=time.time()-100
def add(key,path,kind='read',detail='',session='s1',user='alice',eid=4663,ts=now):
    db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(key,ts,'host',user,'','',eid,kind,0,path,session,'','',detail,1,''))
def share(key,path,name,**kw):
    add(key,path,'share_check','\\\\*\\'+name+' | AccessMask=0x1',eid=5145,**kw)
# Windows administrative inventory must not imply network evidence.
db.execute('INSERT INTO inventory VALUES(?,?,?,?,?)',('host','C:\\','C$',now,'[]'))
db.execute('INSERT INTO inventory VALUES(?,?,?,?,?)',('host','C:\\Projects','Projects',now,'[]'))
db.execute('INSERT INTO inventory VALUES(?,?,?,?,?)',('host','C:\\','CustomRoot',now,'[]'))
add('local-root','C:\\Users')
add('other-prefix','C:\\Projects2\\local.txt')
add('local-in-share','C:\\Projects\\local.txt')
share('smb-c','C:\\Projects\\shared.txt','Projects')
add('smb-file','C:\\Projects\\shared.txt')
add('wrong-session','C:\\Projects\\shared.txt',session='other')
add('wrong-user','C:\\Projects\\shared.txt',user='bob')
add('wrong-time','C:\\Projects\\shared.txt',ts=now-120)
share('admin-check','C:\\Users\\a.txt','C$')
add('admin-file','C:\\Users\\a.txt')
share('hidden-custom','C:\\Finance\\a.txt','Finance$')
share('d-drive','D:\\Share\\data.txt','ShareD')
add('delete','C:\\Projects\\shared.txt','deleted',eid=4660)
add('copy','C:\\local\\shared.txt','copy',detail='C:\\Projects\\shared.txt')
def report(drive):
    counts, records, *_=env['report'](db,{'tab':['shares'],'drive':[drive],'size':['250']})
    rows=[dict(x) for x in records]
    return counts['total'],rows
# Use path and kind to validate result (report does not select key).
n,rows=report('all')
print(n,[(r['kind'],r['path'],r['share'],r['user']) for r in rows])
assert n==12, (n,rows)
assert sum('C$' in r['share'] for r in rows)==2
assert all(r['path']=='C:\\Users\\a.txt' for r in rows if 'C$' in r['share'])
assert not any(r['path']=='C:\\Users' for r in rows)
assert any('Finance$' in r['share'] for r in rows)
assert any(r['path']=='C:\\Projects\\local.txt' and r['share']=='Projects' for r in rows)
assert not any('Projects2' in r['path'] for r in rows)
assert n==report('c')[0]+report('not-c')[0]
assert report('c')[0]==11 and report('not-c')[0]==1
assert {r['kind'] for r in rows}=={'share_check','deleted','read','copy'}
assert sum(r['kind']=='read' for r in rows)==6
# Pagination and counts are computed after filtering.
c,rr,*_=env['report'](db,{'tab':['shares'],'drive':['c'],'size':['10'],'page':['2']})
assert c['total']==11 and len(list(rr))==1
print('PASS: local named share activity, admin/root exclusions, path boundaries, genuine SMB, drive filter and pagination.')
