import ast,sqlite3,time,runpy,sys,xml.etree.ElementTree as ET
from pathlib import Path
root=Path(sys.argv[1] if len(sys.argv)>1 else '.').resolve()
sys.path.insert(0,str(root))
src=(root/'didban.py').read_text(encoding='utf-8-sig')
tree=ast.parse(src)
names={'report','paging','number_param','normalized_path','can'}
env={'time':time,'SHARES':('share_add','share_edit','share_remove','share_check'),
     'FILES':('deleted','delete_use','write','read','copy','acl','other','upload_hint'),'LABELS':{},'SEARCH_KIND_WORDS':{}}
exec(compile(ast.Module(body=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in names],type_ignores=[]),'test','exec'),env)
db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row;db.create_function('didban_path',1,env['normalized_path'])
db.executescript('''CREATE TABLE events(key TEXT PRIMARY KEY, ts REAL, host TEXT, user TEXT, sid TEXT,ip TEXT,id INT,kind TEXT,score INT,path TEXT,session TEXT,handle TEXT,pid TEXT,detail TEXT,mask INT,xml TEXT);
CREATE TABLE event_receipts(event_key TEXT,received REAL);''')
now=time.time()-100
def add(key,eid,kind,detail,path='',ip='10.1.1.42',session='0x123',user='SGS\\alice',ts=now,host='ws123'):
    db.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(key,ts,host,user,'',ip,eid,kind,0,path,session,'','',detail,1,''))
add('login',4624,'login','Logon Type 3 | WS042',ts=now-20)
add('wrong-login',4624,'login','Logon Type 3 | WRONG',ip='10.1.1.43',ts=now-10)
add('ipc',5140,'share_access',r'\\*\IPC$')
add('share',5140,'share_access',r'\\*\Projects','C:\\Projects')
add('helper',5145,'share_check',r'\\*\IPC$ | AccessMask=0x1',r'\srvsvc')
add('old-share',5140,'share_access',r'\\*\Other','D:\\Other',session='')
add('local',5140,'share_access',r'\\*\IPC$',ip='127.0.0.1')
add('local-v6',5140,'share_access',r'\\*\IPC$',ip='::ffff:127.0.0.1')
add('file',5145,'share_check',r'\\*\Projects | AccessMask=0x1','C:\\Projects\\a.txt')
add('pipe',5145,'share_check',r'\\*\IPC$ | AccessMask=0x1',r'\lsarpc')
add('local-file',4663,'read','local','C:\\Projects\\a.txt')
counts,rec,*_=env['report'](db,{'tab':['network_access'],'size':['50']})
rows=[dict(r) for r in rec]
print([(x['id'],x['detail'],x['source_workstation']) for x in rows])
assert counts['total']==4
assert sum(r['source_workstation']=='WS042' for r in rows)==3
assert sum(r['source_workstation'] is None for r in rows)==1
assert env['can']({'role':'viewer','tabs':'files'},'network_access') is False
assert env['can']({'role':'viewer','tabs':'network_access'},'network_access') is True
e=runpy.run_path(str(root/'extras.py'))
ctx=ET.fromstring('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System/><EventData/></Event>')
data={'SubjectUserName':'alice','SubjectDomainName':'SGS','SubjectUserSid':'s','SubjectLogonId':'0x123','ShareName':r'\\*\IPC$','IpAddress':'::ffff:10.1.1.42'}
found=e['parse'](ctx,'Security','Microsoft-Windows-Security-Auditing',5140,data,now,{},lambda *a:False)
assert found and found['kind']=='share_access' and found['session']=='0x123' and found['ip']=='10.1.1.42'
assert found['detail'].endswith('IPC$')
data['SubjectUserName']='WS$'
assert e['parse'](ctx,'Security','Microsoft-Windows-Security-Auditing',5140,data,now,{},lambda *a:False) is None
print('PASS: IPC parser, remote vs loopback, SMB evidence filter, workstation correlation, permissions.')
