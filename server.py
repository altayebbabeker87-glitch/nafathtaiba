import os,json,sqlite3,secrets,hmac,hashlib,time,re
from pathlib import Path
from fastapi import FastAPI,Request,HTTPException
from fastapi.responses import FileResponse,HTMLResponse,RedirectResponse,JSONResponse
from urllib.parse import parse_qs
ROOT=Path(__file__).resolve().parent
catalog=json.loads((ROOT/'catalog.json').read_text())
password=os.environ.get('ADMIN_PASSWORD',''); secret=os.environ.get('SESSION_SECRET',''); secure=os.environ.get('COOKIE_SECURE','1')!='0'
if len(password)<12 or len(secret)<32: raise RuntimeError('Set ADMIN_PASSWORD (12+ chars) and SESSION_SECRET (32+ chars).')
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
DB=os.environ.get('DATABASE_PATH',str(ROOT/'office.sqlite3'))
def connect(): return sqlite3.connect(DB,timeout=10)
with connect() as c:
 c.execute('create table if not exists state (id integer primary key, rev integer, data text)')
 initial={'services':[dict(id=f'{i}-{j}',p=i,ar=s[0],en=p['se'][j][0],da=s[1],de=p['se'][j][1],price='',active=True) for i,p in enumerate(catalog) for j,s in enumerate(p['s'])],'orders':[],'clients':[]}
 c.execute('insert or ignore into state values(1,0,?)',(json.dumps(initial,ensure_ascii=False),))
def read(c):
 rev,d=c.execute('select rev,data from state where id=1').fetchone();return rev,json.loads(d)
def write(c,rev,d): c.execute('update state set rev=?,data=? where id=1',(rev+1,json.dumps(d,ensure_ascii=False)))
def sig(v):return hmac.new(secret.encode(),v.encode(),hashlib.sha256).hexdigest()
def authorized(r):
 try:
  v,s=r.cookies.get('office_session','').split('.');return int(v)>time.time() and hmac.compare_digest(s,sig(v))
 except: return False
def guard(r):
 if not authorized(r):raise HTTPException(401)
def same(r):
 origin=r.headers.get('origin'); host=r.headers.get('host');
 if origin and origin not in ('https://'+host,'http://'+host):raise HTTPException(403)
async def payload(r):
 same(r);raw=await r.body()
 if len(raw)>2_000_000:raise HTTPException(413)
 try:return json.loads(raw)
 except:raise HTTPException(400)
@app.middleware('http')
async def headers(r,call):
 response=await call(r);response.headers['X-Content-Type-Options']='nosniff';response.headers['X-Frame-Options']='DENY';response.headers['Referrer-Policy']='same-origin';response.headers['Cache-Control']='no-store';return response
@app.get('/')
@app.get('/index.html')
def index():return FileResponse(ROOT/'public/index.html')
@app.get('/admin.html')
def admin(r:Request):return FileResponse(ROOT/'public/admin.html') if authorized(r) else RedirectResponse('/login')
@app.get('/login')
def login():return HTMLResponse('''<!doctype html><html dir="rtl" lang="ar"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>نفاذ طيبة | الإدارة</title><style>body{background:#074b3c;font:18px Arial;color:#e5c57b;display:grid;place-items:center;min-height:90vh}form{background:white;color:#074b3c;padding:32px;border-radius:18px;max-width:80vw}input,button{display:block;margin:15px 0;padding:12px;font:inherit;max-width:90%}button{background:#074b3c;color:white;border:0;border-radius:8px}</style><form method="post"><img src="/icon-192.png" width="90"><h2>دخول صاحب المكتب</h2><label>كلمة المرور / Password<input type="password" name="password" required autocomplete="current-password"></label><button>دخول / Login</button><a href="/">الموقع العام</a></form></html>''')
attempts={}
@app.post('/login')
async def do_login(r:Request):
 same(r); ip=r.client.host; now=time.time(); recent=[x for x in attempts.get(ip,[]) if now-x<300];attempts[ip]=recent
 if len(recent)>=8:raise HTTPException(429)
 raw=await r.body(); v=parse_qs(raw.decode(errors='replace')).get('password',[''])[0]
 if not hmac.compare_digest(v.encode(),password.encode()):recent.append(now);return HTMLResponse('كلمة المرور غير صحيحة / Incorrect password. <a href="/login">Retry</a>',401)
 attempts.pop(ip,None); exp=str(int(now+3600*8));res=RedirectResponse('/admin.html',303);res.set_cookie('office_session',exp+'.'+sig(exp),httponly=True,secure=secure,samesite='strict',max_age=28800);return res
@app.get('/logout')
def logout():
 res=RedirectResponse('/login');res.delete_cookie('office_session');return res
@app.get('/api/catalog')
def public_catalog():
 with connect() as c:_,d=read(c)
 result=[]
 for i,p in enumerate(catalog):
  ss=[s for s in d['services'] if s['p']==i and s['active']]; result.append(dict(p,s=[[s['ar'],s['da']] for s in ss],se=[[s['en'],s['de']] for s in ss],ids=[s['id'] for s in ss],fees=[s['price'] for s in ss]))
 return result
@app.get('/api/admin/state')
def state(r:Request):
 guard(r)
 with connect() as c:rev,d=read(c)
 return {'rev':rev,'db':d}
@app.post('/api/admin/state')
async def save(r:Request):
 guard(r); x=await payload(r)
 try:
  d=x['db']; assert all(isinstance(d[k],list) for k in ('services','orders','clients'));assert len(d['services'])<5000
  for s in d['services']:
   assert type(s['p']) is int and 0<=s['p']<len(catalog) and type(s['active']) is bool and all(isinstance(s[k],str) and len(s[k])<=2000 for k in ('id','ar','en','da','de','price'))
   assert s['price']=='' or re.fullmatch(r'\d+(\.\d{1,2})?',s['price'])
  for o in d['orders']:assert type(o['status']) is int and 0<=o['status']<=3 and isinstance(o['id'],str)
  for cl in d['clients']:assert isinstance(cl['id'],str)
 except:raise HTTPException(400)
 with connect() as c:
  c.execute('begin immediate');rev,_=read(c)
  if rev!=x['rev']:raise HTTPException(409)
  write(c,rev,d)
 return {'rev':rev+1}
@app.post('/api/request')
async def new_request(r:Request):
 x=await payload(r)
 try:
  name=x['customer'].strip();phone=x['phone'].strip();assert 1<=len(name)<=100 and re.fullmatch(r'[+0-9 ()-]{7,25}',phone)
 except:raise HTTPException(400)
 with connect() as c:
  c.execute('begin immediate');rev,d=read(c);s=next((s for s in d['services'] if s['id']==x.get('service') and s['active']),None)
  if not s:raise HTTPException(404)
  code=secrets.token_urlsafe(18);d['orders'].append(dict(id=secrets.token_hex(16),code=code,customer=name,phone=phone,service=s['ar'],amount=s['price'],status=0,notes='',date=time.strftime('%Y-%m-%d')));write(c,rev,d)
 return {'code':code}
@app.post('/api/track')
async def track(r:Request):
 x=await payload(r)
 with connect() as c:_,d=read(c)
 o=next((o for o in d['orders'] if o.get('code') and o['code']==x.get('code')),None)
 if not o:raise HTTPException(404)
 return {'status':o['status']}
@app.get('/{asset}')
def assets(asset:str):
 if asset not in ['catalog.js','icon-192.png','icon-512.png','icon-1024.png','manifest.webmanifest','sw.js']:raise HTTPException(404)
 return FileResponse(ROOT/'public'/asset)
