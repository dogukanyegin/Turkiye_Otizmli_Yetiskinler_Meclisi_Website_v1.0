"""Türkiye Otizmli Yetişkinler Meclisi — membership, governance and elections.

Designed for internal voluntary association voting, not binding governmental elections.
"""
import hashlib
import csv
import io
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime,timezone,timedelta
from pathlib import Path
from urllib.parse import urlsplit

from email_validator import validate_email,EmailNotValidError
from fastapi import FastAPI,Form,Request,HTTPException
from fastapi.responses import HTMLResponse,RedirectResponse,PlainTextResponse,Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .db import Store,iso_now
from .security import (COOKIE,CSRF_COOKIE,hash_token,hash_password,verify_password,
                       login_session,logout_session,session_member,throttle,set_auth_cookie,clear_auth_cookie,valid_csrf,
                       decrypt_totp,totp_verify)

ROOT=Path(__file__).resolve().parent

def load_local_env():
    """Read a small KEY=VALUE env file for standalone Windows/Linux runs."""
    filename=ROOT.parent/'.env'
    if filename.is_file():
        for row in filename.read_text(encoding='utf-8').splitlines():
            if not row.strip() or row.lstrip().startswith('#') or '=' not in row:continue
            key,value=row.split('=',1)
            key=key.strip()
            if key.startswith('ASSEMBLY_'):
                os.environ.setdefault(key,value.strip().strip('\"').strip("'"))

load_local_env()

class Settings:
    def __init__(self,db_path=None,secret=None,site_url=None,secure=None,allowed_hosts=None,registration=True):
        self.db_path=db_path or os.environ.get('ASSEMBLY_DB',str(ROOT.parent/'data'/'assembly.sqlite3'))
        self.site_url=(site_url or os.environ.get('ASSEMBLY_SITE_URL','http://127.0.0.1:8080')).rstrip('/')
        self.secure=bool(secure if secure is not None else os.environ.get('ASSEMBLY_COOKIE_SECURE','0')=='1')
        configured_secret=secret or os.environ.get('ASSEMBLY_SECRET')
        if self.secure and not configured_secret:
            raise RuntimeError('Production ASSEMBLY_SECRET must be set explicitly')
        self.secret=configured_secret or secrets.token_urlsafe(48)
        self.hosts=allowed_hosts or [x.strip() for x in os.environ.get('ASSEMBLY_ALLOWED_HOSTS','127.0.0.1,localhost,testserver').split(',') if x.strip()]
        self.session_hours=max(1,min(48,int(os.environ.get('ASSEMBLY_SESSION_HOURS','12'))))
        self.registration=registration and os.environ.get('ASSEMBLY_REGISTRATION_ENABLED','1')=='1'
        self.contact_email=os.environ.get('ASSEMBLY_CONTACT_EMAIL','')
        if self.secure and (self.secret=='REPLACE_WITH_LONG_RANDOM_SECRET' or len(self.secret)<36):
            raise RuntimeError('For production set ASSEMBLY_SECRET to a long random secret')
        if self.secure and not self.site_url.startswith('https://'):
            raise RuntimeError('Production ASSEMBLY_SITE_URL must be HTTPS')


def create_app(settings=None):
    cfg=settings or Settings()
    store=Store(cfg.db_path)
    tpl=Environment(loader=FileSystemLoader(str(ROOT/'templates')),
                    autoescape=select_autoescape(['html','xml']),auto_reload=True)
    app=FastAPI(title='Türkiye Otizmli Yetişkinler Meclisi',docs_url=None,redoc_url=None,openapi_url=None)
    app.state.store=store
    app.state.cfg=cfg
    app.mount('/static',StaticFiles(directory=str(ROOT/'static')),name='static')
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=cfg.hosts)

    def sign_guest(raw): return raw+'.'+hmac.new(cfg.secret.encode(),raw.encode(),hashlib.sha256).hexdigest()
    def unsign_guest(signed):
        try: raw,sig=signed.split('.',1)
        except ValueError: return None
        if len(raw)>128 or len(raw)<24: return None
        return raw if hmac.compare_digest(sign_guest(raw),signed) else None

    @app.middleware('http')
    async def base_middleware(request,call_next):
        token=request.cookies.get(COOKIE)
        with store.tx() as db:
            member,csrf=session_member(db,token)
        request.state.member=member
        request.state.auth_csrf=csrf
        raw_guest=unsign_guest(request.cookies.get(CSRF_COOKIE,''))
        new_guest=not raw_guest
        if not raw_guest: raw_guest=secrets.token_urlsafe(32)
        request.state.guest_csrf=raw_guest
        request.state.csrf=csrf if member else raw_guest
        if request.method in ('POST','PUT','PATCH','DELETE'):
            origin=request.headers.get('origin')
            if origin and origin.rstrip('/')!=cfg.site_url:
                return PlainTextResponse('Origin doğrulaması başarısız.',status_code=403)
            # Content type is checked on form handlers; browser cross-site POST prevented by origin+csrf
            ct=request.headers.get('content-type','')
            if request.method=='POST' and not ct.startswith('application/x-www-form-urlencoded') and not ct.startswith('multipart/form-data'):
                return PlainTextResponse('Form içerik türü gerekli.',status_code=415)
            try:
                if int(request.headers.get('content-length','0') or 0)>100000: return PlainTextResponse('İstek boyutu sınırı aşıldı.',status_code=413)
                body=await request.body()  # cache the body before parsing; downstream FastAPI Form also needs it
                if len(body)>100000: return PlainTextResponse('İstek boyutu sınırı aşıldı.',status_code=413)
                form=await request.form()
            except Exception:
                return PlainTextResponse('Form okunamadı.',status_code=400)
            if not valid_csrf(request.state.csrf,form.get('csrf','')):
                return PlainTextResponse('Güvenlik anahtarı geçersiz. Sayfayı yenileyin.',status_code=403)
        response=await call_next(request)
        if new_guest and request.method=='GET':
            response.set_cookie(CSRF_COOKIE,sign_guest(raw_guest),httponly=True,secure=cfg.secure,samesite='strict',max_age=86400,path='/')
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Referrer-Policy']='strict-origin-when-cross-origin'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Permissions-Policy']='camera=(), microphone=(), geolocation=()'
        response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
        response.headers['Cache-Control']='no-store' if token or request.url.path.startswith('/admin') else 'no-cache'
        if cfg.secure: response.headers['Strict-Transport-Security']='max-age=31536000; includeSubDomains'
        return response

    def render(request,template_name,status=200,**kwargs):
        context={'request':request,'member':request.state.member,'csrf':request.state.csrf,
                 'year':datetime.now(timezone.utc).year,'contact_email':cfg.contact_email,
                 'registration_enabled':cfg.registration,'current_path':request.url.path,**kwargs}
        return HTMLResponse(tpl.get_template(template_name).render(**context),status_code=status)
    def redirect(path): return RedirectResponse(path,status_code=303)
    def error(request,message,status=400):
        return render(request,'message.html',status=status,message=message,heading='İşlem tamamlanamadı')
    def need_login(request):
        if not request.state.member: raise HTTPException(status_code=401,detail='Üye girişi gerekiyor.')
        return request.state.member
    def need_active(request):
        m=need_login(request)
        if m['status']!='active': raise HTTPException(status_code=403,detail='Üyeliğiniz henüz onaylanmamış veya askıya alınmış.')
        return m
    def need_role(request,*roles):
        m=need_active(request)
        if m['role'] not in roles: raise HTTPException(status_code=403,detail='Bu işlem için yetkiniz yok.')
        return m
    def clean(s,maxlen=5000):
        s=str(s or '').strip()
        if not s or len(s)>maxlen or any(ord(x)<32 and x not in '\n\t' for x in s):
            raise ValueError('Alan boş olamaz veya izin verilen uzunluğu aşamaz.')
        return s
    def poll_status(p):
        if p['state']!='published': return p['state']
        now=iso_now()
        if now<p['opens_at']: return 'scheduled'
        if now>=p['closes_at']: return 'closed'
        return 'open'
    def results(db,pollid):
        return [dict(r) for r in db.execute('''SELECT o.id,o.label,o.description,COUNT(b.id) AS votes
            FROM poll_options o LEFT JOIN ballot_box b ON b.option_id=o.id
            WHERE o.poll_id=? GROUP BY o.id ORDER BY o.id''',(pollid,)).fetchall()]
    def poll_data(p):
        d=dict(p);d['view_status']=poll_status(d);return d
    def date_input(s):
        try:
            dt=datetime.fromisoformat(s.replace('Z','+00:00'))
            if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat(timespec='seconds')
        except (ValueError,TypeError): raise ValueError('Geçerli UTC tarih ve saat girin.')
    def poll_page(request,poll_id,expected_kind):
        with store.tx() as db:
            p=db.execute('SELECT * FROM poll WHERE id=? AND kind=? AND state="published"',(poll_id,expected_kind)).fetchone()
            if not p: raise HTTPException(404)
            p=poll_data(p)
            options=db.execute('SELECT * FROM poll_options WHERE poll_id=? ORDER BY id',(poll_id,)).fetchall()
            eligible=False;voted=False
            m=request.state.member
            if m:
                eligible=bool(db.execute('SELECT 1 FROM eligibility WHERE poll_id=? AND member_id=?',(poll_id,m['id'])).fetchone())
                voted=bool(db.execute('SELECT 1 FROM participation WHERE poll_id=? AND member_id=?',(poll_id,m['id'])).fetchone())
            comment_rows=db.execute('''SELECT c.body,c.created_at,m.name FROM comments c JOIN members m ON m.id=c.author_id
                                WHERE c.poll_id=? AND c.visible=1 ORDER BY c.id DESC LIMIT 50''',(poll_id,)).fetchall() if expected_kind=='decision' else []
            total=db.execute('SELECT COUNT(*) n FROM participation WHERE poll_id=?',(poll_id,)).fetchone()['n']
            total_eligible=db.execute('SELECT COUNT(*) n FROM eligibility WHERE poll_id=?',(poll_id,)).fetchone()['n']
            tally=results(db,poll_id) if p['view_status']=='closed' else []
        passed=None
        election_outcome=None
        if expected_kind=='election' and p['view_status']=='closed':
            if total<p['quorum']:
                election_outcome='Katılım eşiği sağlanmadı. Seçim sonuçlandırılamadı.'
            elif not tally or max(x['votes'] for x in tally)==0:
                election_outcome='Geçerli oy bulunmadı. Seçim sonuçlandırılamadı.'
            else:
                top=max(x['votes'] for x in tally)
                leaders=[x['label'] for x in tally if x['votes']==top]
                election_outcome=('En fazla oy alan aday: '+leaders[0]) if len(leaders)==1 else 'En fazla oyda eşitlik var; yeni oylama gerekir.'
        if expected_kind=='decision' and p['view_status']=='closed':
            yes=next((x['votes'] for x in tally if x['label']=='Kabul'),0)
            no=next((x['votes'] for x in tally if x['label']=='Ret'),0)
            passed=total>=p['quorum'] and yes>no
        return render(request,'poll_detail.html',poll=p,options=options,eligible=eligible,voted=voted,
                      comments=comment_rows,turnout=total,eligible_count=total_eligible,results=tally,
                      passed=passed,election_outcome=election_outcome,kind=expected_kind)

    @app.exception_handler(HTTPException)
    async def http_error(request,exc):
        if exc.status_code==401: return redirect('/login')
        return error(request,str(exc.detail) if exc.status_code!=404 else 'Sayfa bulunamadı.',exc.status_code)

    @app.get('/healthz')
    def health(): return {'ok':True}

    @app.get('/')
    def home(request:Request):
        with store.tx() as db:
            upcoming=[poll_data(x) for x in db.execute('SELECT * FROM poll WHERE state="published" ORDER BY id DESC LIMIT 5').fetchall()]
            posts=db.execute('SELECT * FROM articles WHERE state="published" ORDER BY id DESC LIMIT 3').fetchall()
            n=db.execute('SELECT COUNT(*) n FROM members WHERE status="active"').fetchone()['n']
        return render(request,'home.html',polls=upcoming,posts=posts,members_count=n)

    @app.get('/about')
    def about(request:Request): return render(request,'static_page.html',page='about')
    @app.get('/charter')
    def charter(request:Request): return render(request,'static_page.html',page='charter')
    @app.get('/privacy')
    def privacy(request:Request): return render(request,'static_page.html',page='privacy')
    @app.get('/security')
    def security(request:Request): return render(request,'static_page.html',page='security')

    @app.get('/join')
    def join(request:Request):return render(request,'join.html')
    @app.post('/join')
    def join_post(request:Request,name:str=Form(''),email:str=Form(''),password:str=Form(''),consent:str=Form('')):
        if not cfg.registration: return error(request,'Üyelik başvuruları şu anda kapalı.',403)
        throttle(store,'join:'+request.client.host,8,3600)
        try:
            name=clean(name,90)
            email=validate_email(email,check_deliverability=False).normalized.lower()
            if len(password)<12 or len(password)>128: raise ValueError('Şifreniz 12–128 karakter olmalı.')
            if consent!='yes': raise ValueError('Gizlilik ve üyelik koşullarını kabul etmeniz gerekiyor.')
        except (ValueError,EmailNotValidError) as exc: return error(request,str(exc))
        try:
            with store.tx(write=True) as db:
                cur=db.execute('INSERT INTO members(name,email,password_hash,created_at) VALUES (?,?,?,?)',
                               (name,email,hash_password(password),iso_now()))
                store.audit(db,cur.lastrowid,'membership.applied','member',cur.lastrowid)
        except sqlite3.IntegrityError: return error(request,'Bu e-posta ile başvuru zaten bulunuyor.')
        return render(request,'message.html',heading='Başvurunuz alındı',message='Üyelik başvurunuz yönetim incelemesine alındı. Onaydan sonra dijital oylamalara katılabilirsiniz.')

    @app.get('/login')
    def login(request:Request): return render(request,'login.html')
    @app.post('/login')
    def login_post(request:Request,email:str=Form(''),password:str=Form(''),otp:str=Form('')):
        throttle(store,'login-ip:'+request.client.host,25,900)
        throttle(store,'login-user:'+email.casefold(),10,900)
        with store.tx() as db:
            m=db.execute('SELECT * FROM members WHERE email=?',(email.strip().lower(),)).fetchone()
        if not m or not verify_password(m['password_hash'],password) or m['status'] not in ('active','pending'):
            return error(request,'E-posta veya şifre hatalı ya da hesap kullanılamıyor.',403)
        if m['role'] in ('admin','commissioner','moderator'):
            secret=decrypt_totp(m['totp_secret'],cfg.secret) if m['totp_secret'] else None
            if not secret: return error(request,'Yetkili hesap için iki aşamalı doğrulama kurulmamış. Sistem yöneticisine başvurun.',403)
            step=totp_verify(secret,otp,m['last_totp_step'] if m['last_totp_step'] is not None else -1)
            if step is None: return error(request,'Doğrulama kodu geçersiz veya daha önce kullanılmış.',403)
        else: step=None
        with store.tx(write=True) as db:
            if step is not None:
                # prevent OTP replay across concurrent login attempts
                updated=db.execute('UPDATE members SET last_totp_step=? WHERE id=? AND last_totp_step<?',
                                   (step,m['id'],step))
                if updated.rowcount!=1:return error(request,'Kod zaten kullanılmış.',403)
            raw=login_session(db,m['id'],cfg.secure,cfg.session_hours)
            db.execute('UPDATE members SET last_login_at=? WHERE id=?',(iso_now(),m['id']))
            store.audit(db,m['id'],'auth.login','member',m['id'])
        response=redirect('/dashboard');set_auth_cookie(response,raw,cfg.secure,cfg.session_hours*3600)
        return response

    @app.post('/logout')
    def logout(request:Request):
        with store.tx(write=True) as db: logout_session(db,request.cookies.get(COOKIE))
        response=redirect('/');clear_auth_cookie(response)
        return response

    @app.get('/dashboard')
    def dashboard(request:Request):
        m=need_login(request)
        with store.tx() as db:
            polls=[poll_data(x) for x in db.execute('''SELECT p.* FROM poll p JOIN eligibility e ON p.id=e.poll_id
                    WHERE e.member_id=? AND p.state="published" ORDER BY p.id DESC''',(m['id'],)).fetchall()]
            participated={r['poll_id'] for r in db.execute('SELECT poll_id FROM participation WHERE member_id=?',(m['id'],)).fetchall()}
            proposals=db.execute('SELECT * FROM proposals WHERE author_id=? ORDER BY id DESC',(m['id'],)).fetchall()
        return render(request,'dashboard.html',polls=polls,participated=participated,proposals=proposals)

    @app.get('/account/security')
    def account_security(request:Request):
        need_login(request)
        return render(request,'account_security.html')
    @app.post('/account/security')
    def account_change_password(request:Request,old_password:str=Form(''),new_password:str=Form(''),confirm_password:str=Form('')):
        m=need_login(request)
        throttle(store,'pwchange:'+str(m['id']),6,3600)
        if not verify_password(m['password_hash'],old_password):return error(request,'Mevcut parola hatalı.',403)
        if new_password!=confirm_password or len(new_password)<12 or len(new_password)>128:
            return error(request,'Yeni parola 12–128 karakter arasında olmalı ve tekrarı eşleşmeli.',400)
        if old_password==new_password:return error(request,'Yeni parola eskisinden farklı olmalı.',400)
        with store.tx(write=True) as db:
            db.execute('UPDATE members SET password_hash=? WHERE id=?',(hash_password(new_password),m['id']))
            db.execute('DELETE FROM sessions WHERE member_id=?',(m['id'],))
            store.audit(db,m['id'],'auth.password_changed','member',m['id'])
        response=redirect('/login')
        clear_auth_cookie(response)
        return response

    def export_results(request,poll_id,kind):
        with store.tx() as db:
            poll=db.execute('SELECT * FROM poll WHERE id=? AND kind=? AND state="published"',(poll_id,kind)).fetchone()
            if not poll or poll_status(poll)!='closed':raise HTTPException(404)
            votes=results(db,poll_id)
            turnout=db.execute('SELECT COUNT(*) n FROM participation WHERE poll_id=?',(poll_id,)).fetchone()['n']
        output=io.StringIO()
        writer=csv.writer(output)
        writer.writerow(['Meclis iç oylaması','Özet sonuç belgesi'])
        writer.writerow(['Oylama ID',poll_id])
        writer.writerow(['Başlık',poll['title']])
        writer.writerow(['Başlangıç (UTC)',poll['opens_at']])
        writer.writerow(['Bitiş (UTC)',poll['closes_at']])
        writer.writerow(['Katılım sayısı',turnout])
        writer.writerow(['Katılım eşiği',poll['quorum']])
        writer.writerow([])
        writer.writerow(['Seçenek','Oy sayısı'])
        for item in votes:
            label=item['label']
            if label.startswith(('=','+','-','@','\t','\r')):label="'"+label
            writer.writerow([label,item['votes']])
        return Response(content='\ufeff'+output.getvalue(),media_type='text/csv; charset=utf-8',
            headers={'Content-Disposition':f'attachment; filename="meclis-sonuc-{poll_id}.csv"','Cache-Control':'no-store'})
    @app.get('/elections/{poll_id}/results.csv')
    def election_csv(request:Request,poll_id:int):return export_results(request,poll_id,'election')
    @app.get('/decisions/{poll_id}/results.csv')
    def decision_csv(request:Request,poll_id:int):return export_results(request,poll_id,'decision')

    @app.get('/elections')
    def elections(request:Request):
        with store.tx() as db: ps=[poll_data(p) for p in db.execute('SELECT * FROM poll WHERE state="published" AND kind="election" ORDER BY id DESC').fetchall()]
        return render(request,'polls.html',polls=ps,kind='election')
    @app.get('/decisions')
    def decisions(request:Request):
        with store.tx() as db: ps=[poll_data(p) for p in db.execute('SELECT * FROM poll WHERE state="published" AND kind="decision" ORDER BY id DESC').fetchall()]
        return render(request,'polls.html',polls=ps,kind='decision')
    @app.get('/elections/{poll_id}')
    def election_detail(request:Request,poll_id:int): return poll_page(request,poll_id,'election')
    @app.get('/decisions/{poll_id}')
    def decision_detail(request:Request,poll_id:int): return poll_page(request,poll_id,'decision')

    def cast_ballot(request,poll_id,option_id,kind):
        m=need_active(request)
        # Never store user id and chosen option in the same ballot table or audit entry.
        with store.tx(write=True) as db:
            poll=db.execute('SELECT * FROM poll WHERE id=? AND kind=?',(poll_id,kind)).fetchone()
            if not poll or poll_status(poll)!='open': return error(request,'Bu oylama şu anda açık değil.',403)
            if not db.execute('SELECT 1 FROM eligibility WHERE poll_id=? AND member_id=?',(poll_id,m['id'])).fetchone():
                return error(request,'Bu oylamanın seçmen listesinde değilsiniz.',403)
            if db.execute('SELECT 1 FROM participation WHERE poll_id=? AND member_id=?',(poll_id,m['id'])).fetchone():
                return error(request,'Bu oylamada daha önce oy kullandınız.',409)
            if not db.execute('SELECT 1 FROM poll_options WHERE poll_id=? AND id=?',(poll_id,option_id)).fetchone():
                return error(request,'Geçersiz oy seçeneği.',400)
            receipt=secrets.token_urlsafe(28)
            db.execute('INSERT INTO participation(poll_id,member_id) VALUES (?,?)',(poll_id,m['id']))
            db.execute('INSERT INTO ballot_box(poll_id,option_id,receipt_hash) VALUES (?,?,?)',
                       (poll_id,option_id,hash_token(receipt)))
            # No per-vote audit record containing membership and option references.
        return render(request,'receipt.html',receipt=receipt,poll=poll)
    @app.post('/elections/{poll_id}/vote')
    def election_vote(request:Request,poll_id:int,option_id:int=Form(...)):
        throttle(store,'vote:'+request.client.host,120,300)
        return cast_ballot(request,poll_id,option_id,'election')
    @app.post('/decisions/{poll_id}/vote')
    def decision_vote(request:Request,poll_id:int,option_id:int=Form(...)):
        throttle(store,'vote:'+request.client.host,120,300)
        return cast_ballot(request,poll_id,option_id,'decision')

    @app.get('/verify-vote')
    def verify_vote(request:Request): return render(request,'verify.html',verified=None)
    @app.post('/verify-vote')
    def verify_vote_post(request:Request,receipt:str=Form('')):
        throttle(store,'receipt:'+request.client.host,20,300)
        with store.tx() as db:
            row=db.execute('SELECT poll_id FROM ballot_box WHERE receipt_hash=?',(hash_token(receipt.strip()),)).fetchone()
        return render(request,'verify.html',verified=bool(row))

    @app.get('/proposals/new')
    def proposal_form(request:Request):
        need_active(request)
        return render(request,'proposal_new.html')
    @app.post('/proposals/new')
    def proposal_new(request:Request,title:str=Form(''),body:str=Form(''),category:str=Form('')):
        m=need_active(request);throttle(store,'proposal:'+str(m['id']),8,3600)
        try:title=clean(title,160);body=clean(body,8000);category=clean(category,48)
        except ValueError as ex:return error(request,str(ex))
        with store.tx(write=True) as db:
            cur=db.execute('INSERT INTO proposals(author_id,title,body,category,created_at) VALUES (?,?,?,?,?)',
                           (m['id'],title,body,category,iso_now()))
            store.audit(db,m['id'],'proposal.created','proposal',cur.lastrowid)
        return redirect('/dashboard')

    @app.post('/decisions/{poll_id}/comment')
    def comment_post(request:Request,poll_id:int,body:str=Form('')):
        m=need_active(request)
        throttle(store,'comment:'+str(m['id']),15,3600)
        try:body=clean(body,2000)
        except ValueError as ex:return error(request,str(ex))
        with store.tx(write=True) as db:
            poll=db.execute('SELECT * FROM poll WHERE id=? AND kind="decision" AND state="published"',(poll_id,)).fetchone()
            if not poll:return error(request,'Karar taslağı bulunamadı.',404)
            cur=db.execute('INSERT INTO comments(poll_id,author_id,body,created_at) VALUES (?,?,?,?)',
                           (poll_id,m['id'],body,iso_now()))
            store.audit(db,m['id'],'comment.created','comment',cur.lastrowid)
        return redirect('/decisions/'+str(poll_id))

    @app.get('/journal')
    def journal(request:Request):
        with store.tx() as db: posts=db.execute('SELECT * FROM articles WHERE state="published" ORDER BY id DESC').fetchall()
        return render(request,'journal.html',posts=posts)
    @app.get('/journal/{slug}')
    def article(request:Request,slug:str):
        with store.tx() as db: post=db.execute('SELECT a.*,m.name author FROM articles a JOIN members m ON a.author_id=m.id WHERE a.slug=? AND a.state="published"',(slug,)).fetchone()
        if not post:raise HTTPException(404)
        return render(request,'article.html',article=post)

    @app.get('/contact')
    def contact(request:Request):return render(request,'contact.html')
    @app.post('/contact')
    def contact_post(request:Request,name:str=Form(''),email:str=Form(''),subject:str=Form(''),message:str=Form(''),website:str=Form('')):
        if website:return redirect('/contact')  # honeypot
        throttle(store,'contact:'+request.client.host,5,3600)
        try:
            name=clean(name,90);email=validate_email(email,check_deliverability=False).normalized.lower()
            subject=clean(subject,160);message=clean(message,4000)
        except (ValueError,EmailNotValidError) as ex:return error(request,str(ex))
        with store.tx(write=True) as db:
            db.execute('INSERT INTO inquiries(name,email,subject,message,created_at) VALUES (?,?,?,?,?)',
                       (name,email,subject,message,iso_now()))
        return render(request,'message.html',heading='Mesajınız kaydedildi',message='Mesajınız güvenli gelen kutusuna eklendi. Otomatik e-posta gönderimi yapılandırılmamıştır.')

    @app.get('/admin')
    def admin(request:Request):
        need_role(request,'admin','commissioner','moderator')
        with store.tx() as db:
            pending=db.execute('SELECT * FROM members WHERE status="pending" ORDER BY id').fetchall()
            all_members=db.execute('SELECT id,name,email,role,status,created_at FROM members ORDER BY id DESC LIMIT 100').fetchall()
            polls=[poll_data(x) for x in db.execute('SELECT * FROM poll ORDER BY id DESC LIMIT 50').fetchall()]
            proposals=db.execute('SELECT p.*,m.name author FROM proposals p JOIN members m ON m.id=p.author_id WHERE p.status="pending" ORDER BY p.id').fetchall()
            posts=db.execute('SELECT * FROM articles ORDER BY id DESC LIMIT 30').fetchall()
            messages=db.execute('SELECT * FROM inquiries ORDER BY id DESC LIMIT 30').fetchall()
            comments=db.execute('''SELECT c.id,c.body,c.visible,m.name author,p.title poll_title FROM comments c
                                 JOIN members m ON m.id=c.author_id JOIN poll p ON p.id=c.poll_id ORDER BY c.id DESC LIMIT 30''').fetchall()
            audit=db.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 35').fetchall()
        return render(request,'admin.html',pending=pending,all_members=all_members,polls=polls,
                      proposals=proposals,posts=posts,messages=messages,comments=comments,audit=audit)

    @app.post('/admin/members/{member_id}/status')
    def member_status(request:Request,member_id:int,status:str=Form(...)):
        actor=need_role(request,'admin')
        if status not in ('active','rejected','suspended'):return error(request,'Geçersiz durum.')
        if actor['id']==member_id:return error(request,'Kendi hesabınızı buradan değiştiremezsiniz.',403)
        with store.tx(write=True) as db:
            target=db.execute('SELECT * FROM members WHERE id=?',(member_id,)).fetchone()
            if not target:return error(request,'Üye bulunamadı.',404)
            if target['role']=='admin':return error(request,'Başka yöneticinin hesabı bu panelden değiştirilemez.',403)
            db.execute('UPDATE members SET status=?,approved_at=? WHERE id=?',
                       (status,iso_now() if status=='active' else None,member_id))
            if status!='active':db.execute('DELETE FROM sessions WHERE member_id=?',(member_id,))
            store.audit(db,actor['id'],'membership.'+status,'member',member_id)
        return redirect('/admin')

    @app.post('/admin/members/{member_id}/role')
    def member_role(request:Request,member_id:int,role:str=Form(...)):
        actor=need_role(request,'admin')
        if role not in ('member','moderator','commissioner'):return error(request,'Yalnızca izin verilen roller seçilebilir.')
        if member_id==actor['id']:return error(request,'Kendi rolünüz değiştirilemez.',403)
        with store.tx(write=True) as db:
            target=db.execute('SELECT * FROM members WHERE id=?',(member_id,)).fetchone()
            if not target or target['role']=='admin' or target['status']!='active':return error(request,'Aktif ve yönetici olmayan hesap seçin.',403)
            if role!='member' and not target['totp_secret']:return error(request,'Yetkili rol öncesi üye için TOTP kurulumu zorunludur.',403)
            db.execute('UPDATE members SET role=? WHERE id=?',(role,member_id))
            db.execute('DELETE FROM sessions WHERE member_id=?',(member_id,))
            store.audit(db,actor['id'],'member.role.'+role,'member',member_id)
        return redirect('/admin')

    @app.get('/admin/polls/new')
    def new_poll(request:Request):need_role(request,'admin','commissioner');return render(request,'poll_new.html')
    @app.post('/admin/polls/new')
    def create_poll(request:Request,kind:str=Form(''),title:str=Form(''),details:str=Form(''),
                    opens_at:str=Form(''),closes_at:str=Form(''),quorum:int=Form(1)):
        actor=need_role(request,'admin','commissioner')
        try:
            if kind not in ('election','decision'):raise ValueError('Oylama türü geçersiz.')
            title=clean(title,160);details=clean(details,8000)
            opens_at=date_input(opens_at);closes_at=date_input(closes_at)
            if closes_at<=opens_at:raise ValueError('Bitiş tarihi başlangıçtan sonra olmalı.')
            if quorum<1 or quorum>1000000:raise ValueError('Geçerli katılım eşiği seçin.')
        except ValueError as ex:return error(request,str(ex))
        with store.tx(write=True) as db:
            cur=db.execute('''INSERT INTO poll(kind,title,details,opens_at,closes_at,quorum,created_by,created_at)
                              VALUES (?,?,?,?,?,?,?,?)''',(kind,title,details,opens_at,closes_at,quorum,actor['id'],iso_now()))
            if kind=='decision':
                for label in ('Kabul','Ret','Çekimser'):
                    db.execute('INSERT INTO poll_options(poll_id,label) VALUES (?,?)',(cur.lastrowid,label))
            store.audit(db,actor['id'],'poll.created','poll',cur.lastrowid)
        return redirect('/admin/polls/'+str(cur.lastrowid))

    @app.get('/admin/polls/{poll_id}')
    def poll_manage(request:Request,poll_id:int):
        need_role(request,'admin','commissioner')
        with store.tx() as db:
            poll=db.execute('SELECT * FROM poll WHERE id=?',(poll_id,)).fetchone()
            if not poll:raise HTTPException(404)
            options=db.execute('SELECT * FROM poll_options WHERE poll_id=?',(poll_id,)).fetchall()
            candidates=db.execute('SELECT id,name FROM members WHERE status="active" ORDER BY name').fetchall()
            eligible=db.execute('SELECT COUNT(*) n FROM eligibility WHERE poll_id=?',(poll_id,)).fetchone()['n']
        return render(request,'poll_manage.html',poll=poll,options=options,candidates=candidates,eligible=eligible)

    @app.post('/admin/polls/{poll_id}/option')
    def poll_add_option(request:Request,poll_id:int,label:str=Form(''),description:str=Form(''),candidate_member_id:str=Form('')):
        actor=need_role(request,'admin','commissioner')
        try:label=clean(label,120);description=str(description).strip()[:300]
        except ValueError as ex:return error(request,str(ex))
        try:
            with store.tx(write=True) as db:
                poll=db.execute('SELECT * FROM poll WHERE id=?',(poll_id,)).fetchone()
                if not poll or poll['state']!='draft' or poll['kind']!='election':return error(request,'Seçenek yalnızca taslak seçime eklenebilir.',403)
                candidate=int(candidate_member_id) if candidate_member_id else None
                if candidate is None:return error(request,'Seçimde adayın onaylı bir üye hesabına bağlanması zorunludur.',400)
                if not db.execute('SELECT 1 FROM members WHERE id=? AND status="active"',(candidate,)).fetchone():
                    return error(request,'Aday aktif üye olmalı.',403)
                cur=db.execute('INSERT INTO poll_options(poll_id,label,description,candidate_member_id) VALUES (?,?,?,?)',
                               (poll_id,label,description,candidate))
                store.audit(db,actor['id'],'poll.option_created','poll',poll_id)
        except (ValueError,sqlite3.IntegrityError):return error(request,'Bu seçenek zaten bulunuyor veya aday kimliği geçersiz.')
        return redirect('/admin/polls/'+str(poll_id))

    @app.post('/admin/polls/{poll_id}/publish')
    def publish_poll(request:Request,poll_id:int):
        actor=need_role(request,'admin','commissioner')
        with store.tx(write=True) as db:
            poll=db.execute('SELECT * FROM poll WHERE id=?',(poll_id,)).fetchone()
            if not poll or poll['state']!='draft':return error(request,'Yalnızca taslaklar yayımlanabilir.',403)
            if poll['closes_at']<=iso_now():return error(request,'Bitiş tarihi geçmiş seçim yayımlanamaz.',403)
            cnt=db.execute('SELECT COUNT(*) n FROM poll_options WHERE poll_id=?',(poll_id,)).fetchone()['n']
            if cnt<2:return error(request,'En az iki seçenek gerekir.',403)
            if poll['kind']=='election':
                valid_candidates=db.execute('''SELECT COUNT(*) n FROM poll_options o JOIN members m ON m.id=o.candidate_member_id
                                              WHERE o.poll_id=? AND m.status='active' ''',(poll_id,)).fetchone()['n']
                if valid_candidates!=cnt:return error(request,'Tüm adayların onaylı aktif üye olması gerekir.',403)
            voters=db.execute('SELECT id FROM members WHERE status="active"').fetchall()
            if not voters:return error(request,'Aktif seçmen bulunmuyor.',403)
            db.executemany('INSERT INTO eligibility(poll_id,member_id) VALUES (?,?)',[(poll_id,v['id']) for v in voters])
            db.execute('UPDATE poll SET state="published",published_at=? WHERE id=?',(iso_now(),poll_id))
            store.audit(db,actor['id'],'poll.published','poll',poll_id)
        return redirect('/admin/polls/'+str(poll_id))

    @app.post('/admin/polls/{poll_id}/cancel')
    def cancel_poll(request:Request,poll_id:int):
        actor=need_role(request,'admin')
        with store.tx(write=True) as db:
            poll=db.execute('SELECT * FROM poll WHERE id=?',(poll_id,)).fetchone()
            if not poll or poll['state']!='draft':return error(request,'Oy kullanımı başlamış oylama bu panelden iptal edilemez.',403)
            db.execute('UPDATE poll SET state="cancelled" WHERE id=?',(poll_id,))
            store.audit(db,actor['id'],'poll.cancelled','poll',poll_id)
        return redirect('/admin')

    @app.post('/admin/proposals/{proposal_id}/convert')
    def convert_proposal(request:Request,proposal_id:int,opens_at:str=Form(''),closes_at:str=Form(''),quorum:int=Form(1)):
        actor=need_role(request,'admin','commissioner')
        try:
            op=date_input(opens_at);cl=date_input(closes_at)
            if op>=cl or quorum<1:raise ValueError('Zaman ve katılım eşiği geçersiz.')
        except ValueError as ex:return error(request,str(ex))
        with store.tx(write=True) as db:
            p=db.execute('SELECT * FROM proposals WHERE id=?',(proposal_id,)).fetchone()
            if not p or p['status']!='pending':return error(request,'Öneri bulunamadı veya işlenmiş.',403)
            cur=db.execute('INSERT INTO poll(kind,title,details,opens_at,closes_at,quorum,created_by,created_at) VALUES (?,?,?,?,?,?,?,?)',
                           ('decision',p['title'],p['body'],op,cl,quorum,actor['id'],iso_now()))
            for label in ('Kabul','Ret','Çekimser'):
                db.execute('INSERT INTO poll_options(poll_id,label) VALUES (?,?)',(cur.lastrowid,label))
            db.execute('UPDATE proposals SET status="accepted",poll_id=? WHERE id=?',(cur.lastrowid,proposal_id))
            store.audit(db,actor['id'],'proposal.accepted','proposal',proposal_id)
        return redirect('/admin/polls/'+str(cur.lastrowid))

    @app.post('/admin/proposals/{proposal_id}/reject')
    def reject_proposal(request:Request,proposal_id:int):
        actor=need_role(request,'admin','commissioner')
        with store.tx(write=True) as db:
            db.execute('UPDATE proposals SET status="rejected" WHERE id=? AND status="pending"',(proposal_id,))
            store.audit(db,actor['id'],'proposal.rejected','proposal',proposal_id)
        return redirect('/admin')

    @app.get('/admin/posts/new')
    def new_post(request:Request):need_role(request,'admin','moderator');return render(request,'post_new.html')
    @app.post('/admin/posts/new')
    def create_post(request:Request,title:str=Form(''),summary:str=Form(''),body:str=Form(''),state:str=Form('draft')):
        actor=need_role(request,'admin','moderator')
        try:
            title=clean(title,160);summary=clean(summary,320);body=clean(body,18000)
            if state not in ('draft','published'):raise ValueError('Yayın durumu geçersiz.')
        except ValueError as ex:return error(request,str(ex))
        slug=re.sub(r'[^a-z0-9]+','-',title.lower()).strip('-')[:60] or 'yazi'
        slug=slug+'-'+secrets.token_hex(3)
        with store.tx(write=True) as db:
            cur=db.execute('INSERT INTO articles(slug,title,summary,body,author_id,state,created_at,published_at) VALUES (?,?,?,?,?,?,?,?)',
                           (slug,title,summary,body,actor['id'],state,iso_now(),iso_now() if state=='published' else None))
            store.audit(db,actor['id'],'article.created','article',cur.lastrowid)
        return redirect('/admin')
    @app.post('/admin/posts/{post_id}/publish')
    def publish_post(request:Request,post_id:int):
        actor=need_role(request,'admin','moderator')
        with store.tx(write=True) as db:
            db.execute('UPDATE articles SET state="published",published_at=? WHERE id=?',(iso_now(),post_id))
            store.audit(db,actor['id'],'article.published','article',post_id)
        return redirect('/admin')
    @app.post('/admin/comments/{comment_id}/hide')
    def hide_comment(request:Request,comment_id:int):
        actor=need_role(request,'admin','moderator')
        with store.tx(write=True) as db:
            db.execute('UPDATE comments SET visible=0 WHERE id=?',(comment_id,))
            store.audit(db,actor['id'],'comment.hidden','comment',comment_id)
        return redirect('/admin')
    @app.post('/admin/messages/{msg_id}/handled')
    def handle_inquiry(request:Request,msg_id:int):
        actor=need_role(request,'admin','moderator')
        with store.tx(write=True) as db:
            db.execute('UPDATE inquiries SET handled=1 WHERE id=?',(msg_id,))
            store.audit(db,actor['id'],'inquiry.handled','inquiry',msg_id)
        return redirect('/admin')

    return app

app=create_app()
