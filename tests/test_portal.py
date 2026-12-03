import re
from datetime import datetime,timedelta,timezone
import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient
from assembly.app import create_app,Settings
from assembly.db import iso_now
from assembly.security import hash_password,encrypt_totp,totp_code,hash_token
import time

SECRET='a-valid-secret-for-tests-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

@pytest.fixture
def portal(tmp_path):
    cfg=Settings(db_path=str(tmp_path/'test.sqlite3'),secret=SECRET,site_url='http://testserver',secure=False,allowed_hosts=['testserver'])
    app=create_app(cfg)
    with TestClient(app) as client:yield client,app.state.store

def csrf(client,url):
    resp=client.get(url)
    assert resp.status_code==200,(url,resp.text[:400])
    input=BeautifulSoup(resp.text,'html.parser').find('input',{'name':'csrf'})
    assert input is not None,url
    return input['value']

def add_member(store,name,email,password='good-password-123',role='member',status='active',totp=False):
    secret='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
    with store.tx(write=True) as db:
        cur=db.execute('INSERT INTO members(name,email,password_hash,role,status,created_at,totp_secret) VALUES (?,?,?,?,?,?,?)',
                       (name,email,hash_password(password),role,status,iso_now(),encrypt_totp(secret,SECRET) if totp else None))
        return cur.lastrowid

def login(c,email,password='good-password-123',totp=False):
    token=csrf(c,'/login')
    otp=totp_code('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',int(time.time()//30)) if totp else ''
    return c.post('/login',data={'csrf':token,'email':email,'password':password,'otp':otp},follow_redirects=False)

def dates():
    now=datetime.now(timezone.utc)
    return ((now-timedelta(minutes=8)).strftime('%Y-%m-%dT%H:%M'),
            (now+timedelta(hours=4)).strftime('%Y-%m-%dT%H:%M'))

def create_decision(c):
    st,ed=dates()
    token=csrf(c,'/admin/polls/new')
    res=c.post('/admin/polls/new',data={'csrf':token,'kind':'decision','title':'Erişilebilir katılım kararı',
        'details':'Toplantılar için erişilebilirlik ilkesini kabul edelim.',
        'opens_at':st,'closes_at':ed,'quorum':'1'},follow_redirects=False)
    assert res.status_code==303,(res.status_code,res.text[:350])
    id=int(res.headers['location'].rsplit('/',1)[-1])
    token=csrf(c,f'/admin/polls/{id}')
    res=c.post(f'/admin/polls/{id}/publish',data={'csrf':token},follow_redirects=False)
    assert res.status_code==303,(res.status_code,res.text[:300])
    return id

def vote(c,url,option_id):
    token=csrf(c,url)
    return c.post(url+'/vote',data={'csrf':token,'option_id':str(option_id)})

def logout(c):
    token=csrf(c,'/dashboard')
    return c.post('/logout',data={'csrf':token},follow_redirects=False)

def test_public_pages_and_security_headers(portal):
    c,db=portal
    for url in ['/','/about','/charter','/privacy','/security','/join','/login','/elections','/decisions','/verify-vote','/journal','/contact']:
        r=c.get(url)
        assert r.status_code==200,url
        assert 'text/html' in r.headers['content-type']
        assert "script-src 'self'" in r.headers['content-security-policy']
        assert r.headers['x-frame-options']=='DENY'
    assert c.get('/healthz').json()=={'ok':True}

def test_registration_pending_approval(portal):
    c,db=portal
    token=csrf(c,'/join')
    r=c.post('/join',data={'csrf':token,'name':'Gerçek Bir Katılımcı','email':'new.member@example.org',
                     'password':'abcdefghijklmnop','consent':'yes'})
    assert r.status_code==200 and 'Başvurunuz alındı' in r.text
    with db.tx() as con:
        m=con.execute('SELECT * FROM members WHERE email=?',('new.member@example.org',)).fetchone()
        assert m['status']=='pending'
    r=login(c,'new.member@example.org','abcdefghijklmnop')
    assert r.status_code==303
    assert 'onay' in c.get('/dashboard').text.lower()
    assert c.get('/proposals/new').status_code==403

def test_csrf_and_origin(portal):
    c,db=portal
    assert c.post('/contact',data={'csrf':'wrong','name':'x'}).status_code==403
    token=csrf(c,'/contact')
    r=c.post('/contact',data={'csrf':token,'name':'X','email':'x@example.com',
                  'subject':'Başlık','message':'Mesaj'},headers={'Origin':'https://evil.test'})
    assert r.status_code==403
    assert db.one('SELECT COUNT(*) n FROM inquiries')['n']==0

def test_staff_totp_and_access(portal):
    c,db=portal
    adminid=add_member(db,'Yönetici','admin@example.org',role='admin',totp=True)
    r=login(c,'admin@example.org')
    assert r.status_code==403 and 'kod' in r.text.lower()
    r=login(c,'admin@example.org',totp=True)
    assert r.status_code==303
    assert c.get('/admin').status_code==200
    assert c.get('/admin/polls/new').status_code==200
    assert logout(c).status_code==303
    # Reusing same time-slot TOTP is denied even with correct password
    assert login(c,'admin@example.org',totp=True).status_code==403

def test_ballot_one_vote_and_secrecy(portal):
    c,db=portal
    adminid=add_member(db,'Yönetici','admin@example.org',role='admin',totp=True)
    memberid=add_member(db,'Üye Bir','member@example.org')
    assert login(c,'admin@example.org',totp=True).status_code==303
    poll_id=create_decision(c)
    assert logout(c).status_code==303
    assert login(c,'member@example.org').status_code==303
    options=db.all('SELECT * FROM poll_options WHERE poll_id=?',(poll_id,))
    yes=next(x['id'] for x in options if x['label']=='Kabul')
    r=vote(c,f'/decisions/{poll_id}',yes)
    assert r.status_code==200 and 'Oyunuz sandıkta' in r.text
    soup=BeautifulSoup(r.text,'html.parser')
    receipt=soup.find('div',id='receipt').text.strip()
    with db.tx() as con:
        assert con.execute('SELECT COUNT(*) n FROM participation WHERE poll_id=?',(poll_id,)).fetchone()['n']==1
        row=con.execute('SELECT * FROM ballot_box WHERE poll_id=?',(poll_id,)).fetchone()
        assert row['option_id']==yes
        assert row['receipt_hash']==hash_token(receipt)
        assert 'member_id' not in row.keys()
    token=csrf(c,'/verify-vote')
    r=c.post('/verify-vote',data={'csrf':token,'receipt':receipt})
    assert 'Makbuz kaydı bulundu' in r.text
    # Live counts/results are not released
    r=c.get(f'/decisions/{poll_id}')
    assert 'Oylama sonuçları' not in r.text
    dup=vote(c,f'/decisions/{poll_id}',yes)
    assert dup.status_code==409
    assert db.one('SELECT COUNT(*) n FROM ballot_box')['n']==1
    with db.tx(write=True) as con:
        con.execute('UPDATE poll SET closes_at=? WHERE id=?',((datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat(timespec='seconds'),poll_id))
    results=c.get(f'/decisions/{poll_id}')
    assert 'Oylama sonuçları' in results.text
    assert 'KABUL' in results.text

def test_eligibility_snapshot_and_membership(portal):
    c,db=portal
    add_member(db,'Yönetici','admin@example.org',role='admin',totp=True)
    add_member(db,'Bekleyen Üye','pending@example.org',status='pending')
    assert login(c,'admin@example.org',totp=True).status_code==303
    poll_id=create_decision(c)
    with db.tx(write=True) as con:con.execute("UPDATE members SET status='active' WHERE email=?",('pending@example.org',))
    assert logout(c).status_code==303
    assert login(c,'pending@example.org').status_code==303
    assert 'seçmen listesinde bulunmuyorsunuz' in c.get(f'/decisions/{poll_id}').text
    yes=db.one('SELECT id FROM poll_options WHERE poll_id=? AND label="Kabul"',(poll_id,))['id']
    assert vote(c,f'/decisions/{poll_id}',yes).status_code==403

def test_unauthorized_member_cannot_manage(portal):
    c,db=portal
    add_member(db,'Üye','member@example.org')
    assert login(c,'member@example.org').status_code==303
    assert c.get('/admin').status_code==403
    assert c.get('/admin/polls/new').status_code==403
    token=csrf(c,'/dashboard')
    assert c.post('/admin/polls/new',data={'csrf':token,'kind':'decision'}).status_code==403

def test_contact_and_blog_escape_xss(portal):
    c,db=portal
    token=csrf(c,'/contact')
    r=c.post('/contact',data={'csrf':token,'name':'<script>alert(1)</script>',
        'email':'user@example.org','subject':'Başlık','message':'<img src=x onerror=alert(1)>'})
    assert r.status_code==200
    add_member(db,'Moderatör','editor@example.org',role='moderator',totp=True)
    assert login(c,'editor@example.org',totp=True).status_code==303
    page=c.get('/admin').text
    assert '<img src=x onerror=alert(1)>' not in page
    assert '&lt;img src=x onerror=alert(1)&gt;' in page
    token=csrf(c,'/admin/posts/new')
    r=c.post('/admin/posts/new',data={'csrf':token,'title':'XSS testi',
        'summary':'Güvenlik örneği','body':'<script>alert(1)</script>','state':'published'},follow_redirects=False)
    assert r.status_code==303
    slug=db.one('SELECT slug FROM articles')['slug']
    page=c.get('/journal/'+slug).text
    assert '<script>alert(1)</script>' not in page
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in page

def test_proposal_lifecycle(portal):
    c,db=portal
    add_member(db,'Yönetici','admin@example.org',role='admin',totp=True)
    add_member(db,'Katılımcı','member@example.org')
    assert login(c,'member@example.org').status_code==303
    token=csrf(c,'/proposals/new')
    r=c.post('/proposals/new',data={'csrf':token,'title':'Erişilebilir toplantı',
        'category':'Erişilebilirlik','body':'İşaretli belgeler hazırlansın.'},follow_redirects=False)
    assert r.status_code==303
    prop=db.one('SELECT id,status FROM proposals')
    assert prop['status']=='pending'
    assert logout(c).status_code==303
    assert login(c,'admin@example.org',totp=True).status_code==303
    token=csrf(c,'/admin')
    st,ed=dates()
    r=c.post(f'/admin/proposals/{prop["id"]}/convert',data={'csrf':token,'opens_at':st,'closes_at':ed,'quorum':'1'},follow_redirects=False)
    assert r.status_code==303
    assert db.one('SELECT status,poll_id FROM proposals')['status']=='accepted'

def test_election_candidate_lock(portal):
    c,db=portal
    add_member(db,'Yönetici','admin@example.org',role='admin',totp=True)
    candidate_id=add_member(db,'Aday','person@example.org')
    admin_id=db.one('SELECT id FROM members WHERE email=?',('admin@example.org',))['id']
    assert login(c,'admin@example.org',totp=True).status_code==303
    st,ed=dates()
    token=csrf(c,'/admin/polls/new')
    res=c.post('/admin/polls/new',data={'csrf':token,'kind':'election','title':'Temsilci seçimi',
        'details':'Üyeler arasında temsilci seçimi.','opens_at':st,'closes_at':ed,'quorum':'1'},follow_redirects=False)
    id=int(res.headers['location'].rsplit('/',1)[-1]);token=csrf(c,f'/admin/polls/{id}')
    for name,cand in [('Aday A',candidate_id),('Aday B',admin_id)]:
        res=c.post(f'/admin/polls/{id}/option',data={'csrf':token,'label':name,'candidate_member_id':str(cand)})
        assert res.status_code==200 or res.status_code==303
    assert c.post(f'/admin/polls/{id}/publish',data={'csrf':token}).status_code in (200,303)
    assert db.one('SELECT state FROM poll WHERE id=?',(id,))['state']=='published'
    r=c.post(f'/admin/polls/{id}/option',data={'csrf':token,'label':'Sonradan Aday','candidate_member_id':str(admin_id)})
    assert r.status_code==403
    assert db.one('SELECT COUNT(*) n FROM poll_options WHERE poll_id=?',(id,))['n']==2

def test_password_change_revokes_session(portal):
    c,db=portal
    add_member(db,'Üye','member@example.org')
    assert login(c,'member@example.org').status_code==303
    token=csrf(c,'/account/security')
    response=c.post('/account/security',data={'csrf':token,'old_password':'good-password-123',
        'new_password':'a-new-strong-password-456','confirm_password':'a-new-strong-password-456'},follow_redirects=False)
    assert response.status_code==303
    assert c.get('/dashboard',follow_redirects=False).status_code==303
    assert login(c,'member@example.org').status_code==403
    assert login(c,'member@example.org','a-new-strong-password-456').status_code==303

def test_csv_only_after_closing(portal):
    c,db=portal
    add_member(db,'Yönetici','admin@example.org',role='admin',totp=True)
    assert login(c,'admin@example.org',totp=True).status_code==303
    id=create_decision(c)
    assert c.get(f'/decisions/{id}/results.csv').status_code==404
    with db.tx(write=True) as con:
        con.execute('UPDATE poll SET closes_at=? WHERE id=?',
                    ((datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat(timespec='seconds'),id))
    r=c.get(f'/decisions/{id}/results.csv')
    assert r.status_code==200
    assert 'text/csv' in r.headers['content-type']
    assert 'Kabul' in r.text and 'Ret' in r.text
    assert 'member@example.org' not in r.text


def test_versioned_totp_encryption():
    import base64
    import hashlib
    from cryptography.fernet import Fernet
    from assembly.security import encrypt_totp, decrypt_totp
    secret='JBSWY3DPEHPK3PXP'
    key='test-only-application-secret'
    first=encrypt_totp(secret,key)
    second=encrypt_totp(secret,key)
    assert first.startswith('v2:')
    assert first!=second
    assert decrypt_totp(first,key)==secret
    assert decrypt_totp(first,'wrong-key') is None
    raw=bytearray(base64.urlsafe_b64decode(first[3:]))
    raw[-1]^=1
    assert decrypt_totp('v2:'+base64.urlsafe_b64encode(raw).decode(),key) is None
    assert decrypt_totp('v2:invalid',key) is None
    legacy=Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest())).encrypt(secret.encode()).decode()
    assert decrypt_totp(legacy,key)==secret


def test_totp_storage_migration():
    import sqlite3
    import base64
    import hashlib
    from cryptography.fernet import Fernet
    from assembly.security import encrypt_totp, decrypt_totp, migrate_totp_storage
    key='test-only-application-secret'
    secret='JBSWY3DPEHPK3PXP'
    legacy=Fernet(base64.urlsafe_b64encode(hashlib.sha256(key.encode()).digest())).encrypt(secret.encode()).decode()
    db=sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE members(id INTEGER PRIMARY KEY,totp_secret TEXT,last_totp_step INTEGER)')
        db.executemany('INSERT INTO members VALUES (?,?,?)',[(1,legacy,17),(2,'invalid',18),(3,encrypt_totp(secret,key),19)])
        with pytest.raises(ValueError):
            migrate_totp_storage(db,key)
        assert db.execute('SELECT totp_secret FROM members WHERE id=1').fetchone()[0]==legacy
        db.execute('DELETE FROM members WHERE id=2')
        assert migrate_totp_storage(db,key)==1
        assert migrate_totp_storage(db,key)==0
        value,step=db.execute('SELECT totp_secret,last_totp_step FROM members WHERE id=1').fetchone()
        assert value.startswith('v2:') and decrypt_totp(value,key)==secret and step==17
    finally:
        db.close()


def test_totp_key_rotation():
    import sqlite3
    import base64
    import hashlib
    from cryptography.fernet import Fernet
    from assembly.security import encrypt_totp, decrypt_totp, rotate_totp_storage
    old='fixture-old-secret'
    new='fixture-new-secret-'+('x'*48)
    secret='JBSWY3DPEHPK3PXP'
    legacy=Fernet(base64.urlsafe_b64encode(hashlib.sha256(old.encode()).digest())).encrypt(secret.encode()).decode()
    current=encrypt_totp(secret,old)
    db=sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE members(id INTEGER PRIMARY KEY,totp_secret TEXT,last_totp_step INTEGER)')
        db.execute('CREATE TABLE sessions(token TEXT)')
        db.executemany('INSERT INTO members VALUES (?,?,?)',[(1,legacy,12),(2,current,13),(3,'bad',14)])
        db.execute("INSERT INTO sessions VALUES ('test')")
        with pytest.raises(ValueError):
            rotate_totp_storage(db,old,new)
        assert db.execute('SELECT totp_secret FROM members WHERE id=1').fetchone()[0]==legacy
        assert db.execute('SELECT count(*) FROM sessions').fetchone()[0]==1
        db.execute('DELETE FROM members WHERE id=3')
        assert rotate_totp_storage(db,old,new)==2
        for cipher,step in db.execute('SELECT totp_secret,last_totp_step FROM members ORDER BY id'):
            assert decrypt_totp(cipher,new)==secret
            assert decrypt_totp(cipher,old) is None
            assert step in (12,13)
        assert db.execute('SELECT count(*) FROM sessions').fetchone()[0]==0
    finally:
        db.close()
