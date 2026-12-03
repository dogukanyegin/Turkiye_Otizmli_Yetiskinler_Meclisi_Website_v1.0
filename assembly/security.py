"""Server-held sessions, CSRF, Argon2id hashing and request throttling."""
import hashlib
import base64
import struct
import hmac
import os
import secrets
import time
from datetime import datetime,timedelta,timezone
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError,VerificationError
from fastapi import HTTPException
from starlette.responses import Response
from .db import iso_now

HASHER=PasswordHasher(time_cost=3,memory_cost=65536,parallelism=2)
COOKIE='meclis_session'
CSRF_COOKIE='meclis_form_token'

def hash_token(raw): return hashlib.sha256(raw.encode()).hexdigest()

def hash_password(raw): return HASHER.hash(raw)

def verify_password(stored,raw):
    try: return HASHER.verify(stored,raw)
    except (VerifyMismatchError, VerificationError, ValueError): return False

def login_session(db,member_id,secure,hours=12):
    raw=secrets.token_urlsafe(32)
    csrf=secrets.token_urlsafe(32)
    until=(datetime.now(timezone.utc)+timedelta(hours=hours)).isoformat(timespec='seconds')
    db.execute('INSERT INTO sessions(token_hash,member_id,csrf,expires_at,created_at) VALUES (?,?,?,?,?)',
               (hash_token(raw),member_id,csrf,until,iso_now()))
    return raw

def logout_session(db,raw):
    if raw: db.execute('DELETE FROM sessions WHERE token_hash=?',(hash_token(raw),))

def session_member(db,raw):
    if not raw: return None,None
    row=db.execute('''SELECT s.csrf, m.* FROM sessions s JOIN members m ON m.id=s.member_id
        WHERE s.token_hash=? AND s.expires_at>? AND m.status IN ('active','pending')''',
        (hash_token(raw),iso_now())).fetchone()
    return (dict(row),row['csrf']) if row else (None,None)

def throttle(store,label,limit=12,period=300):
    # shared database counters across web worker processes
    bucket=int(time.time()//period)
    with store.tx(write=True) as db:
        db.execute('INSERT INTO rate_limit(label,bucket,count) VALUES (?,?,1) ON CONFLICT(label,bucket) DO UPDATE SET count=count+1',
                   (hash_token(label),bucket))
        count=db.execute('SELECT count FROM rate_limit WHERE label=? AND bucket=?',(hash_token(label),bucket)).fetchone()['count']
        # old buckets removed opportunistically
        if secrets.randbelow(70)==0: db.execute('DELETE FROM rate_limit WHERE bucket<?',(bucket-10,))
    if count>limit: raise HTTPException(status_code=429,detail='Çok fazla deneme. Lütfen biraz sonra yeniden deneyin.')

def set_auth_cookie(response,raw,secure,maxage):
    response.set_cookie(COOKIE,raw,httponly=True,secure=secure,samesite='lax',max_age=maxage,path='/')

def clear_auth_cookie(response): response.delete_cookie(COOKIE,path='/')

def valid_csrf(expected,received):
    return bool(expected and received and hmac.compare_digest(str(expected),str(received)))

# Time-based One-Time Password (RFC 6238), encrypted at rest.
# Versioned AES-256-GCM storage; legacy Fernet records remain readable.
_TOTP_AAD=b'assembly:totp:v2'

def _totp_key(app_secret):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,
                info=_TOTP_AAD).derive(app_secret.encode())

def encrypt_totp(secret,app_secret):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce=os.urandom(12)
    data=AESGCM(_totp_key(app_secret)).encrypt(nonce,secret.encode(),_TOTP_AAD)
    return 'v2:'+base64.urlsafe_b64encode(nonce+data).decode()

def decrypt_totp(cipher,app_secret):
    from cryptography.fernet import Fernet,InvalidToken
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    try:
        if cipher.startswith('v2:'):
            data=base64.b64decode(cipher[3:],altchars=b'-_',validate=True)
            if len(data)<28:return None
            return AESGCM(_totp_key(app_secret)).decrypt(data[:12],data[12:],_TOTP_AAD).decode()
        key=base64.urlsafe_b64encode(hashlib.sha256(app_secret.encode()).digest())
        return Fernet(key).decrypt(cipher.encode()).decode()
    except (InvalidToken,InvalidTag,ValueError):return None

def migrate_totp_storage(db,app_secret):
    """Convert all legacy TOTP records inside the caller's write transaction."""
    rows=db.execute("SELECT id,totp_secret FROM members WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE 'v2:%'").fetchall()
    updates=[]
    for member_id,cipher in rows:
        secret=decrypt_totp(cipher,app_secret)
        if not secret:
            raise ValueError('Unable to decrypt every legacy TOTP record; migration aborted.')
        updates.append((encrypt_totp(secret,app_secret),member_id))
    db.executemany('UPDATE members SET totp_secret=? WHERE id=?',updates)
    return len(updates)

def rotate_totp_storage(db,old_secret,new_secret):
    """Re-encrypt all TOTP records and invalidate sessions in one write transaction."""
    if not old_secret or len(new_secret)<36 or old_secret==new_secret or new_secret.startswith('REPLACE_'):
        raise ValueError('A fresh high-entropy application secret is required.')
    rows=db.execute("SELECT id,totp_secret FROM members WHERE totp_secret IS NOT NULL").fetchall()
    updates=[]
    for member_id,cipher in rows:
        secret=decrypt_totp(cipher,old_secret)
        if not secret:
            raise ValueError('Unable to decrypt every TOTP record; rotation aborted.')
        updates.append((encrypt_totp(secret,new_secret),member_id))
    db.executemany('UPDATE members SET totp_secret=? WHERE id=?',updates)
    db.execute('DELETE FROM sessions')
    return len(updates)

def totp_code(secret,step):
    key=base64.b32decode(secret,casefold=True)
    mac=hmac.new(key,struct.pack('>Q',step),hashlib.sha1).digest()
    offset=mac[-1]&15
    number=(int.from_bytes(mac[offset:offset+4],'big')&0x7fffffff)%1000000
    return f'{number:06d}'

def totp_verify(secret,code,last_step=-1):
    if not (len(code)==6 and code.isdigit()):return None
    current=int(time.time()//30)
    for step in (current-1,current,current+1):
        if step>last_step and hmac.compare_digest(totp_code(secret,step),code):return step
    return None
