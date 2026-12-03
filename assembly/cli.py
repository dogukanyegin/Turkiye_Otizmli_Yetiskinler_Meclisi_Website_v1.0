"""Manual bootstrap. Never put passwords/TOTP secrets in public files."""
import argparse
import base64
import getpass
import os
import secrets
from urllib.parse import quote
from .app import Settings
from .db import Store,iso_now
from .security import hash_password,encrypt_totp,migrate_totp_storage,rotate_totp_storage


def main():
    ap=argparse.ArgumentParser(description='TOYM privileged account bootstrap')
    sub=ap.add_subparsers(dest='cmd',required=True)
    create=sub.add_parser('create-admin',help='Create first admin account')
    create.add_argument('--email',required=True)
    create.add_argument('--name',required=True)
    enroll=sub.add_parser('enroll-totp',help='Enroll a member in mandatory staff two-factor authentication')
    enroll.add_argument('--email',required=True)
    sub.add_parser('migrate-totp',help='Convert legacy TOTP storage to AES-256-GCM')
    sub.add_parser('rotate-totp-key',help='Offline application-secret rotation; stop web workers first')
    args=ap.parse_args()
    cfg=Settings()
    st=Store(cfg.db_path)
    if args.cmd=='rotate-totp-key':
        old=os.environ.get('ASSEMBLY_SECRET','')
        new=os.environ.get('ASSEMBLY_SECRET_NEXT','')
        if not old or cfg.secret!=old:
            raise SystemExit('Explicit current application secret required.')
        with st.tx(write=True) as db:
            count=rotate_totp_storage(db,old,new)
        print(f'Re-encrypted {count} TOTP records; sessions revoked. Switch deployment to the next secret before restarting.')
        return
    if args.cmd=='migrate-totp':
        with st.tx(write=True) as db:
            count=migrate_totp_storage(db,cfg.secret)
        print(f'Migrated {count} TOTP records.')
        return
    if args.cmd=='create-admin':
        password=getpass.getpass('New admin password (min 12 characters): ')
        confirm=getpass.getpass('Repeat password: ')
        if len(password)<12 or password!=confirm:raise SystemExit('Password length / confirmation incorrect')
        secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
        with st.tx(write=True) as db:
            db.execute('''INSERT INTO members(name,email,password_hash,role,status,created_at,approved_at,totp_secret)
                VALUES (?,?,?,'admin','active',?,?,?)''',
                (args.name.strip(),args.email.strip().lower(),hash_password(password),iso_now(),iso_now(),encrypt_totp(secret,cfg.secret)))
    else:
        secret=base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
        with st.tx(write=True) as db:
            cur=db.execute('UPDATE members SET totp_secret=?,last_totp_step=-1 WHERE email=?',
                           (encrypt_totp(secret,cfg.secret),args.email.strip().lower()))
            if cur.rowcount!=1:raise SystemExit('Member not found')
            db.execute('DELETE FROM sessions WHERE member_id=(SELECT id FROM members WHERE email=?)',(args.email.strip().lower(),))
    email=args.email.strip().lower()
    uri='otpauth://totp/'+quote('TOYM:'+email,safe='')+'?secret='+secret+'&issuer=TOYM&algorithm=SHA1&digits=6&period=30'
    print('\nStore this information securely; it is displayed ONLY NOW.')
    print('TOTP manual setup key:',secret)
    print('Authenticator URI:',uri)
    print('Do not share either key with anyone.\n')

if __name__=='__main__':main()
