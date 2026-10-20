"""One-time configuration creator for local testing only."""
from pathlib import Path
import secrets

root=Path(__file__).resolve().parent
p=root/'.env'
if p.exists():
    print('.env already exists. Left unchanged.')
else:
    secret=secrets.token_urlsafe(48)
    config=f'''# LOCAL DEVELOPMENT ONLY — do not use these HTTP settings on a public VPS.
ASSEMBLY_SECRET={secret}
ASSEMBLY_DB={root / 'data' / 'assembly.sqlite3'}
ASSEMBLY_SITE_URL=http://127.0.0.1:8080
ASSEMBLY_ALLOWED_HOSTS=127.0.0.1,localhost
ASSEMBLY_COOKIE_SECURE=0
ASSEMBLY_REGISTRATION_ENABLED=1
ASSEMBLY_SESSION_HOURS=12
'''
    p.write_text(config,encoding='utf-8')
    try:p.chmod(0o600)
    except OSError:pass
    print('Created a local-only .env with a random secret.')
print('Now create the first admin: python -m assembly.cli create-admin --name "Yönetici" --email "you@example.com"')
