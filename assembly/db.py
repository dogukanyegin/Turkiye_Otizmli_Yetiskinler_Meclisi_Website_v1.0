"""SQLite repository and schema. No votes are stored alongside member identifiers."""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def iso_now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS members (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member'
 CHECK(role IN ('member','moderator','commissioner','admin')),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','suspended','rejected')),
 created_at TEXT NOT NULL, approved_at TEXT, last_login_at TEXT,
 totp_secret TEXT, last_totp_step INTEGER DEFAULT -1
);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash TEXT PRIMARY KEY, member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
 csrf TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_member ON sessions(member_id);
CREATE TABLE IF NOT EXISTS poll (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 kind TEXT NOT NULL CHECK(kind IN ('election','decision')),
 title TEXT NOT NULL, details TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'draft' CHECK(state IN ('draft','published','cancelled')),
 opens_at TEXT NOT NULL, closes_at TEXT NOT NULL,
 quorum INTEGER NOT NULL DEFAULT 1 CHECK(quorum >= 1),
 created_by INTEGER NOT NULL REFERENCES members(id),
 created_at TEXT NOT NULL, published_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_poll_state ON poll(state,kind);
CREATE TABLE IF NOT EXISTS poll_options (
 id INTEGER PRIMARY KEY AUTOINCREMENT, poll_id INTEGER NOT NULL REFERENCES poll(id) ON DELETE CASCADE,
 label TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 candidate_member_id INTEGER REFERENCES members(id),
 UNIQUE(poll_id,label)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_poll_candidate ON poll_options(poll_id,candidate_member_id) WHERE candidate_member_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS eligibility (
 poll_id INTEGER NOT NULL REFERENCES poll(id) ON DELETE CASCADE,
 member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
 PRIMARY KEY (poll_id,member_id)
);
CREATE TABLE IF NOT EXISTS participation (
 poll_id INTEGER NOT NULL REFERENCES poll(id) ON DELETE CASCADE,
 member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
 PRIMARY KEY (poll_id,member_id)
);
CREATE TABLE IF NOT EXISTS ballot_box (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 poll_id INTEGER NOT NULL REFERENCES poll(id) ON DELETE CASCADE,
 option_id INTEGER NOT NULL REFERENCES poll_options(id),
 receipt_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_ballot_poll ON ballot_box(poll_id);
CREATE TABLE IF NOT EXISTS proposals (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 author_id INTEGER NOT NULL REFERENCES members(id),
 title TEXT NOT NULL, body TEXT NOT NULL, category TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','rejected')),
 poll_id INTEGER REFERENCES poll(id), created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS comments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 poll_id INTEGER NOT NULL REFERENCES poll(id) ON DELETE CASCADE,
 author_id INTEGER NOT NULL REFERENCES members(id),
 body TEXT NOT NULL, created_at TEXT NOT NULL,
 visible INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS articles (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL, summary TEXT NOT NULL,
 body TEXT NOT NULL, author_id INTEGER NOT NULL REFERENCES members(id),
 state TEXT NOT NULL DEFAULT 'draft' CHECK(state IN ('draft','published')),
 created_at TEXT NOT NULL, published_at TEXT
);
CREATE TABLE IF NOT EXISTS inquiries (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL, email TEXT NOT NULL, subject TEXT NOT NULL,
 message TEXT NOT NULL, created_at TEXT NOT NULL, handled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 actor_id INTEGER REFERENCES members(id) ON DELETE SET NULL,
 action TEXT NOT NULL, target_type TEXT NOT NULL, target_id INTEGER,
 created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit(created_at);
CREATE TABLE IF NOT EXISTS rate_limit (
 label TEXT NOT NULL, bucket INTEGER NOT NULL, count INTEGER NOT NULL,
 PRIMARY KEY(label,bucket)
);
"""

class Store:
    def __init__(self, path):
        self.path=str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.init()

    def connection(self):
        db=sqlite3.connect(self.path, timeout=20, isolation_level=None)
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA busy_timeout=20000')
        return db

    def init(self):
        with self.connection() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript(SCHEMA)

    @contextmanager
    def tx(self, write=False):
        db=self.connection()
        try:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def one(self, sql, params=()):
        with self.tx() as db: return db.execute(sql,params).fetchone()

    def all(self, sql, params=()):
        with self.tx() as db: return db.execute(sql,params).fetchall()

    def audit(self, db, actor, action, typ, ident=None):
        db.execute('INSERT INTO audit(actor_id,action,target_type,target_id,created_at) VALUES (?,?,?,?,?)',
                   (actor,action,typ,ident,iso_now()))
