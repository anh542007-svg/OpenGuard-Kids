import hashlib
import hmac
import re
from passlib.hash import scrypt
import json
import os
from pathlib import Path
from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("OGK_DATA", ROOT / ".lab")).resolve()
engine = create_engine(URL.create("sqlite", database=str(DATA / "server.sqlite3")),
                       connect_args={"timeout": 15, "check_same_thread": False})


@event.listens_for(engine, "connect")
def configure(connection, _):
    connection.execute("PRAGMA secure_delete=ON")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA journal_mode=WAL")


# Keep the old cost parameters and the existing database schema. The legacy
# verifier was a 64-byte hex digest; new verifiers are self-describing PHC strings.
PASSWORD_HASHER = scrypt.using(rounds=15, block_size=8, parallelism=1)


def password_hash(password, salt):
    return PASSWORD_HASHER.using(salt=bytes.fromhex(salt)).hash(password)


def legacy_password_verifier(verifier):
    return isinstance(verifier, str) and re.fullmatch(r"[0-9a-f]{128}", verifier) is not None


def verify_password(password, salt, verifier):
    try:
        if legacy_password_verifier(verifier):
            actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt),
                                    n=2**15, r=8, p=1, maxmem=64*1024*1024).hex()
            return hmac.compare_digest(actual, verifier)
        if isinstance(verifier, str) and verifier.startswith("$scrypt$ln=15,r=8,p=1$"):
            return PASSWORD_HASHER.verify(password, verifier)
    except (ValueError, TypeError):
        return False
    return False


def ensure_auxiliary_tables(db):
    """Create non-event operational and app-suggestion tables idempotently."""
    db.exec_driver_sql("""CREATE TABLE IF NOT EXISTS device_stop (
        device_id TEXT PRIMARY KEY REFERENCES device(id) ON DELETE CASCADE, at INTEGER NOT NULL)""")
    db.exec_driver_sql("""CREATE TABLE IF NOT EXISTS device_app (
        device_id TEXT NOT NULL REFERENCES device(id) ON DELETE CASCADE,
        exe_name TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        original_name TEXT NOT NULL DEFAULT '',
        renamed INTEGER NOT NULL DEFAULT 0,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        PRIMARY KEY(device_id, exe_name, sha256))""")
    db.exec_driver_sql("CREATE INDEX IF NOT EXISTS device_app_seen ON device_app(last_seen)")


def setup(password=None):
    DATA.mkdir(parents=True, exist_ok=True)
    with engine.begin() as db:
        db.exec_driver_sql("BEGIN IMMEDIATE")
        version = db.exec_driver_sql("PRAGMA user_version").scalar_one()
        if version > 8:
            raise RuntimeError("Cơ sở dữ liệu cần phiên bản máy chủ mới hơn")
        if version == 0:
            source = ROOT / "server/migrations/001_initial.sql"
            for statement in source.read_text().split(";"):
                if statement.strip():
                    db.exec_driver_sql(statement)
            db.exec_driver_sql("PRAGMA user_version=1")
        if version < 2:
            migration = ROOT / "server/migrations/002_agent.sql"
            for statement in migration.read_text().split(";"):
                if statement.strip():
                    db.exec_driver_sql(statement)
            db.exec_driver_sql("PRAGMA user_version=2")
        if version < 3:
            migration = ROOT / "server/migrations/003_family.sql"
            for statement in migration.read_text().split(";"):
                if statement.strip():
                    db.exec_driver_sql(statement)
            db.exec_driver_sql("PRAGMA user_version=3")
        from server.privacy import seal
        if version < 4:
            for row in db.exec_driver_sql("SELECT id,alias FROM child").all():
                db.exec_driver_sql("UPDATE child SET alias=? WHERE id=?",(seal(row.alias,"alias"),row.id))
            for row in db.exec_driver_sql("SELECT id,ip FROM audit").all():
                db.exec_driver_sql("UPDATE audit SET ip=? WHERE id=?",(seal(row.ip,"ip"),row.id))
            db.exec_driver_sql("ALTER TABLE parent ADD COLUMN role TEXT NOT NULL DEFAULT 'parent'")
            db.exec_driver_sql("PRAGMA user_version=4")
        if version < 5:
            source=ROOT/"server/migrations/005_tasks.sql"
            for statement in source.read_text().split(";"):
                if statement.strip():
                    db.exec_driver_sql(statement)
            db.exec_driver_sql("PRAGMA user_version=5")
        if version < 6:
            db.exec_driver_sql((ROOT/"server/migrations/006_two_factor.sql").read_text())
            db.exec_driver_sql("PRAGMA user_version=6")
        if version < 7:
            db.exec_driver_sql("ALTER TABLE audit ADD COLUMN command_ref TEXT")
            db.exec_driver_sql("CREATE UNIQUE INDEX audit_command ON audit(command_ref) WHERE command_ref IS NOT NULL")
            db.exec_driver_sql("PRAGMA user_version=7")
        if version < 8:
            migration = ROOT / "server/migrations/008_event_schema.sql"
            for statement in migration.read_text().split(";"):
                if statement.strip():
                    db.exec_driver_sql(statement)
            db.exec_driver_sql("PRAGMA user_version=8")
        ensure_auxiliary_tables(db)
        if not db.exec_driver_sql("SELECT 1 FROM parent LIMIT 1").first():
            if not password or len(password) < 10:
                raise ValueError("Mật khẩu phải có ít nhất 10 ký tự")
            salt = os.urandom(16).hex()
            db.exec_driver_sql("INSERT INTO parent(login,salt,verifier) VALUES(?,?,?)",
                               ("phuhuynh", salt, password_hash(password, salt)))
            policy = default_policy()
            db.exec_driver_sql("INSERT INTO child(parent_id,alias,policy) VALUES(1,?,?)",
                               (seal("Bé Demo","alias"), json.dumps(policy)))


def default_policy():
    return {"weekday_minutes":90,"weekend_minutes":120,"timezone":"Asia/Ho_Chi_Minh",
            "allowed_slots":[[True]*48 for _ in range(7)]}
