"""Generate an isolated browser-test tenant in a new temporary database."""
import os, sys, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'backend'))
from app.db import migrate, connect, database_path, transaction
from app.auth import create_user
db_path=database_path()
if db_path.exists():
    raise RuntimeError("Browser test requires a new database")
migrate(db_path)
now=int(time.time())
with connect(db_path) as db:
    create_user(db,'test-tenant','analyst@example.test',os.environ['TEST_PASSWORD'],'soc_manager')
    with transaction(db):
        db.execute('INSERT INTO cases (tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',('test-tenant','case-431','Unusual device authentication','high','escalated','inconclusive','The observed device sign-in requires independent verification.','training-device','test-sensor',now,now,None))
        db.execute('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)',('test-tenant','event-18','case-431','test-sensor','authentication','Successful sign-in from a previously unseen device.',now))
        db.execute("INSERT INTO evidence_techniques VALUES ('test-tenant','event-18','T1078')")
        db.execute('INSERT INTO events (tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)',('test-tenant','case-431','triage_completed','The analyst recorded its triage assessment.',now))
        db.execute('INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)',('test-tenant','triage-1','case-431','triage','Authentication triage','An unfamiliar device was observed. See the cited authentication event.','["event-18"]',now))

    from app.links import issue
    with transaction(db):
        print(issue(db,"test-tenant","new-user@example.test","viewer","invite",now))
