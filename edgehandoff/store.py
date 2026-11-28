import json, sqlite3
from contextlib import contextmanager

SCHEMA="""
CREATE TABLE IF NOT EXISTS claims(host TEXT PRIMARY KEY,holder TEXT,epoch INTEGER,lease_until INTEGER,challenge TEXT,status TEXT);
CREATE TABLE IF NOT EXISTS proofs(host TEXT,epoch INTEGER,challenge TEXT,at INTEGER,PRIMARY KEY(host,epoch));
CREATE TABLE IF NOT EXISTS delegations(id TEXT PRIMARY KEY,host TEXT,grantee TEXT,scope TEXT,until_ts INTEGER,revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY,owner TEXT,status TEXT,at INTEGER);
CREATE TABLE IF NOT EXISTS order_names(order_id TEXT,host TEXT,epoch INTEGER,PRIMARY KEY(order_id,host));
CREATE TABLE IF NOT EXISTS certificates(serial TEXT PRIMARY KEY,order_id TEXT,not_before INTEGER,expires INTEGER,status TEXT);
CREATE TABLE IF NOT EXISTS renewals(predecessor TEXT PRIMARY KEY,successor TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS gateways(id TEXT PRIMARY KEY,epoch INTEGER);
CREATE TABLE IF NOT EXISTS deployments(id TEXT PRIMARY KEY,serial TEXT,gateway TEXT,gateway_epoch INTEGER,at INTEGER);
CREATE TABLE IF NOT EXISTS backends(id TEXT PRIMARY KEY,healthy INTEGER,epoch INTEGER);
CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY,host TEXT,claim_epoch INTEGER,serial TEXT,gateway TEXT,old_backend TEXT,new_backend TEXT,old_epoch INTEGER,new_epoch INTEGER,stage INTEGER,status TEXT);
CREATE TABLE IF NOT EXISTS samples(id TEXT PRIMARY KEY,plan_id TEXT,stage INTEGER,at INTEGER,healthy INTEGER);
CREATE TABLE IF NOT EXISTS rollbacks(id TEXT PRIMARY KEY,plan_id TEXT,at INTEGER,status TEXT);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,subsystem TEXT,request_id TEXT UNIQUE,input TEXT,result TEXT);
CREATE TABLE IF NOT EXISTS access_blocks(id TEXT PRIMARY KEY,host TEXT,claim_epoch INTEGER,customer TEXT,start_at INTEGER,end_at INTEGER,byte_digest TEXT,byte_count INTEGER,gateway TEXT);
CREATE TABLE IF NOT EXISTS access_replicas(id TEXT PRIMARY KEY,block_id TEXT,site TEXT,object_key TEXT,version TEXT,digest TEXT,status TEXT);
CREATE TABLE IF NOT EXISTS erasure_tickets(id TEXT PRIMARY KEY,customer TEXT,host TEXT,before_at INTEGER,status TEXT);
CREATE TABLE IF NOT EXISTS hold_notices(id TEXT PRIMARY KEY,customer TEXT,host TEXT,start_at INTEGER,end_at INTEGER,issued_at INTEGER,status TEXT);
CREATE TABLE IF NOT EXISTS storage_objects(site TEXT,object_key TEXT,version TEXT,byte_digest TEXT,byte_count INTEGER,physical_state TEXT,PRIMARY KEY(site,object_key,version));
CREATE TABLE IF NOT EXISTS access_entries(id TEXT PRIMARY KEY,block_id TEXT,host TEXT,claim_epoch INTEGER,customer TEXT,start_at INTEGER,end_at INTEGER,byte_offset INTEGER,byte_length INTEGER,byte_digest TEXT,state TEXT);
CREATE TABLE IF NOT EXISTS gateway_segments(id TEXT PRIMARY KEY,host TEXT,claim_epoch INTEGER,start_at INTEGER,end_at INTEGER,byte_digest TEXT,byte_count INTEGER,state TEXT);
CREATE TABLE IF NOT EXISTS backup_copies(id TEXT PRIMARY KEY,block_id TEXT,location TEXT,byte_digest TEXT,byte_count INTEGER,state TEXT,custodian TEXT);
CREATE TABLE IF NOT EXISTS trusted_issuers(id TEXT PRIMARY KEY,label TEXT,valid_from INTEGER,valid_to INTEGER);
CREATE TABLE IF NOT EXISTS hold_validations(notice_id TEXT PRIMARY KEY,issuer_id TEXT,customer TEXT,host TEXT,start_at INTEGER,end_at INTEGER,case_ref TEXT,issued_at INTEGER,arrived_at INTEGER,release_doc TEXT,released_at INTEGER,verdict TEXT,reason TEXT);
CREATE TABLE IF NOT EXISTS entry_holds(entry_id TEXT,notice_id TEXT,case_ref TEXT,hold_start INTEGER,hold_end INTEGER,byte_offset INTEGER,byte_length INTEGER,PRIMARY KEY(entry_id,notice_id));
CREATE TABLE IF NOT EXISTS erasure_requests_meta(ticket_id TEXT PRIMARY KEY,customer TEXT,host TEXT,claim_epoch INTEGER,before_at INTEGER,requested_at INTEGER,case_ref TEXT,disposition TEXT);
CREATE TABLE IF NOT EXISTS erasure_scopes(ticket_id TEXT,entry_id TEXT,in_scope INTEGER,held INTEGER,byte_length INTEGER,byte_digest TEXT,PRIMARY KEY(ticket_id,entry_id));
CREATE TABLE IF NOT EXISTS storage_commands(id TEXT PRIMARY KEY,ticket_id TEXT,target_kind TEXT,target_id TEXT,site TEXT,object_key TEXT,version TEXT,byte_digest TEXT,command TEXT,state TEXT,sent_at INTEGER,ack_at INTEGER,note TEXT);
CREATE TABLE IF NOT EXISTS gateway_reports(id TEXT PRIMARY KEY,segment_id TEXT,ticket_id TEXT,at INTEGER,previous_state TEXT,reported_state TEXT,note TEXT);
CREATE TABLE IF NOT EXISTS resurrection_events(id TEXT PRIMARY KEY,site TEXT,object_key TEXT,version TEXT,byte_digest TEXT,detected_at INTEGER,ticket_id TEXT,corrected_proof_id TEXT);
CREATE TABLE IF NOT EXISTS erasure_proofs(id TEXT PRIMARY KEY,ticket_id TEXT,kind TEXT,revision INTEGER,supersedes TEXT,customer TEXT,host TEXT,claim_epoch INTEGER,issued_at INTEGER,payload_json TEXT);
CREATE TABLE IF NOT EXISTS hold_inventories(id TEXT PRIMARY KEY,ticket_id TEXT,revision INTEGER,supersedes TEXT,issued_at INTEGER,payload_json TEXT);
CREATE TABLE IF NOT EXISTS vault_objects(id TEXT PRIMARY KEY,ticket_id TEXT,source_block_id TEXT,object_key TEXT,site TEXT,version TEXT,byte_digest TEXT,byte_count INTEGER,state TEXT,custodian TEXT,created_at INTEGER);
"""

def connect(path):
    db=sqlite3.connect(path,isolation_level=None)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA busy_timeout=3000')
    db.executescript(SCHEMA)
    return db

@contextmanager
def tx(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        yield
        db.execute('COMMIT')
    except BaseException:
        db.execute('ROLLBACK')
        raise

def one(db,sql,args=()):
    row=db.execute(sql,args).fetchone()
    return dict(row) if row else None

def rows(db,sql,args=()):return [dict(r) for r in db.execute(sql,args)]

def execute(db,subsystem,step):
    from . import ownership,certificate,cutover,access_archive,object_storage,erasure
    module={'ownership':ownership,'certificate':certificate,'cutover':cutover,'archive':access_archive,'storage':object_storage,'erasure':erasure}[subsystem]
    with tx(db):
        old=one(db,'SELECT * FROM events WHERE request_id=?',(step['request_id'],))
        if old:
            if json.loads(old['input'])!=step or old['subsystem']!=subsystem:return {'decision':'request_conflict'}
            return json.loads(old['result'])
        result=module.run(db,step)
        db.execute('INSERT INTO events(subsystem,request_id,input,result) VALUES(?,?,?,?)',
                   (subsystem,step['request_id'],json.dumps(step,sort_keys=True),json.dumps(result,sort_keys=True)))
        return result

def replay(path):
    source=connect(path); target=connect(':memory:')
    original=rows(source,'SELECT subsystem,input,result FROM events ORDER BY seq')
    divergence=[]
    for i,item in enumerate(original,1):
        actual=execute(target,item['subsystem'],json.loads(item['input']))
        if actual!=json.loads(item['result']):divergence.append({'event':i,'kind':'decision'})
    tables=[r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT IN ('events','sqlite_sequence') ORDER BY name")]
    for table in tables:
        if [tuple(r) for r in source.execute(f'SELECT * FROM {table} ORDER BY rowid')]!=[tuple(r) for r in target.execute(f'SELECT * FROM {table} ORDER BY rowid')]:
            divergence.append({'table':table,'kind':'state'})
    source.close();target.close()
    return {'verified':not divergence,'events':len(original),'divergence':divergence}
