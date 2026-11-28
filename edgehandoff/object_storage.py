from .store import one


def _update(db, key, state):
    db.execute('UPDATE storage_objects SET physical_state=? WHERE site=? AND object_key=? AND version=?',
               (state, *key))
    return db.execute('SELECT changes()').fetchone()[0]


def run(db, step):
    op = step['op']
    key = (step['site'], step['object_key'], step['version'])
    if op == 'put':
        db.execute('INSERT INTO storage_objects VALUES(?,?,?,?,?,?)',
                   (*key, step['byte_digest'], step['byte_count'], 'present'))
        return {'decision': 'stored'}
    if op == 'destroy':
        return {'decision': 'destroyed' if _update(db, key, 'destroyed') else 'missing'}
    if op == 'quarantine':
        return {'decision': 'quarantined' if _update(db, key, 'quarantined') else 'missing'}
    if op == 'seal':
        return {'decision': 'sealed' if _update(db, key, 'sealed') else 'missing'}
    if op == 'resurrect':
        # A destroyed version reappearing is a real-world version-revival event;
        # only the registered digest is accepted back so foreign bytes cannot
        # masquerade as the evidence object.
        obj = one(db, 'SELECT byte_digest FROM storage_objects WHERE site=? AND object_key=? AND version=?', key)
        if not obj:
            return {'decision': 'missing'}
        if obj['byte_digest'] != step['byte_digest']:
            return {'decision': 'digest_mismatch'}
        _update(db, key, 'present')
        return {'decision': 'resurrected'}
    if op == 'inspect':
        obj = one(db, 'SELECT byte_digest,byte_count,physical_state FROM storage_objects WHERE site=? AND object_key=? AND version=?', key)
        return {'decision': 'observed', 'object': obj} if obj else {'decision': 'missing'}
    raise ValueError(op)
