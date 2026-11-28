"""Real erasure workflow with legal-hold minimization and append-only proof.

A central ``deleted`` flag is never treated as physical deletion.  Every
location (object version, cross-site replica, gateway cache segment, backup)
keeps its own ledger state.  Proofs and hold inventories are insert-only:
mistakes are corrected by appending a new revision, never by rewriting a
previously issued certificate.
"""
import json

from . import object_storage
from .store import one, rows


def _proof_revision(db, ticket_id):
    row = one(db, 'SELECT COALESCE(MAX(revision),0) AS r FROM erasure_proofs WHERE ticket_id=?', (ticket_id,))
    return row['r'] + 1


def _inventory_revision(db, ticket_id):
    row = one(db, 'SELECT COALESCE(MAX(revision),0) AS r FROM hold_inventories WHERE ticket_id=?', (ticket_id,))
    return row['r'] + 1


def _append_proof(db, ticket_id, kind, supersedes, at, payload):
    revision = _proof_revision(db, ticket_id)
    proof_id = f'{ticket_id}-proof-r{revision}'
    db.execute('INSERT INTO erasure_proofs VALUES(?,?,?,?,?,?,?,?,?,?)',
               (proof_id, ticket_id, kind, revision, supersedes,
                payload['customer'], payload['host'], payload['claim_epoch'], at,
                json.dumps(payload, sort_keys=True, ensure_ascii=False)))
    return proof_id


def _append_inventory(db, ticket_id, at, payload):
    revision = _inventory_revision(db, ticket_id)
    inv_id = f'{ticket_id}-hold-r{revision}'
    db.execute('INSERT INTO hold_inventories VALUES(?,?,?,?,?,?)',
               (inv_id, ticket_id, revision,
                f'{ticket_id}-hold-r{revision - 1}' if revision > 1 else None, at,
                json.dumps(payload, sort_keys=True, ensure_ascii=False)))
    return inv_id


def _effective_holds(db, ticket_id, at):
    """Holds that were valid *at* time ``at`` — late releases cannot be backfilled."""
    return rows(db, """
        SELECT v.* FROM hold_validations v
        WHERE v.verdict='valid' AND v.arrived_at<=?
          AND (v.released_at IS NULL OR v.released_at>?)
          AND v.case_ref=(SELECT case_ref FROM erasure_requests_meta WHERE ticket_id=?)
    """, (at, at, ticket_id))


def _entry_is_held(db, entry, holds):
    matched = []
    for h in holds:
        if h['customer'] != entry['customer'] or h['host'] != entry['host']:
            continue
        lo = max(entry['start_at'], h['start_at'])
        hi = min(entry['end_at'], h['end_at'])
        if lo < hi:
            matched.append((h, lo, hi))
    return matched

def _resolve(db, ticket, at):
    candidates = rows(db, 'SELECT * FROM access_entries WHERE host=? ORDER BY id', (ticket['host'],))
    holds = _effective_holds(db, ticket['ticket_id'], at)
    in_scope, outside, held_ids = [], [], set()
    for entry in candidates:
        if entry['claim_epoch'] != ticket['claim_epoch']:
            outside.append({'entry_id': entry['id'], 'reason': 'ownership_epoch',
                            'entry_epoch': entry['claim_epoch'], 'ticket_epoch': ticket['claim_epoch']})
            continue
        if entry['customer'] != ticket['customer'] or entry['start_at'] >= ticket['before_at']:
            outside.append({'entry_id': entry['id'],
                            'reason': 'other_customer' if entry['customer'] != ticket['customer'] else 'outside_window',
                            'customer': entry['customer']})
            continue
        matched = _entry_is_held(db, entry, holds)
        is_held = bool(matched)
        if is_held:
            held_ids.add(entry['id'])
        db.execute('INSERT OR REPLACE INTO erasure_scopes VALUES(?,?,?,?,?,?)',
                   (ticket['ticket_id'], entry['id'], 1, int(is_held),
                    entry['byte_length'], entry['byte_digest']))
        in_scope.append({'entry_id': entry['id'], 'held': is_held, 'byte_length': entry['byte_length'],
                         'byte_digest': entry['byte_digest'], 'state': entry['state'],
                         'window': [entry['start_at'], entry['end_at']]})
    return in_scope, outside, held_ids, holds


def _ticket(db, ticket_id):
    ticket = one(db, 'SELECT * FROM erasure_requests_meta WHERE ticket_id=?', (ticket_id,))
    if not ticket:
        raise _Decision('unknown_ticket')
    return ticket


class _Decision(Exception):
    def __init__(self, decision, **extra):
        super().__init__(decision)
        self.decision = decision
        self.extra = extra


def _blocks_for(db, entries):
    return sorted({e['block_id'] for e in entries if e['block_id']})


def _verify_replicas(db, block_ids):
    """Every registered replica must still contain exactly the registered bytes."""
    replicas = rows(db, "SELECT * FROM access_replicas WHERE block_id IN (%s) AND status!='destroyed'"
                    % ','.join('?' * len(block_ids)), block_ids) if block_ids else []
    for rep in replicas:
        obj = one(db, 'SELECT physical_state,byte_digest FROM storage_objects WHERE site=? AND object_key=? AND version=?',
                  (rep['site'], rep['object_key'], rep['version']))
        if not obj:
            raise _Decision('replica_missing', replica=rep['id'])
        if obj['byte_digest'] != rep['digest']:
            raise _Decision('replica_digest_mismatch', replica=rep['id'],
                            expected=rep['digest'], observed=obj['byte_digest'])
    return replicas


def _matching_segments(db, ticket, block_digests):
    return rows(db, """
        SELECT * FROM gateway_segments
        WHERE host=? AND claim_epoch=? AND state NOT IN ('purged','destroyed')
          AND byte_digest IN (%s)
    """ % ','.join('?' * len(block_digests)),
                [ticket['host'], ticket['claim_epoch'], *block_digests]) if block_digests else []


def _command(db, **fields):
    db.execute('INSERT INTO storage_commands VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
               (fields['id'], fields['ticket_id'], fields['target_kind'], fields['target_id'],
                fields.get('site'), fields.get('object_key'), fields.get('version'),
                fields.get('byte_digest'), fields['command'], fields['state'],
                fields['sent_at'], fields.get('ack_at'), fields.get('note')))


def _sweep(db, ticket_id):
    ticket = one(db, 'SELECT * FROM erasure_requests_meta WHERE ticket_id=?', (ticket_id,))
    scope = rows(db, 'SELECT * FROM erasure_scopes WHERE ticket_id=? AND in_scope=1', (ticket_id,))
    if not scope:
        # The physical sweep must work even if no scope report was ever rendered.
        scope = [{'entry_id': e['id'], 'held': 0, 'byte_length': e['byte_length'],
                  'byte_digest': e['byte_digest']}
                 for e in rows(db, """SELECT * FROM access_entries
                    WHERE host=? AND customer=? AND claim_epoch=? AND start_at<?""",
                               (ticket['host'], ticket['customer'], ticket['claim_epoch'], ticket['before_at']))]
    entry_ids = [s['entry_id'] for s in scope]
    entry_digests = [s['byte_digest'] for s in scope]
    block_ids = [r[0] for r in db.execute(
        'SELECT DISTINCT block_id FROM access_entries WHERE id IN (%s)' % ','.join('?' * len(entry_ids)),
        entry_ids)] if entry_ids else []
    block_digests = [r[0] for r in db.execute(
        'SELECT DISTINCT byte_digest FROM access_blocks WHERE id IN (%s)' % ','.join('?' * len(block_ids)),
        block_ids)] if block_ids else []
    all_digests = sorted(set(entry_digests + block_digests))
    remaining = []
    if all_digests:
        placeholders = ','.join('?' * len(all_digests))
        for obj in rows(db, f'SELECT * FROM storage_objects WHERE byte_digest IN ({placeholders}) AND physical_state!=\'destroyed\'',
                        all_digests):
            vault = one(db, 'SELECT custodian,state FROM vault_objects WHERE site=? AND object_key=? AND version=?',
                        (obj['site'], obj['object_key'], obj['version']))
            remaining.append({'kind': 'object', 'site': obj['site'], 'object_key': obj['object_key'],
                              'version': obj['version'], 'physical_state': obj['physical_state'],
                              'vault_state': vault['state'] if vault else None,
                              'custodian': vault['custodian'] if vault else 'operator',
                              'byte_digest': obj['byte_digest'], 'byte_count': obj['byte_count']})
        for seg in rows(db, f'SELECT * FROM gateway_segments WHERE byte_digest IN ({placeholders}) AND state NOT IN (\'purged\',\'destroyed\')',
                        all_digests):
            remaining.append({'kind': 'gateway_segment', 'segment_id': seg['id'], 'state': seg['state'],
                              'byte_digest': seg['byte_digest'], 'byte_count': seg['byte_count']})
        for bak in rows(db, f'SELECT * FROM backup_copies WHERE byte_digest IN ({placeholders}) AND state!=\'destroyed\'',
                        all_digests):
            remaining.append({'kind': 'backup', 'backup_id': bak['id'], 'state': bak['state'],
                              'custodian': bak['custodian'], 'byte_digest': bak['byte_digest'],
                              'byte_count': bak['byte_count']})
    return ticket, scope, remaining


def run(db, step):
    try:
        return _run(db, step)
    except _Decision as d:
        result = {'decision': d.decision}
        result.update(d.extra)
        return result


def _run(db, step):
    op = step['op']

    if op == 'register_issuer':
        db.execute('INSERT INTO trusted_issuers VALUES(?,?,?,?)',
                   (step['id'], step['label'], step['valid_from'], step['valid_to']))
        return {'decision': 'issuer_registered'}

    if op == 'register_entry':
        db.execute('INSERT INTO access_entries VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                   (step['id'], step['block_id'], step['host'], step['claim_epoch'], step['customer'],
                    step['start_at'], step['end_at'], step['byte_offset'], step['byte_length'],
                    step['byte_digest'], 'registered'))
        return {'decision': 'entry_registered'}

    if op == 'register_gateway_segment':
        db.execute('INSERT INTO gateway_segments VALUES(?,?,?,?,?,?,?,?)',
                   (step['id'], step['host'], step['claim_epoch'], step['start_at'], step['end_at'],
                    step['byte_digest'], step['byte_count'], 'cached'))
        return {'decision': 'segment_registered'}

    if op == 'register_backup':
        db.execute('INSERT INTO backup_copies VALUES(?,?,?,?,?,?,?)',
                   (step['id'], step['block_id'], step['location'], step['byte_digest'],
                    step['byte_count'], 'present', step['custodian']))
        return {'decision': 'backup_registered'}

    if op == 'intake_hold':
        return _intake_hold(db, step)

    if op == 'release_hold':
        h = one(db, 'SELECT * FROM hold_validations WHERE notice_id=?', (step['notice_id'],))
        if not h:
            return {'decision': 'unknown_notice'}
        if h['verdict'] != 'valid':
            return {'decision': 'release_denied', 'reason': h['verdict']}
        if not step.get('release_doc'):
            return {'decision': 'release_denied', 'reason': 'missing_release_document'}
        if h['released_at'] is not None:
            return {'decision': 'already_released', 'released_at': h['released_at']}
        db.execute('UPDATE hold_validations SET release_doc=?,released_at=? WHERE notice_id=?',
                   (step['release_doc'], step['at'], step['notice_id']))
        return {'decision': 'released', 'notice_id': step['notice_id'], 'at': step['at']}

    if op == 'request':
        return _request(db, step)

    if op == 'resolve_scope':
        ticket = _ticket(db, step['ticket_id'])
        in_scope, outside, held_ids, holds = _resolve(db, ticket, step['at'])
        return {'decision': 'resolved', 'ticket_id': ticket['ticket_id'],
                'in_scope': in_scope, 'outside_scope': outside,
                'held_entry_ids': sorted(held_ids),
                'effective_notices': [h['notice_id'] for h in holds]}

    if op == 'submit_command':
        return _submit_command(db, step)

    if op == 'reconcile_command':
        return _reconcile_command(db, step)

    if op == 'gateway_purge_report':
        return _gateway_report(db, step)

    if op == 'reconcile_backup':
        return _reconcile_backup(db, step)

    if op == 'split_disposition':
        return _disposition(db, step, split=True)

    if op == 'quarantine_disposition':
        return _disposition(db, step, split=False)

    if op == 'destroy_held_fragment':
        return _destroy_held(db, step)

    if op == 'detect_resurrection':
        return _detect_resurrection(db, step)

    if op == 'correct_proof':
        ticket = _ticket(db, step['ticket_id'])
        latest = one(db, 'SELECT * FROM erasure_proofs WHERE ticket_id=? ORDER BY revision DESC LIMIT 1',
                     (step['ticket_id'],))
        payload = json.loads(latest['payload_json']) if latest else {}
        payload.setdefault('corrections', []).append(
            {'reason': step['reason'], 'at': step['at'], 'detail': step.get('detail', '')})
        proof_id = _append_proof(db, step['ticket_id'], 'correction',
                                 latest['id'] if latest else None, step['at'],
                                 {**payload, 'customer': ticket['customer'], 'host': ticket['host'],
                                  'claim_epoch': ticket['claim_epoch']})
        return {'decision': 'correction_appended', 'proof_id': proof_id,
                'original_proof_preserved': latest['id'] if latest else None}

    if op == 'issue_completion_proof':
        # A previously destroyed version may have been revived by the device
        # layer.  Detecting that before signing forces a correction instead of
        # issuing a completion certificate over bytes that are present again.
        detection = _detect_resurrection(db, step)
        if detection['decision'] == 'resurrection_recorded':
            return {'decision': 'completion_refused', 'reason': 'resurrection_recorded',
                    'correction_proof_id': detection['correction_proof_id']}
        ticket, scope, remaining = _sweep(db, step['ticket_id'])
        # Sealed legal-hold bytes mean physical deletion is not finished;
        # only another customer's retained copies and an explicitly quarantined
        # block are lawful remainders for a segmented certificate.
        unlawful = [r for r in remaining
                    if not (r['kind'] == 'object' and r.get('vault_state') in ('retained', 'quarantined'))
                    and not (r['kind'] == 'backup' and r.get('state') in ('present', 'quarantined'))]
        if remaining and unlawful:
            return {'decision': 'completion_refused', 'remaining': remaining}
        payload = _proof_payload(db, ticket, scope, remaining, step['at'], note='completion')
        proof_id = _append_proof(db, ticket['ticket_id'], 'segmented_completion', None, step['at'], payload)
        return {'decision': 'completion_issued', 'proof_id': proof_id, 'remaining_held': remaining}

    if op == 'ticket_proofs':
        return {'decision': 'proof_chain',
                'proofs': rows(db, 'SELECT id,kind,revision,supersedes,issued_at,payload_json FROM erasure_proofs WHERE ticket_id=? ORDER BY revision',
                               (step['ticket_id'],))}

    if op == 'sweep_remaining':
        ticket, scope, remaining = _sweep(db, step['ticket_id'])
        return {'decision': 'sweep', 'ticket_id': step['ticket_id'], 'remaining': remaining,
                'scope_bytes': sum(s['byte_length'] for s in scope)}

    raise ValueError(op)


def _intake_hold(db, step):
    issuer = one(db, 'SELECT * FROM trusted_issuers WHERE id=?', (step['issuer_id'],))
    arrived = step['arrived_at']
    if not issuer or not (issuer['valid_from'] <= arrived <= issuer['valid_to']):
        verdict, reason = 'untrusted_issuer', 'issuer_not_trusted_at_arrival'
    elif step['issued_at'] > arrived:
        verdict, reason = 'backdated', 'arrival_before_issuance'
    elif step.get('notice_expires_at') is not None and step['notice_expires_at'] < arrived:
        verdict, reason = 'expired', 'notice_expired_before_arrival'
    else:
        verdict, reason = 'valid', ''
    db.execute('INSERT INTO hold_validations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
               (step['id'], step['issuer_id'], step['customer'], step['host'], step['start_at'],
                step['end_at'], step['case_ref'], step['issued_at'], arrived, None, None, verdict, reason))
    if verdict != 'valid':
        return {'decision': 'hold_rejected', 'notice_id': step['id'], 'verdict': verdict, 'reason': reason}
    entries = [e for e in rows(db, "SELECT * FROM access_entries WHERE customer=? AND host=? AND state!='destroyed'",
                               (step['customer'], step['host']))
               if max(e['start_at'], step['start_at']) < min(e['end_at'], step['end_at'])]
    if not entries:
        db.execute("UPDATE hold_validations SET verdict='late_notice',reason='no_surviving_bytes_in_window' WHERE notice_id=?",
                   (step['id'],))
        return {'decision': 'hold_rejected', 'notice_id': step['id'], 'verdict': 'late_notice',
                'reason': 'no_surviving_bytes_in_window'}
    attached = []
    for e in entries:
        lo = max(e['start_at'], step['start_at'])
        hi = min(e['end_at'], step['end_at'])
        fraction = e['byte_length'] * (hi - lo) // max(1, e['end_at'] - e['start_at'])
        db.execute('INSERT OR REPLACE INTO entry_holds VALUES(?,?,?,?,?,?,?)',
                   (e['id'], step['id'], step['case_ref'], lo, hi, e['byte_offset'], fraction))
        attached.append({'entry_id': e['id'], 'window': [lo, hi], 'byte_length': fraction})
    return {'decision': 'hold_valid', 'notice_id': step['id'], 'attached': attached}


def _request(db, step):
    claim = one(db, 'SELECT * FROM claims WHERE host=?', (step['host'],))
    if not claim:
        return {'decision': 'unknown_host'}
    # The requester must own the exact ownership generation named on the ticket.
    # A later holder of the same host can neither erase the old holder's bytes
    # nor be granted a ticket against an epoch they did not hold.
    if claim['holder'] != step['customer'] or claim['epoch'] != step['claim_epoch']:
        return {'decision': 'ownership_mismatch', 'claim_holder': claim['holder'], 'claim_epoch': claim['epoch']}
    if claim['status'] != 'verified' or claim['lease_until'] < step['at']:
        return {'decision': 'ownership_unavailable'}
    # The requested time window may reach back into logs produced under an
    # earlier ownership generation.  The current holder never held those
    # bytes, so a ticket spanning a foreign epoch must be refused rather than
    # silently deleting (or silently missing) the previous holder's copies.
    # Other customers' logs from the same generation are simply out of scope.
    foreign_epoch = rows(db, """SELECT id,claim_epoch,customer FROM access_entries
        WHERE host=? AND start_at<? AND claim_epoch!=?""",
                         (step['host'], step['before_at'], step['claim_epoch']))
    if foreign_epoch:
        return {'decision': 'ownership_mismatch', 'foreign_entries': foreign_epoch}
    if one(db, 'SELECT 1 FROM erasure_requests_meta WHERE ticket_id=?', (step['ticket_id'],)):
        return {'decision': 'duplicate_ticket'}
    # Mirror the legacy ticket so existing archive reports keep working,
    # but its status never drives any physical-deletion proof.
    db.execute('INSERT OR IGNORE INTO erasure_tickets VALUES(?,?,?,?,?)',
               (step['ticket_id'], step['customer'], step['host'], step['before_at'], 'pending'))
    db.execute('INSERT INTO erasure_requests_meta VALUES(?,?,?,?,?,?,?,?)',
               (step['ticket_id'], step['customer'], step['host'], step['claim_epoch'],
                step['before_at'], step['at'], step['case_ref'], None))
    return {'decision': 'request_recorded', 'ticket_id': step['ticket_id']}


def _submit_command(db, step):
    if step.get('object_key'):
        obj = one(db, 'SELECT physical_state,byte_digest FROM storage_objects WHERE site=? AND object_key=? AND version=?',
                  (step['site'], step['object_key'], step['version']))
        if not obj:
            return {'decision': 'unknown_object'}
        if obj['byte_digest'] != step['byte_digest']:
            return {'decision': 'digest_mismatch', 'expected': obj['byte_digest'], 'submitted': step['byte_digest']}
    if one(db, 'SELECT 1 FROM storage_commands WHERE id=?', (step['id'],)):
        return {'decision': 'duplicate_command'}
    _command(db, id=step['id'], ticket_id=step['ticket_id'], target_kind=step['target_kind'],
             target_id=step['target_id'], site=step.get('site'), object_key=step.get('object_key'),
             version=step.get('version'), byte_digest=step.get('byte_digest'),
             command=step['command'], state='submitted', sent_at=step['at'])
    return {'decision': 'command_submitted', 'command_id': step['id']}


def _reconcile_command(db, step):
    cmd = one(db, 'SELECT * FROM storage_commands WHERE id=?', (step['id'],))
    if not cmd:
        return {'decision': 'unknown_command'}
    if cmd['state'] in ('acked', 'reconciled_destroyed'):
        return {'decision': 'already_reclaimed', 'state': cmd['state']}
    if 'observed_state' in step:
        observed = step['observed_state']
    elif cmd['target_kind'] == 'object':
        obj = one(db, 'SELECT physical_state FROM storage_objects WHERE site=? AND object_key=? AND version=?',
                  (cmd['site'], cmd['object_key'], cmd['version']))
        observed = obj['physical_state'] if obj else 'missing'
    else:
        return {'decision': 'reconcile_unsupported'}
    # Re-claim what already happened.  We never blindly re-issue a destroy:
    # a still-present object requires a fresh, digest-verified command.
    if cmd['command'] == 'destroy' and observed in ('destroyed', 'missing'):
        db.execute("UPDATE storage_commands SET state='reconciled_destroyed',ack_at=?,note='reclaimed_lost_ack' WHERE id=?",
                   (step['at'], step['id']))
        if cmd['target_kind'] == 'object':
            db.execute("UPDATE access_replicas SET status='destroyed' WHERE site=? AND object_key=? AND version=?",
                       (cmd['site'], cmd['object_key'], cmd['version']))
        return {'decision': 'reclaimed', 'command_id': step['id'], 'observed': observed}
    db.execute('UPDATE storage_commands SET note=? WHERE id=?',
               (f'observed_{observed}_at_{step["at"]}', step['id']))
    return {'decision': 'still_present', 'command_id': step['id'], 'observed': observed,
            'required': 'fresh_digest_verified_command'}


def _gateway_report(db, step):
    seg = one(db, 'SELECT * FROM gateway_segments WHERE id=?', (step['segment_id'],))
    if not seg:
        return {'decision': 'unknown_segment'}
    previous = seg['state']
    db.execute('INSERT INTO gateway_reports VALUES(?,?,?,?,?,?,?)',
               (step['id'], step['segment_id'], step['ticket_id'], step['at'], previous,
                step['reported_state'], step.get('note', '')))
    if step['reported_state'] == 'purged' and previous != 'purged':
        db.execute("UPDATE gateway_segments SET state='purged' WHERE id=?", (step['segment_id'],))
    return {'decision': 'segment_purged' if step['reported_state'] == 'purged' else 'report_recorded',
            'segment_id': step['segment_id'], 'previous_state': previous,
            'reported_state': step['reported_state']}


def _reconcile_backup(db, step):
    bak = one(db, 'SELECT * FROM backup_copies WHERE id=?', (step['backup_id'],))
    if not bak:
        return {'decision': 'unknown_backup'}
    if bak['byte_digest'] != step['byte_digest']:
        return {'decision': 'digest_mismatch', 'expected': bak['byte_digest'], 'submitted': step['byte_digest']}
    db.execute('UPDATE backup_copies SET state=?,custodian=? WHERE id=?',
               (step['observed_state'], step['custodian'], step['backup_id']))
    cmd = one(db, "SELECT * FROM storage_commands WHERE target_kind='backup' AND target_id=? AND state='submitted'",
              (step['backup_id'],))
    if cmd and step['observed_state'] in ('destroyed', 'quarantined', 'sealed'):
        db.execute("UPDATE storage_commands SET state=CASE WHEN ?='destroyed' THEN 'reconciled_destroyed' ELSE 'acked' END,ack_at=?,note='backup_reconciled' WHERE id=?",
                   (step['observed_state'], step['at'], cmd['id']))
    return {'decision': 'backup_reconciled', 'backup_id': step['backup_id'], 'state': step['observed_state'],
            'custodian': step['custodian']}


def _proof_payload(db, ticket, scope, remaining, at, note):
    destroyed, held, quarantined = [], [], []
    for r in remaining:
        state = r.get('physical_state', r.get('state'))
        if state == 'sealed':
            held.append(r)
        elif state == 'quarantined':
            quarantined.append(r)
    return {
        'customer': ticket['customer'], 'host': ticket['host'], 'claim_epoch': ticket['claim_epoch'],
        'issued_at': at, 'note': note,
        'scope': [{'entry_id': s['entry_id'], 'held': bool(s['held']), 'byte_length': s['byte_length'],
                   'byte_digest': s['byte_digest']} for s in scope],
        'destroyed_locations': [c for c in rows(db,
            "SELECT target_kind,target_id,site,object_key,version,state FROM storage_commands WHERE ticket_id=? AND state IN ('acked','reconciled_destroyed')",
            (ticket['ticket_id'],))],
        'retained_under_hold': held,
        'quarantined_pending': quarantined,
    }


def _inventory_payload(db, ticket, entries, holds, at):
    items = []
    for h in holds:
        attached = rows(db, 'SELECT * FROM entry_holds WHERE notice_id=?', (h['notice_id'],))
        items.append({'notice_id': h['notice_id'], 'issuer_id': h['issuer_id'], 'case_ref': h['case_ref'],
                      'window': [h['start_at'], h['end_at']], 'arrived_at': h['arrived_at'],
                      'issued_at': h['issued_at'], 'release_doc': h['release_doc'],
                      'released_at': h['released_at'],
                      'min_bytes': [{'entry_id': a['entry_id'], 'byte_offset': a['byte_offset'],
                                     'byte_length': a['byte_length'], 'window': [a['hold_start'], a['hold_end']]}
                                    for a in attached]})
    return {'customer': ticket['customer'], 'host': ticket['host'], 'claim_epoch': ticket['claim_epoch'],
            'issued_at': at, 'items': items}


def _disposition(db, step, split):
    ticket = _ticket(db, step['ticket_id'])
    if ticket['disposition']:
        return {'decision': 'disposition_conflict', 'existing': ticket['disposition']}
    in_scope, outside, held_ids, holds = _resolve(db, ticket, step['at'])
    if not in_scope:
        return {'decision': 'empty_scope'}
    block_ids = _blocks_for(db, rows(db, 'SELECT * FROM erasure_scopes s JOIN access_entries e ON e.id=s.entry_id WHERE s.ticket_id=? AND s.in_scope=1',
                                     (step['ticket_id'],)))
    replicas = _verify_replicas(db, block_ids)
    block_digests = [r['byte_digest'] for r in
                     rows(db, f'SELECT DISTINCT byte_digest FROM access_blocks WHERE id IN ({",".join("?" * len(block_ids))})',
                          block_ids)] if block_ids else []
    segments = _matching_segments(db, ticket, block_digests)
    backups = rows(db, f'SELECT * FROM backup_copies WHERE block_id IN ({",".join("?" * len(block_ids))})',
                   block_ids) if block_ids else []
    scope_entries = rows(db, 'SELECT e.* FROM erasure_scopes s JOIN access_entries e ON e.id=s.entry_id WHERE s.ticket_id=? AND s.in_scope=1',
                         (step['ticket_id'],))
    other_entries = rows(db, 'SELECT * FROM access_entries WHERE block_id IN (%s) AND customer!=?'
                         % ','.join('?' * len(block_ids)), [*block_ids, ticket['customer']]) if block_ids else []
    destroyed_cmds, new_objects = [], []

    def store_obj(site, key, version, digest, count, state):
        db.execute('INSERT OR REPLACE INTO storage_objects VALUES(?,?,?,?,?,?)',
                   (site, key, version, digest, count, state))
        new_objects.append((site, key, version))

    if split:
        # 1. Re-partition the shared compressed block into independent per-customer objects.
        for entry in scope_entries + other_entries:
            key = f'access/split/{step["ticket_id"]}/{entry["id"]}'
            for site in sorted({r['site'] for r in replicas}):
                store_obj(site, key, 'v3', entry['byte_digest'], entry['byte_length'], 'present')
                if entry['customer'] != ticket['customer']:
                    db.execute('INSERT INTO vault_objects VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                               (f'{step["ticket_id"]}-retained-{site}-{entry["id"]}', step['ticket_id'],
                                entry['block_id'], key, site, 'v3', entry['byte_digest'],
                                entry['byte_length'], 'retained', f'customer-{entry["customer"]}', step['at']))
        # 2. Seal only the minimal held fragments.  Each notice gets its own
        # sealed object key so releasing one never physically removes another
        # notice's evidence.
        for entry in [e for e in scope_entries if e['id'] in held_ids]:
            for h, lo, hi in _entry_is_held(db, entry, holds):
                frag_len = entry['byte_length'] * (hi - lo) // max(1, entry['end_at'] - entry['start_at'])
                key = f'vault/{step["ticket_id"]}/held/{h["notice_id"]}/{entry["id"]}'
                for site in sorted({r['site'] for r in replicas}):
                    store_obj(site, key, 'v1', entry['byte_digest'], frag_len, 'sealed')
                    db.execute('INSERT OR REPLACE INTO vault_objects VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                               (f'{step["ticket_id"]}-held-{h["notice_id"]}-{site}-{entry["id"]}', step['ticket_id'],
                                entry['block_id'], key, site, 'v1', entry['byte_digest'], frag_len,
                                'sealed', 'legal-hold-custodian', step['at']))
                    _command(db, id=f'{step["ticket_id"]}-seal-{h["notice_id"]}-{site}-{entry["id"]}',
                             ticket_id=step['ticket_id'], target_kind='object', target_id=entry['id'],
                             site=site, object_key=key,
                             version='v1', byte_digest=entry['byte_digest'], command='seal',
                             state='acked', sent_at=step['at'], ack_at=step['at'])
        # 3. Destroy the requesting customer's un-held split objects and every original block version.
        for entry in [e for e in scope_entries if e['id'] not in held_ids]:
            key = f'access/split/{step["ticket_id"]}/{entry["id"]}'
            for site in sorted({r['site'] for r in replicas}):
                object_storage.run(db, {'op': 'destroy', 'site': site, 'object_key': key, 'version': 'v3'})
                _command(db, id=f'{step["ticket_id"]}-split-destroy-{site}-{entry["id"]}',
                         ticket_id=step['ticket_id'], target_kind='object', target_id=entry['id'],
                         site=site, object_key=key, version='v3', byte_digest=entry['byte_digest'],
                         command='destroy', state='acked', sent_at=step['at'], ack_at=step['at'])
                destroyed_cmds.append(entry['id'])
                db.execute("UPDATE access_entries SET state='destroyed' WHERE id=?", (entry['id'],))
        # The held entry's own re-partitioned object is removed: only the sealed
        # minimal fragment in the vault may carry those bytes.
        for entry in [e for e in scope_entries if e['id'] in held_ids]:
            key = f'access/split/{step["ticket_id"]}/{entry["id"]}'
            for site in sorted({r['site'] for r in replicas}):
                object_storage.run(db, {'op': 'destroy', 'site': site, 'object_key': key, 'version': 'v3'})
                _command(db, id=f'{step["ticket_id"]}-heldsplit-destroy-{site}-{entry["id"]}',
                         ticket_id=step['ticket_id'], target_kind='object', target_id=entry['id'],
                         site=site, object_key=key, version='v3', byte_digest=entry['byte_digest'],
                         command='destroy', state='acked', sent_at=step['at'], ack_at=step['at'])
            db.execute("UPDATE access_entries SET state='sealed_held' WHERE id=?", (entry['id'],))
        for rep in replicas:
            object_storage.run(db, {'op': 'destroy', 'site': rep['site'],
                                    'object_key': rep['object_key'], 'version': rep['version']})
            _command(db, id=f'{step["ticket_id"]}-orig-{rep["id"]}', ticket_id=step['ticket_id'],
                     target_kind='object', target_id=rep['id'], site=rep['site'],
                     object_key=rep['object_key'], version=rep['version'], byte_digest=rep['digest'],
                     command='destroy', state='acked', sent_at=step['at'], ack_at=step['at'])
            db.execute("UPDATE access_replicas SET status='destroyed' WHERE id=?", (rep['id'],))
        for seg in segments:
            db.execute("UPDATE gateway_segments SET state='purged' WHERE id=?", (seg['id'],))
            db.execute('INSERT INTO gateway_reports VALUES(?,?,?,?,?,?,?)',
                       (f'{step["ticket_id"]}-gw-{seg["id"]}', seg['id'], step['ticket_id'], step['at'],
                        seg['state'], 'purged', 'purged_in_split_disposition'))
        for bak in backups:
            # Backups are re-partitioned too: held fragment sealed, other customer retained, rest destroyed.
            db.execute("UPDATE backup_copies SET state='destroyed' WHERE id=?", (bak['id'],))
            for entry in [e for e in scope_entries if e['id'] in held_ids]:
                db.execute('INSERT INTO backup_copies VALUES(?,?,?,?,?,?,?)',
                           (f'{bak["id"]}-held-{entry["id"]}', bak['block_id'], bak['location'],
                            entry['byte_digest'], entry['byte_length'], 'sealed', 'legal-hold-custodian'))
            for entry in other_entries:
                db.execute('INSERT INTO backup_copies VALUES(?,?,?,?,?,?,?)',
                           (f'{bak["id"]}-retained-{entry["id"]}', bak['block_id'], bak['location'],
                            entry['byte_digest'], entry['byte_length'], 'present',
                            f'customer-{entry["customer"]}'))
        db.execute("UPDATE erasure_requests_meta SET disposition='split' WHERE ticket_id=?",
                   (step['ticket_id'],))
        kind = 'segmented_partial'
    else:
        # Device cannot safely split: isolate the whole block, revoke ordinary access.
        for rep in replicas:
            object_storage.run(db, {'op': 'quarantine', 'site': rep['site'],
                                    'object_key': rep['object_key'], 'version': rep['version']})
            db.execute("UPDATE access_replicas SET status='quarantined' WHERE id=?", (rep['id'],))
            db.execute('INSERT INTO vault_objects VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                       (f'{step["ticket_id"]}-vault-{rep["id"]}', step['ticket_id'], rep['block_id'],
                        rep['object_key'], rep['site'], rep['version'], rep['digest'], 200,
                        'quarantined', 'restricted-vault', step['at']))
            _command(db, id=f'{step["ticket_id"]}-quar-{rep["id"]}', ticket_id=step['ticket_id'],
                     target_kind='object', target_id=rep['id'], site=rep['site'],
                     object_key=rep['object_key'], version=rep['version'], byte_digest=rep['digest'],
                     command='quarantine', state='acked', sent_at=step['at'], ack_at=step['at'])
        for seg in segments:
            db.execute("UPDATE gateway_segments SET state='quarantined' WHERE id=?", (seg['id'],))
        for bak in backups:
            db.execute("UPDATE backup_copies SET state='quarantined',custodian='restricted-vault' WHERE id=?",
                       (bak['id'],))
        for entry in scope_entries:
            db.execute("UPDATE access_entries SET state='quarantined_pending' WHERE id=?", (entry['id'],))
        db.execute("UPDATE erasure_requests_meta SET disposition='quarantine' WHERE ticket_id=?",
                   (step['ticket_id'],))
        kind = 'quarantine_pending'

    ticket = one(db, 'SELECT * FROM erasure_requests_meta WHERE ticket_id=?', (step['ticket_id'],))
    scope = rows(db, 'SELECT * FROM erasure_scopes WHERE ticket_id=?', (step['ticket_id'],))
    _, _, remaining = _sweep(db, step['ticket_id'])
    payload = _proof_payload(db, ticket, scope, remaining, step['at'],
                             note='split_disposition' if split else 'quarantine_disposition')
    payload['outside_scope'] = outside
    payload['new_object_versions'] = [{'site': s, 'object_key': k, 'version': v} for s, k, v in new_objects]
    proof_id = _append_proof(db, step['ticket_id'], kind, None, step['at'], payload)
    inv_id = _append_inventory(db, step['ticket_id'], step['at'],
                               _inventory_payload(db, ticket, scope_entries, holds, step['at']))
    return {'decision': 'split_complete' if split else 'quarantined_pending',
            'ticket_id': step['ticket_id'], 'proof_id': proof_id, 'inventory_id': inv_id,
            'held_entry_ids': sorted(held_ids), 'outside_scope': outside,
            'destroyed_entry_ids': sorted(set(destroyed_cmds)), 'remaining': remaining}


def _destroy_held(db, step):
    ticket = _ticket(db, step['ticket_id'])
    h = one(db, 'SELECT * FROM hold_validations WHERE notice_id=?', (step['notice_id'],))
    if not h or h['verdict'] != 'valid':
        return {'decision': 'hold_not_effective', 'notice_id': step['notice_id']}
    if h['released_at'] is None or not h['release_doc']:
        return {'decision': 'hold_not_released'}
    destroyed = []
    held_entry_ids = [r[0] for r in db.execute(
        'SELECT DISTINCT entry_id FROM entry_holds WHERE notice_id=?', (step['notice_id'],))]
    held_block_ids = [r[0] for r in db.execute(
        'SELECT DISTINCT block_id FROM access_entries WHERE id IN (%s)' % ','.join('?' * len(held_entry_ids)),
        held_entry_ids)] if held_entry_ids else []
    for entry_id in held_entry_ids:
        key = f'access/split/{step["ticket_id"]}/{entry_id}'
        for obj in rows(db, "SELECT * FROM storage_objects WHERE object_key=? AND physical_state!='destroyed'",
                        (key,)):
            object_storage.run(db, {'op': 'destroy', 'site': obj['site'],
                                    'object_key': key, 'version': obj['version']})
            _command(db, id=f'{step["ticket_id"]}-postrelease-{obj["site"]}-{entry_id}',
                     ticket_id=step['ticket_id'], target_kind='object', target_id=entry_id,
                     site=obj['site'], object_key=key, version=obj['version'],
                     byte_digest=obj['byte_digest'], command='destroy', state='acked',
                     sent_at=step['at'], ack_at=step['at'])
            destroyed.append(f'{obj["site"]}:{key}:{obj["version"]}')
    # Only vault rows created for THIS notice may be destroyed.  Fragments
    # sealed for another still-effective notice survive the release.
    if held_block_ids:
        block_ph = ','.join('?' * len(held_block_ids))
        targets = rows(db, f"""SELECT * FROM vault_objects
            WHERE state IN ('sealed','quarantined')
              AND (id LIKE ? OR (ticket_id=? AND state='quarantined'
                                  AND source_block_id IN ({block_ph})))""",
                        [f'{step["ticket_id"]}-held-{step["notice_id"]}-%',
                         step['ticket_id'], *held_block_ids])
    else:
        targets = []
    for v in targets:
        object_storage.run(db, {'op': 'destroy', 'site': v['site'],
                                'object_key': v['object_key'], 'version': v['version']})
        db.execute("UPDATE vault_objects SET state='destroyed' WHERE id=?", (v['id'],))
        _command(db, id=f'{step["ticket_id"]}-held-destroy-{v["id"]}', ticket_id=step['ticket_id'],
                 target_kind='vault', target_id=v['id'], site=v['site'], object_key=v['object_key'],
                 version=v['version'], byte_digest=v['byte_digest'], command='destroy',
                 state='acked', sent_at=step['at'], ack_at=step['at'])
        destroyed.append(v['id'])
    db.execute("UPDATE access_entries SET state='destroyed' WHERE id IN (SELECT entry_id FROM entry_holds WHERE notice_id=?)",
               (step['notice_id'],))
    held_digests = [r[0] for r in db.execute(
        'SELECT DISTINCT byte_digest FROM access_entries WHERE id IN (%s)' % ','.join('?' * len(held_entry_ids)),
        held_entry_ids)] if held_entry_ids else []
    if held_digests:
        sealed_backups = rows(db,
            'SELECT * FROM backup_copies WHERE state=\'sealed\' AND byte_digest IN (%s)'
            % ','.join('?' * len(held_digests)), held_digests)
        for bak in sealed_backups:
            db.execute("UPDATE backup_copies SET state='destroyed',custodian='operator' WHERE id=?", (bak['id'],))
    _, scope, remaining = _sweep(db, step['ticket_id'])
    payload = _proof_payload(db, ticket, scope, remaining, step['at'], note='post_release_destruction')
    proof_id = _append_proof(db, step['ticket_id'], 'segmented_completion', None, step['at'], payload)
    inv_id = _append_inventory(db, step['ticket_id'], step['at'],
                               _inventory_payload(db, ticket, [], [h], step['at']))
    return {'decision': 'held_fragment_destroyed', 'destroyed': destroyed,
            'proof_id': proof_id, 'inventory_id': inv_id, 'remaining': remaining}


def _detect_resurrection(db, step):
    ticket = _ticket(db, step['ticket_id'])
    scope = rows(db, 'SELECT * FROM erasure_scopes WHERE ticket_id=? AND in_scope=1', (step['ticket_id'],))
    if not scope:
        scope = [{'entry_id': e['id'], 'byte_digest': e['byte_digest']}
                 for e in rows(db, """SELECT * FROM access_entries
                    WHERE host=? AND customer=? AND claim_epoch=? AND start_at<?""",
                               (ticket['host'], ticket['customer'], ticket['claim_epoch'], ticket['before_at']))]
    entry_ids = [s['entry_id'] for s in scope]
    if not entry_ids:
        return {'decision': 'empty_scope'}
    block_ids = [r[0] for r in db.execute(
        'SELECT DISTINCT block_id FROM access_entries WHERE id IN (%s)' % ','.join('?' * len(entry_ids)),
        entry_ids)]
    block_digests = [r[0] for r in db.execute(
        'SELECT DISTINCT byte_digest FROM access_blocks WHERE id IN (%s)' % ','.join('?' * len(block_ids)),
        block_ids)] if block_ids else []
    digests = sorted(set([s['byte_digest'] for s in scope] + block_digests))
    placeholders = ','.join('?' * len(digests))
    revived = rows(db, f"""
        SELECT o.* FROM storage_objects o
        JOIN storage_commands c ON c.site=o.site AND c.object_key=o.object_key AND c.version=o.version
        WHERE o.byte_digest IN ({placeholders}) AND o.physical_state='present'
          AND c.ticket_id=? AND c.state IN ('acked','reconciled_destroyed') AND c.command='destroy'
    """, [*digests, step['ticket_id']])
    # Re-detection must not duplicate events for a revival already recorded.
    known = {r['id'] for r in rows(db, 'SELECT id FROM resurrection_events WHERE ticket_id=?',
                                   (step['ticket_id'],))}
    events, correction_targets = [], []
    seq = len(known)
    for obj in revived:
        event_id = f'{step["ticket_id"]}-rev-{seq + 1}'
        if event_id in known:
            continue
        seq += 1
        db.execute('INSERT INTO resurrection_events VALUES(?,?,?,?,?,?,?,?)',
                   (event_id, obj['site'], obj['object_key'], obj['version'], obj['byte_digest'],
                    step['at'], step['ticket_id'], None))
        events.append(event_id)
        correction_targets.append(obj)
    if not events:
        return {'decision': 'no_resurrection'}
    latest = one(db, 'SELECT * FROM erasure_proofs WHERE ticket_id=? ORDER BY revision DESC LIMIT 1',
                 (step['ticket_id'],))
    payload = json.loads(latest['payload_json'])
    payload.setdefault('corrections', []).append({
        'reason': 'object_version_resurrected', 'at': step['at'],
        'revived': [{'site': o['site'], 'object_key': o['object_key'], 'version': o['version'],
                     'byte_digest': o['byte_digest']} for o in correction_targets],
        'detail': 'original certificate preserved; physical bytes present again, re-deletion required'})
    proof_id = _append_proof(db, step['ticket_id'], 'correction', latest['id'], step['at'], payload)
    for event_id in events:
        db.execute('UPDATE resurrection_events SET corrected_proof_id=? WHERE id=?', (proof_id, event_id))
    return {'decision': 'resurrection_recorded', 'events': events, 'correction_proof_id': proof_id,
            'original_proof_preserved': latest['id']}
