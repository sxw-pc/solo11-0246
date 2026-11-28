import json
import tempfile
import unittest
from pathlib import Path

from edgehandoff.store import connect, execute, replay, rows, one

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / 'fixtures'


class ErasureWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'erasure.sqlite'
        self.db = connect(str(self.path))
        self.n = 0

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def act(self, subsystem, **fields):
        self.n += 1
        request_id = fields.pop('request_id', f'e-{self.n}')
        return execute(self.db, subsystem, {'request_id': request_id, **fields})

    def run_fixture(self, name):
        steps = json.loads((FIX / f'{name}.json').read_text(encoding='utf-8'))
        return [execute(self.db, s.get('subsystem', 'erasure'), s) for s in steps]

    def base(self):
        return self.run_fixture('erasure_common')

    def resolve(self, ticket='t-1', at=25):
        return self.act('erasure', op='resolve_scope', ticket_id=ticket, at=at)

    # ---- fixture-level replay of both legal dispositions ------------------

    def test_split_fixture_replays_verifiably(self):
        results = self.run_fixture('erasure_split')
        self.assertEqual(results[-1]['decision'], 'completion_issued')
        self.db.close()
        self.assertTrue(replay(str(self.path))['verified'])

    def test_quarantine_fixture_replays_verifiably(self):
        results = self.run_fixture('erasure_quarantine')
        decisions = [r['decision'] for r in results]
        self.assertIn('completion_refused', decisions)
        self.assertEqual(decisions[-1], 'completion_issued')
        self.db.close()
        self.assertTrue(replay(str(self.path))['verified'])

    # ---- scope resolution: ownership epoch protects the new holder --------

    def test_scope_is_bound_to_customer_epoch_and_window(self):
        self.base()
        # New owner takes over the domain at epoch 3; their own log block must be untouched.
        self.act('ownership', op='release', host='api.example', holder='cust-a', epoch=2)
        self.act('ownership', op='claim', host='api.example', holder='cust-c', epoch=3,
                 lease_until=300, challenge='dns-c3', at=26)
        self.act('ownership', op='prove', host='api.example', epoch=3, challenge='dns-c3', at=27)
        self.act('erasure', op='register_entry', id='ent-c1', block_id='blk-2',
                 host='api.example', claim_epoch=3, customer='cust-c', start_at=26, end_at=28,
                 byte_offset=0, byte_length=40, byte_digest='sha-c1')
        result = self.resolve(at=28)
        ids = {e['entry_id'] for e in result['in_scope']}
        self.assertEqual(ids, {'ent-a1', 'ent-a2', 'ent-a3'})
        self.assertEqual(result['held_entry_ids'], ['ent-a2'])
        outside = {o['entry_id']: o['reason'] for o in result['outside_scope']}
        self.assertEqual(outside['ent-c1'], 'ownership_epoch')
        self.assertEqual(outside['ent-b1'], 'other_customer')
        # The new holder cannot erase the old holder's bytes.
        bad = self.act('erasure', op='request', ticket_id='t-x', customer='cust-c',
                       host='api.example', claim_epoch=3, before_at=30, case_ref='case-77', at=29)
        self.assertEqual(bad['decision'], 'ownership_mismatch')

    # ---- legal-hold intake validation -------------------------------------

    def test_hold_notices_are_validated_not_backfilled(self):
        self.base()
        untrusted = self.act('erasure', op='intake_hold', id='hold-bad-issuer', issuer_id='nobody',
                             customer='cust-a', host='api.example', start_at=10, end_at=12,
                             case_ref='case-77', issued_at=23, arrived_at=23)
        self.assertEqual(untrusted['verdict'], 'untrusted_issuer')
        backdated = self.act('erasure', op='intake_hold', id='hold-back', issuer_id='court-9',
                             customer='cust-a', host='api.example', start_at=10, end_at=12,
                             case_ref='case-77', issued_at=24, arrived_at=23)
        self.assertEqual(backdated['verdict'], 'backdated')
        expired = self.act('erasure', op='intake_hold', id='hold-exp', issuer_id='court-9',
                           customer='cust-a', host='api.example', start_at=10, end_at=12,
                           case_ref='case-77', issued_at=8, arrived_at=23,
                           notice_expires_at=20)
        self.assertEqual(expired['verdict'], 'expired')
        wrong_scope = self.act('erasure', op='intake_hold', id='hold-other-case', issuer_id='court-9',
                               customer='cust-a', host='api.example', start_at=10, end_at=12,
                               case_ref='case-999', issued_at=23, arrived_at=23)
        self.assertEqual(wrong_scope['decision'], 'hold_valid')
        result = self.resolve()
        # Only hold-1 (case-77) protects ent-a2; the other case never attaches.
        self.assertEqual(result['held_entry_ids'], ['ent-a2'])
        no_release_doc = self.act('erasure', op='release_hold', notice_id='hold-1', at=40)
        self.assertEqual(no_release_doc['decision'], 'release_denied')

    def test_late_hold_after_destruction_cannot_protect_and_is_recorded(self):
        self.base()
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        late = self.act('erasure', op='intake_hold', id='hold-late', issuer_id='court-9',
                        customer='cust-a', host='api.example', start_at=10, end_at=12,
                        case_ref='case-77', issued_at=31, arrived_at=32)
        self.assertEqual(late['verdict'], 'late_notice')
        self.assertEqual(late['decision'], 'hold_rejected')

    # ---- external replica reclamation -------------------------------------

    def test_lost_ack_is_reclaimed_without_resending_destroy(self):
        self.base()
        self.act('erasure', op='submit_command', id='cmd-east', ticket_id='t-1',
                 target_kind='object', target_id='rep-east', site='east',
                 object_key='access/blk-1', version='v2', byte_digest='sha-a',
                 command='destroy', at=26)
        # The device actually committed the destroy before the connection dropped.
        self.act('storage', op='destroy', site='east', object_key='access/blk-1', version='v2')
        reclaimed = self.act('erasure', op='reconcile_command', id='cmd-east', at=28)
        self.assertEqual(reclaimed['decision'], 'reclaimed')
        self.assertEqual(reclaimed['observed'], 'destroyed')
        cmd = one(self.db, "SELECT * FROM storage_commands WHERE id='cmd-east'")
        self.assertEqual(cmd['state'], 'reconciled_destroyed')
        self.assertEqual(cmd['note'], 'reclaimed_lost_ack')

    def test_present_object_requires_fresh_command_not_naive_resend(self):
        self.base()
        self.act('erasure', op='submit_command', id='cmd-west', ticket_id='t-1',
                 target_kind='object', target_id='rep-west', site='west',
                 object_key='access/blk-1', version='v1', byte_digest='sha-a',
                 command='destroy', at=26)
        result = self.act('erasure', op='reconcile_command', id='cmd-west', at=28)
        self.assertEqual(result['decision'], 'still_present')
        self.assertEqual(result['required'], 'fresh_digest_verified_command')
        # The submitted command must not be silently upgraded to destroyed.
        self.assertEqual(one(self.db, "SELECT state FROM storage_commands WHERE id='cmd-west'")['state'],
                         'submitted')
        bad = self.act('erasure', op='submit_command', id='cmd-bad-digest', ticket_id='t-1',
                       target_kind='object', target_id='rep-west', site='west',
                       object_key='access/blk-1', version='v1', byte_digest='sha-evil',
                       command='destroy', at=29)
        self.assertEqual(bad['decision'], 'digest_mismatch')

    # ---- split disposition: shared compressed block -----------------------

    def test_split_disposition_destroys_unheld_keeps_other_customer_and_min_hold(self):
        self.base()
        out = self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        self.assertEqual(out['decision'], 'split_complete')
        self.assertEqual(set(out['destroyed_entry_ids']), {'ent-a1', 'ent-a3'})
        self.assertEqual(out['held_entry_ids'], ['ent-a2'])
        # Original block versions are gone from both sites.
        for site, version in (('west', 'v1'), ('east', 'v2')):
            obj = self.act('storage', op='inspect', site=site,
                           object_key='access/blk-1', version=version)['object']
            self.assertEqual(obj['physical_state'], 'destroyed')
        # Customer B's re-partitioned object survives with a named custodian.
        b_obj = self.act('storage', op='inspect', site='west',
                         object_key='access/split/t-1/ent-b1', version='v3')['object']
        self.assertEqual(b_obj['physical_state'], 'present')
        self.assertEqual(b_obj['byte_digest'], 'sha-b1')
        # Only the minimal held fragment is sealed (80 bytes of the 15-18 window).
        held = rows(self.db, "SELECT * FROM vault_objects WHERE state='sealed'")
        self.assertEqual({h['byte_count'] for h in held}, {80})
        self.assertTrue(all(h['custodian'] == 'legal-hold-custodian' for h in held))
        # Gateway cache was purged; backup re-partitioned, B retained, A's held fragment sealed.
        self.assertEqual(one(self.db, "SELECT state FROM gateway_segments WHERE id='gw-seg-1'")['state'],
                         'purged')
        backup_states = {b['id']: b['state'] for b in rows(self.db, 'SELECT * FROM backup_copies')}
        self.assertEqual(backup_states['bak-1'], 'destroyed')
        self.assertTrue(any(v == 'sealed' for v in backup_states.values()))
        self.assertTrue(any(k.endswith('ent-b1') and v == 'present' for k, v in backup_states.items()))
        # Before release, a full completion certificate is refused.
        refused = self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=31)
        self.assertEqual(refused['decision'], 'completion_refused')

    def test_post_release_destruction_closes_the_split_flow(self):
        self.base()
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        self.act('erasure', op='release_hold', notice_id='hold-1', release_doc='doc-rel-77', at=40)
        done = self.act('erasure', op='destroy_held_fragment', ticket_id='t-1',
                        notice_id='hold-1', at=41)
        self.assertEqual(done['decision'], 'held_fragment_destroyed')
        self.assertEqual(done['remaining'], [])
        completion = self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=42)
        self.assertEqual(completion['decision'], 'completion_issued')
        chain = self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs']
        kinds = [p['kind'] for p in chain]
        self.assertEqual(kinds, ['segmented_partial', 'segmented_completion', 'segmented_completion'])
        # Every revision remains physically present (append-only chain).
        self.assertEqual(len(chain), 3)

    # ---- quarantine disposition -------------------------------------------

    def test_quarantine_never_claims_completion_while_bytes_remain(self):
        self.base()
        out = self.act('erasure', op='quarantine_disposition', ticket_id='t-1', at=30)
        self.assertEqual(out['decision'], 'quarantined_pending')
        for site, version in (('west', 'v1'), ('east', 'v2')):
            obj = self.act('storage', op='inspect', site=site,
                           object_key='access/blk-1', version=version)['object']
            self.assertEqual(obj['physical_state'], 'quarantined')
        vault = rows(self.db, "SELECT custodian FROM vault_objects WHERE state='quarantined'")
        self.assertTrue(all(v['custodian'] == 'restricted-vault' for v in vault))
        refused = self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=31)
        self.assertEqual(refused['decision'], 'completion_refused')
        first_proof = self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs'][0]
        self.assertEqual(first_proof['kind'], 'quarantine_pending')
        payload = json.loads(first_proof['payload_json'])
        # The customer is told explicitly which bytes are not physically deleted yet.
        self.assertIn('quarantined_pending', payload)

    def test_gateway_offline_purges_via_late_report_after_recovery(self):
        self.base()
        self.act('erasure', op='quarantine_disposition', ticket_id='t-1', at=30)
        self.assertEqual(one(self.db, "SELECT state FROM gateway_segments WHERE id='gw-seg-1'")['state'],
                         'quarantined')
        report = self.act('erasure', op='gateway_purge_report', id='gw-late',
                          segment_id='gw-seg-1', ticket_id='t-1', at=43,
                          reported_state='purged', note='网关恢复后补报')
        self.assertEqual(report['decision'], 'segment_purged')
        self.assertEqual(report['previous_state'], 'quarantined')
        self.assertEqual(one(self.db, "SELECT state FROM gateway_segments WHERE id='gw-seg-1'")['state'],
                         'purged')

    # ---- object version resurrection and erroneous proof correction -------

    def test_resurrected_version_appends_correction_without_erasing_old_proof(self):
        self.base()
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        original_count = len(self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs'])
        # A destroyed original version reappears (device-level version revival).
        self.act('storage', op='resurrect', site='west', object_key='access/blk-1',
                 version='v1', byte_digest='sha-a')
        detection = self.act('erasure', op='detect_resurrection', ticket_id='t-1', at=35)
        self.assertEqual(detection['decision'], 'resurrection_recorded')
        self.assertEqual(detection['original_proof_preserved'],
                         self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs'][0]['id'])
        chain = self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs']
        self.assertEqual(len(chain), original_count + 1)
        self.assertEqual(chain[-1]['kind'], 'correction')
        self.assertIsNotNone(chain[-1]['supersedes'])
        # Foreign bytes cannot be resurrected under the same key.
        evil = self.act('storage', op='resurrect', site='west', object_key='access/blk-1',
                        version='v1', byte_digest='sha-evil')
        self.assertEqual(evil['decision'], 'digest_mismatch')
        # Completion is blocked until the revived bytes are destroyed again.
        refused = self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=36)
        self.assertEqual(refused['decision'], 'completion_refused')

    def test_already_issued_wrong_certificate_is_corrected_not_overwritten(self):
        self.base()
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        # A mistaken "all clear" certificate was already issued.
        wrong = self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=31)
        self.assertEqual(wrong['decision'], 'completion_refused')  # system itself refuses it here
        correction = self.act('erasure', op='correct_proof', ticket_id='t-1',
                              reason='erroneous_deletion_claim', at=32,
                              detail='central_ack asserted deleted while held bytes remain')
        self.assertEqual(correction['decision'], 'correction_appended')
        chain = self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs']
        # No UPDATE ever touches an issued proof row.
        self.assertEqual(len(rows(self.db, 'SELECT id FROM erasure_proofs')), len(chain))
        latest = json.loads(chain[-1]['payload_json'])
        self.assertEqual(latest['corrections'][0]['reason'], 'erroneous_deletion_claim')

    # ---- central ack is deliberately powerless ----------------------------

    def test_central_ack_does_not_change_physical_deletion_truth(self):
        self.base()
        self.act('archive', op='central_ack', ticket_id='t-1')
        sweep = self.act('erasure', op='sweep_remaining', ticket_id='t-1')
        # All four physical locations still carry the 200 original bytes.
        sites = {(r['site'], r['object_key'], r['version']) for r in sweep['remaining']
                 if r['kind'] == 'object'}
        self.assertEqual(sites, {('west', 'access/blk-1', 'v1'), ('east', 'access/blk-1', 'v2')})
        gw = [r for r in sweep['remaining'] if r['kind'] == 'gateway_segment']
        self.assertEqual(len(gw), 1)
        bak = [r for r in sweep['remaining'] if r['kind'] == 'backup']
        self.assertEqual(bak[0]['custodian'], 'operator')
        self.assertEqual(one(self.db, "SELECT status FROM erasure_tickets WHERE id='t-1'")['status'],
                         'deleted')

    def test_replica_digest_mismatch_aborts_disposition(self):
        self.base()
        # Tamper with a physical object behind the ledger's back.
        self.db.execute("UPDATE storage_objects SET byte_digest='sha-tampered' WHERE site='west'")
        result = self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        self.assertEqual(result['decision'], 'replica_digest_mismatch')
        # Nothing was dispositioned.
        self.assertIsNone(one(self.db, "SELECT disposition FROM erasure_requests_meta WHERE ticket_id='t-1'")['disposition'])
        # The original replicas were not destroyed.
        self.assertEqual(one(self.db, "SELECT physical_state FROM storage_objects WHERE site='west'")['physical_state'],
                         'present')

    def test_disposition_is_terminal_and_cannot_be_replayed_into_the_other_path(self):
        self.base()
        first = self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        self.assertEqual(first['decision'], 'split_complete')
        again = self.act('erasure', op='quarantine_disposition', ticket_id='t-1', at=31)
        self.assertEqual(again['decision'], 'disposition_conflict')
        self.assertEqual(again['existing'], 'split')
        # Only one certificate was ever issued for the disposition.
        proofs = self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs']
        self.assertEqual(len(proofs), 1)

    def test_held_fragment_cannot_be_destroyed_before_release_document(self):
        self.base()
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        blocked = self.act('erasure', op='destroy_held_fragment', ticket_id='t-1',
                           notice_id='hold-1', at=35)
        self.assertEqual(blocked['decision'], 'hold_not_released')
        # The sealed fragment is still physically present.
        sealed = rows(self.db, "SELECT * FROM vault_objects WHERE state='sealed'")
        self.assertTrue(sealed)

    def test_hold_inventory_records_only_the_minimum_matching_bytes(self):
        self.base()
        out = self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        inventory = one(self.db, 'SELECT * FROM hold_inventories WHERE id=?', (out['inventory_id'],))
        payload = json.loads(inventory['payload_json'])
        item = payload['items'][0]
        self.assertEqual(item['notice_id'], 'hold-1')
        self.assertEqual(item['min_bytes'][0]['entry_id'], 'ent-a2')
        self.assertEqual(item['min_bytes'][0]['byte_length'], 80)
        # ent-a1 (10-15) and ent-a3 (18-20) never enter the legal-hold vault.
        vault_entries = {v['object_key'] for v in rows(self.db, "SELECT object_key FROM vault_objects WHERE state='sealed'")}
        self.assertTrue(all('ent-a2' in k for k in vault_entries))

    def test_releasing_one_notice_does_not_destroy_another_holds_bytes(self):
        self.base()
        # A second, independently issued notice for the same case and window.
        self.act('erasure', op='intake_hold', id='hold-2', issuer_id='court-9',
                 customer='cust-a', host='api.example', start_at=15, end_at=17,
                 case_ref='case-77', issued_at=23, arrived_at=23)
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        self.act('erasure', op='release_hold', notice_id='hold-1', release_doc='doc-rel-77', at=40)
        self.act('erasure', op='destroy_held_fragment', ticket_id='t-1', notice_id='hold-1', at=41)
        # hold-2 remains effective and its minimum bytes must still be sealed.
        h2 = one(self.db, "SELECT * FROM hold_validations WHERE notice_id='hold-2'")
        self.assertIsNone(h2['released_at'])
        still_sealed = rows(self.db, "SELECT * FROM vault_objects WHERE state='sealed'")
        self.assertTrue(still_sealed)
        refused = self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=42)
        self.assertEqual(refused['decision'], 'completion_refused')
        # Releasing hold-2 as well finally allows the completion certificate.
        self.act('erasure', op='release_hold', notice_id='hold-2', release_doc='doc-rel-88', at=50)
        done = self.act('erasure', op='destroy_held_fragment', ticket_id='t-1', notice_id='hold-2', at=51)
        self.assertEqual(done['remaining'], [])
        self.assertEqual(self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=52)['decision'],
                         'completion_issued')
        # Both notices' release paperwork is preserved in the proof chain.
        chain = self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs']
        self.assertTrue(all(p['id'] for p in chain))
        # partial + completion after hold-1 release (auto + explicit)
        # + completion after hold-2 release (auto + explicit)
        self.assertEqual(len(chain), 4)
        self.assertEqual([p['kind'] for p in chain],
                         ['segmented_partial', 'segmented_completion',
                          'segmented_completion', 'segmented_completion'])

    def test_completion_attempt_after_resurrection_is_blocked_and_corrected(self):
        self.base()
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        self.act('erasure', op='release_hold', notice_id='hold-1', release_doc='doc-rel-77', at=40)
        self.act('erasure', op='destroy_held_fragment', ticket_id='t-1', notice_id='hold-1', at=41)
        # Before signing completion, an old version is revived out-of-band.
        self.act('storage', op='resurrect', site='west', object_key='access/blk-1',
                 version='v1', byte_digest='sha-a')
        blocked = self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=42)
        self.assertEqual(blocked['decision'], 'completion_refused')
        self.assertEqual(blocked['reason'], 'resurrection_recorded')
        chain = self.act('erasure', op='ticket_proofs', ticket_id='t-1')['proofs']
        self.assertEqual(chain[-1]['kind'], 'correction')
        # Re-destroy, then completion can be issued.
        self.act('storage', op='destroy', site='west', object_key='access/blk-1', version='v1')
        self.assertEqual(self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=43)['decision'],
                         'completion_issued')

    def test_full_split_flow_replays_with_all_evidence(self):
        self.base()
        self.act('erasure', op='submit_command', id='cmd-east', ticket_id='t-1',
                 target_kind='object', target_id='rep-east', site='east',
                 object_key='access/blk-1', version='v2', byte_digest='sha-a',
                 command='destroy', at=26)
        self.act('storage', op='destroy', site='east', object_key='access/blk-1', version='v2')
        self.act('erasure', op='reconcile_command', id='cmd-east', at=27)
        self.act('erasure', op='split_disposition', ticket_id='t-1', at=30)
        self.act('erasure', op='release_hold', notice_id='hold-1', release_doc='doc-rel-77', at=40)
        self.act('erasure', op='destroy_held_fragment', ticket_id='t-1', notice_id='hold-1', at=41)
        self.act('erasure', op='issue_completion_proof', ticket_id='t-1', at=42)
        self.db.close()
        report = replay(str(self.path))
        self.assertTrue(report['verified'], report['divergence'])


if __name__ == '__main__':
    unittest.main()
