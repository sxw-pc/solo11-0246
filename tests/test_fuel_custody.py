"""Acceptance trajectories for the fuel custody chain.

Six narratives are checked against the stated facts:

1. thermal expansion   - hot 200 L truck meters are not contract liters
2. probe miscalibration- the unsigned probe is not payable evidence; the
                         later independent recalibration is fully recomputable
3. tank-bottom water   - water and unpumpable dead stock are never usable
4. generator test burn - committable hours use measured, not nameplate, burn
5. soil leak           - leak is booked environmentally and hours are restated
6. neighbor transfer   - one sealed batch can never back two ready reserves

Every trajectory reuses the same originals: 100 L nominal pre-delivery,
200 L signed hot, 185 L density-corrected, 20 L test burn, 260 L dip.
"""
import unittest

from edgehandoff.store import connect
from edgehandoff.fuel_custody import (
    DRIVER, CUSTODIAN, COMMANDER, CALIBRATION_AUTHORITY, ENV_AUTHORITY,
    TRUCK_HOT, CONTRACT_REF, TANK_CHART,
    BasisMismatch, AuthorityError, CustodyError,
    correct_to_reference, burn_rate_from_test,
    record_measurement, record_seal, open_delivery, register_tank,
    record_quality, pump_water, evaluate_reserve, finalize_calibration,
    record_soil_sample, confirm_leak, restate_commitment,
    transfer_between_sites, temporary_resupply, incident_decision,
    reorder_qualified_fuel, situation_report,
)

SITE = 'edge-a'
NEIGHBOR = 'edge-b'
DELIVERY = 'd-2026-1'
PRICE = 100  # cents per contract reference liter

# Stated physical facts of the case.
GAUGE_BEFORE = 100.0
SIGNED_HOT = 200.0
OBSERVED_DENSITY = 0.8325
REF_DENSITY = 0.9
CORRECTED_REF = 185.0          # 200 * 0.8325 / 0.9
BURN_LITERS = 20.0
TEST_HOURS = 2.5
RATE_LPH = 8.0
GAUGE_AFTER = 260.0
TANK_RECEIVED = 180.0          # 260 - 100 + 20
UNEXPLAINED = 5.0
WATER_LITERS = 8.0
DEAD_STOCK = 6.0
MINIMUM = 270.0
TRUE_DELIVERED = 182.0         # independent recalibration result
LEAK = 2.0
PROBE_ERROR = 3.0              # 185 - 182
SHORT_INVOICE = 18.0           # 200 - 182 = 15 thermal + 3 probe
TRANSFER_LITERS = 40.0
NEIGHBOR_GAUGE = 400.0
NEIGHBOR_MINIMUM = 300.0


def db_total(db, ledger_kind, site=SITE):
    row = db.execute(
        'SELECT COALESCE(SUM(liters),0) FROM fc_ledger WHERE site=? '
        'AND kind=?', (site, ledger_kind)).fetchone()
    return round(row[0], 6)


def build_originals(db, site=SITE, delivery_id=DELIVERY, *,
                    seal_intact=True, meter_status='provisional',
                    correction_status='provisional'):
    """Record the full measurement-original package for one delivery."""
    record_measurement(db, f'{delivery_id}:meter', site, 'truck_meter',
                       SIGNED_HOT, 'L', TRUCK_HOT, status=meter_status,
                       source_ref=None, at=10,
                       detail='vehicle flow meter, hot volume, '
                              'probe calibration not signed out')
    record_measurement(db, f'{delivery_id}:correction', site,
                       'volume_correction', CORRECTED_REF, 'L',
                       CONTRACT_REF, status=correction_status,
                       source_ref=f'{delivery_id}:meter', at=11,
                       detail='density ratio to contract reference 15C')
    record_measurement(db, f'{delivery_id}:before', site, 'tank_gauge',
                       GAUGE_BEFORE, 'L', TANK_CHART, status='calibrated',
                       at=5)
    record_measurement(db, f'{delivery_id}:after', site, 'tank_gauge',
                       GAUGE_AFTER, 'L', TANK_CHART, status='calibrated',
                       at=20)
    record_measurement(db, f'{delivery_id}:burn', site, 'generator_burn',
                       BURN_LITERS, 'L', TANK_CHART, status='verified',
                       at=15, detail='witnessed test run draw-down')
    record_seal(db, f'{delivery_id}:seal', site, 'SEAL-77', seal_intact, at=12)
    return {
        'meter_id': f'{delivery_id}:meter',
        'correction_id': f'{delivery_id}:correction',
        'gauge_before_id': f'{delivery_id}:before',
        'gauge_after_id': f'{delivery_id}:after',
        'burn_id': f'{delivery_id}:burn',
        'seal_ids': [f'{delivery_id}:seal'],
    }


def open_case_delivery(db, site=SITE, delivery_id=DELIVERY, role=CUSTODIAN,
                       price=PRICE):
    pkg = build_originals(db, site, delivery_id)
    return open_delivery(db, delivery_id, site, test_hours=TEST_HOURS,
                         price_cents_per_liter=price, role=role, at=25,
                         **pkg)


class ThermalExpansionTest(unittest.TestCase):
    """Trajectory 1: hot volume is a different unit from contract volume."""

    def test_density_correction_matches_stated_185_liters(self):
        self.assertAlmostEqual(
            correct_to_reference(SIGNED_HOT,
                                 observed_density=OBSERVED_DENSITY,
                                 ref_density=REF_DENSITY),
            CORRECTED_REF)
        self.assertAlmostEqual(SIGNED_HOT - CORRECTED_REF, 15.0)

    def test_coefficient_path_keeps_hot_and_reference_originals_apart(self):
        corrected = correct_to_reference(SIGNED_HOT, observed_temp_c=35.0,
                                         ref_temp_c=15.0,
                                         thermal_coeff_per_c=0.0009)
        # 200 * (1 - 0.0009 * 20) = 196.4; the hot 200 L remains on record.
        self.assertAlmostEqual(corrected, 196.4)
        self.assertAlmostEqual(SIGNED_HOT - corrected, 3.6)

    def test_correction_needs_a_real_method(self):
        with self.assertRaises(CustodyError):
            correct_to_reference(SIGNED_HOT)

    def test_delivery_refuses_to_add_hot_liters_to_tank_balance(self):
        db = connect(':memory:')
        # A fraudulent "correction" that keeps the hot basis.
        record_measurement(db, 'm', SITE, 'truck_meter', SIGNED_HOT, 'L',
                           TRUCK_HOT, at=1)
        record_measurement(db, 'c', SITE, 'volume_correction', SIGNED_HOT,
                           'L', TRUCK_HOT, source_ref='m', at=2)
        record_measurement(db, 'b1', SITE, 'tank_gauge', GAUGE_BEFORE, 'L',
                           TANK_CHART, at=3)
        record_measurement(db, 'b2', SITE, 'tank_gauge', GAUGE_AFTER, 'L',
                           TANK_CHART, at=4)
        record_measurement(db, 'burn', SITE, 'generator_burn', BURN_LITERS,
                           'L', TANK_CHART, at=5)
        record_seal(db, 's', SITE, 'SEAL-1', True, at=6)
        with self.assertRaises(BasisMismatch):
            open_delivery(db, 'bad', SITE, meter_id='m', correction_id='c',
                          gauge_before_id='b1', gauge_after_id='b2',
                          burn_id='burn', seal_ids=['s'],
                          test_hours=TEST_HOURS, price_cents_per_liter=PRICE)
        db.close()

    def test_delivery_reports_three_separated_volumes(self):
        db = connect(':memory:')
        result = open_case_delivery(db)
        self.assertEqual(result['decision'], 'recorded')
        self.assertEqual(result['signed_hot_liters'], SIGNED_HOT)
        self.assertEqual(result['corrected_ref_liters'], CORRECTED_REF)
        self.assertEqual(result['thermal_rejected_liters'], 15.0)
        self.assertEqual(result['tank_received_liters'], TANK_RECEIVED)
        self.assertEqual(result['unexplained_gap_liters'], UNEXPLAINED)
        self.assertEqual(result['leak_range_pending_calibration'], [0.0, 5.0])
        db.close()


class ProbeMiscalibrationTest(unittest.TestCase):
    """Trajectory 2: unsigned probe cannot be payable; calibration recomputes."""

    def setUp(self):
        self.db = connect(':memory:')
        open_case_delivery(self.db)
        register_tank(self.db, SITE, gauge_liters=GAUGE_AFTER,
                      minimum_liters=MINIMUM, water_liters=0,
                      dead_stock_liters=DEAD_STOCK,
                      quality_status='pass', delivery_id=DELIVERY)

    def tearDown(self):
        self.db.close()

    def test_provisional_payable_only_covers_tank_evidence(self):
        report = situation_report(self.db, SITE)
        self.assertEqual(report['supplier_payable_status'],
                         'provisional_tank_evidence')
        # Only the 180 L tank-evidenced volume is undisputed; the 15 L thermal
        # difference is rejected and the 5 L gap is on hold.
        self.assertEqual(report['supplier_payable_cents'], TANK_RECEIVED * PRICE)
        ledger = {r['kind']: r for r in report['ledger']}
        self.assertEqual(ledger['thermal_rejected']['liters'], 15.0)
        self.assertEqual(ledger['thermal_rejected']['cents'], 0)
        self.assertEqual(ledger['disputed_hold']['liters'], 5.0)

    def test_driver_or_custodian_cannot_finalize_probe(self):
        for role in (DRIVER, CUSTODIAN, COMMANDER):
            with self.assertRaises(AuthorityError):
                finalize_calibration(self.db, f'cal-{role}', SITE, DELIVERY,
                                     TRUE_DELIVERED, role)

    def test_calibration_recomputes_shortfall_and_leak_from_originals(self):
        result = finalize_calibration(self.db, 'cal-1', SITE, DELIVERY,
                                      TRUE_DELIVERED, CALIBRATION_AUTHORITY)
        self.assertEqual(result['true_delivered_ref_liters'], TRUE_DELIVERED)
        self.assertEqual(result['thermal_rejected_liters'], 15.0)
        self.assertEqual(result['supplier_short_vs_corrected_liters'],
                         PROBE_ERROR)
        self.assertEqual(result['supplier_short_vs_invoice_liters'],
                         SHORT_INVOICE)
        self.assertEqual(result['leak_liters_pending_soil'], LEAK)
        self.assertEqual(result['supplier_payable_cents'],
                         TRUE_DELIVERED * PRICE)
        # Provisional entry is superseded, not deleted; final replaces it.
        report = situation_report(self.db, SITE)
        self.assertEqual(report['supplier_payable_status'],
                         'calibrated_final')
        self.assertEqual(report['supplier_payable_cents'],
                         TRUE_DELIVERED * PRICE)
        kinds = [r['kind'] for r in report['ledger']]
        self.assertIn('supplier_provisional', kinds)
        self.assertIn('supplier_final', kinds)
        self.assertIn('supplier_short', kinds)

    def test_calibration_is_idempotent_and_reproducible(self):
        first = finalize_calibration(self.db, 'cal-1', SITE, DELIVERY,
                                     TRUE_DELIVERED, CALIBRATION_AUTHORITY)
        second = finalize_calibration(self.db, 'cal-1', SITE, DELIVERY,
                                      190.0, CALIBRATION_AUTHORITY)
        self.assertEqual(second['decision'], 'reused')
        # The conflicting second value is ignored: originals decide.
        for key in ('true_delivered_ref_liters', 'thermal_rejected_liters',
                    'supplier_short_vs_corrected_liters',
                    'supplier_short_vs_invoice_liters',
                    'leak_liters_pending_soil', 'supplier_payable_cents'):
            self.assertEqual(first[key], second[key])
        self.assertEqual(second['supplier_payable_cents'],
                         TRUE_DELIVERED * PRICE)


class TankBottomWaterTest(unittest.TestCase):
    """Trajectory 3: water and unpumpable dead stock are not usable."""

    def test_water_and_dead_stock_keep_site_not_ready(self):
        db = connect(':memory:')
        open_case_delivery(db)
        register_tank(db, SITE, gauge_liters=GAUGE_AFTER,
                      minimum_liters=MINIMUM, water_liters=WATER_LITERS,
                      dead_stock_liters=DEAD_STOCK,
                      quality_status='water_detected',
                      delivery_id=DELIVERY)
        result = evaluate_reserve(db, SITE)
        self.assertFalse(result['ready'])
        self.assertEqual(result['usable_liters'],
                         GAUGE_AFTER - WATER_LITERS - DEAD_STOCK)  # 246
        self.assertEqual(result['committable_hours'], 0.0)
        self.assertIn('fuel_quality_not_verified:water_detected',
                      result['reasons'])
        self.assertIn('below_minimum_reserve', result['reasons'])
        db.close()

    def test_pumping_water_is_environmental_disposal_not_fuel(self):
        db = connect(':memory:')
        open_case_delivery(db)
        register_tank(db, SITE, gauge_liters=GAUGE_AFTER,
                      minimum_liters=MINIMUM, water_liters=WATER_LITERS,
                      dead_stock_liters=DEAD_STOCK,
                      quality_status='water_detected',
                      delivery_id=DELIVERY)
        record_quality(db, 'q-1', SITE, DELIVERY, WATER_LITERS, DEAD_STOCK,
                       'water_detected')
        pumped = pump_water(db, 'pump-1', SITE, 'q-1')
        self.assertEqual(pumped['environmental_water_liters'], WATER_LITERS)
        report = situation_report(db, SITE)
        self.assertEqual(report['environmental_disposal_liters'],
                         WATER_LITERS)
        state = evaluate_reserve(db, SITE)
        # Gauge dropped with the water; dead stock still blocks 6 L.
        self.assertEqual(state['gauge_liters'], GAUGE_AFTER - WATER_LITERS)
        self.assertEqual(state['usable_liters'],
                         GAUGE_AFTER - WATER_LITERS - DEAD_STOCK)  # 246
        self.assertFalse(state['ready'])
        db.close()

    def test_passed_quality_but_below_minimum_is_still_not_ready(self):
        db = connect(':memory:')
        open_case_delivery(db)
        register_tank(db, SITE, gauge_liters=GAUGE_AFTER - WATER_LITERS,
                      minimum_liters=MINIMUM, water_liters=0,
                      dead_stock_liters=DEAD_STOCK, quality_status='pass',
                      delivery_id=DELIVERY)
        record_quality(db, 'q-2', SITE, DELIVERY, 0, DEAD_STOCK, 'pass')
        result = evaluate_reserve(db, SITE)
        self.assertFalse(result['ready'])
        self.assertEqual(result['reasons'], ['below_minimum_reserve'])
        db.close()


class GeneratorBurnTest(unittest.TestCase):
    """Trajectory 4: hours use the measured burn rate; receipt is not proof."""

    def test_rate_comes_from_witnessed_test_run(self):
        self.assertEqual(burn_rate_from_test(BURN_LITERS, TEST_HOURS),
                         RATE_LPH)
        with self.assertRaises(CustodyError):
            burn_rate_from_test(BURN_LITERS, 0)

    def test_reserve_hours_track_measured_rate_and_physical_fuel(self):
        db = connect(':memory:')
        open_case_delivery(db)
        register_tank(db, SITE, gauge_liters=GAUGE_AFTER - WATER_LITERS,
                      minimum_liters=MINIMUM, water_liters=0,
                      dead_stock_liters=DEAD_STOCK, quality_status='pass',
                      delivery_id=DELIVERY)
        record_quality(db, 'q', SITE, DELIVERY, 0, DEAD_STOCK, 'pass')
        result = evaluate_reserve(db, SITE)
        self.assertEqual(result['burn_rate_lph'], RATE_LPH)
        self.assertEqual(result['usable_liters'], 246.0)
        self.assertEqual(result['runtime_hours_total'], 246.0 / RATE_LPH)
        # Below the 270 L minimum: nothing committable despite the paper 280 L.
        self.assertEqual(result['committable_hours'], 0.0)
        self.assertFalse(result['ready'])
        db.close()

    def test_signed_receipt_alone_never_creates_readiness(self):
        db = connect(':memory:')
        # Driver may only attest the meter; opening custody needs the site.
        with self.assertRaises(AuthorityError):
            open_case_delivery(db, role=DRIVER)
        db.close()


class SoilLeakTest(unittest.TestCase):
    """Trajectory 5: confirmed leak is environmental and restates the hours."""

    def setUp(self):
        self.db = connect(':memory:')
        open_case_delivery(self.db)
        # Start from the dipped 260 L with 8 L water and 6 L dead stock.
        register_tank(self.db, SITE, gauge_liters=GAUGE_AFTER,
                      minimum_liters=MINIMUM, water_liters=WATER_LITERS,
                      dead_stock_liters=DEAD_STOCK,
                      quality_status='water_detected',
                      delivery_id=DELIVERY)
        record_quality(self.db, 'q', SITE, DELIVERY, WATER_LITERS,
                       DEAD_STOCK, 'water_detected')
        # Water is pumped out under environmental disposal, then the fuel
        # passes re-test; usable fuel is 260 - 8 - 6 = 246 L.
        pump_water(self.db, 'pump-1', SITE, 'q')
        record_quality(self.db, 'q-pass', SITE, DELIVERY, 0, DEAD_STOCK,
                       'pass')
        evaluate_reserve(self.db, SITE)

    def tearDown(self):
        self.db.close()

    def _calibrate_and_confirm(self):
        finalize_calibration(self.db, 'cal-1', SITE, DELIVERY,
                             TRUE_DELIVERED, CALIBRATION_AUTHORITY)
        record_soil_sample(self.db, 'soil-1', SITE, DELIVERY, True)
        return confirm_leak(self.db, SITE, DELIVERY, LEAK, ENV_AUTHORITY)

    def test_pre_calibration_leak_is_a_recomputable_range(self):
        report = situation_report(self.db, SITE)
        self.assertEqual(report['leak_range_pending'], [0.0, UNEXPLAINED])

    def test_only_environmental_authority_confirms_soil_leak(self):
        finalize_calibration(self.db, 'cal-1', SITE, DELIVERY,
                             TRUE_DELIVERED, CALIBRATION_AUTHORITY)
        with self.assertRaises(AuthorityError):
            confirm_leak(self.db, SITE, DELIVERY, LEAK, COMMANDER)
        with self.assertRaises(CustodyError):
            confirm_leak(self.db, SITE, DELIVERY, LEAK + 1, ENV_AUTHORITY)

    def test_negative_soil_sample_closes_the_leak_branch(self):
        finalize_calibration(self.db, 'cal-1', SITE, DELIVERY,
                             TRUE_DELIVERED, CALIBRATION_AUTHORITY)
        record_soil_sample(self.db, 'soil-clean', SITE, DELIVERY, False)
        report = situation_report(self.db, SITE)
        # Only the pumped water needs environmental disposal; no soil scope.
        self.assertEqual(report['environmental_disposal_liters'],
                         WATER_LITERS)
        # The 2 L pending leak was reclassified onto the supplier ledger.
        kinds = {r['kind']: r for r in report['ledger']}
        self.assertIn('supplier_short', kinds)
        short = db_total(self.db, 'supplier_short')
        self.assertEqual(short, SHORT_INVOICE + LEAK)
        self.assertEqual(report['leak_range_pending'], [0.0, 0.0])

    def test_leak_confirmation_books_environmental_scope_and_restates_hours(self):
        outcome = self._calibrate_and_confirm()
        self.assertEqual(outcome['environmental_soil_liters'], LEAK)
        restatement = outcome['restatement']
        # Paper claim: 100 + 200 - 20 = 280 L; physical usable: 246 L.
        self.assertEqual(restatement['book_claim_liters'], 280.0)
        self.assertEqual(restatement['physical_usable_liters'], 246.0)
        self.assertEqual(restatement['overstated_liters'], 34.0)
        self.assertEqual(restatement['overstated_hours'], 34.0 / RATE_LPH)
        self.assertEqual(restatement['leak_component_hours'],
                         LEAK / RATE_LPH)
        # The decomposition closes: 15 thermal + 3 probe + 2 leak + 8 water
        # + 6 dead stock = 34 overstated liters, each traceable to an original.
        joined = restatement['reasons']
        for fragment in ('of_which_thermal:15.0',
                         'of_which_probe_error:3.0', 'leak:2.0',
                         'water_disposed_or_in_tank:8.0',
                         'unpumpable_dead_stock:6.0'):
            self.assertIn(fragment, joined)
        report = situation_report(self.db, SITE)
        self.assertEqual(report['environmental_disposal_liters'],
                         WATER_LITERS + LEAK)
        self.assertEqual(report['leak_liters_confirmed'], LEAK)
        self.assertEqual(report['leak_range_pending'], [LEAK, LEAK])
        # Any earlier readiness claim on book liters is revoked.
        self.assertFalse(report['ready'])

    def test_restatement_before_calibration_holds_gap_as_recomputable(self):
        r = restate_commitment(self.db, 'r-early', SITE, DELIVERY)
        self.assertIn('thermal_rejected:15.0', r['reasons'])
        self.assertIn('unexplained_gap:5.0', r['reasons'])
        self.assertEqual(r['leak_component_hours'], 0.0)


class NeighborTransferTest(unittest.TestCase):
    """Trajectory 6: sealed transfer keeps both sites above minimum."""

    def _prepare(self):
        db = connect(':memory:')
        open_case_delivery(db)
        register_tank(db, SITE, gauge_liters=GAUGE_AFTER - WATER_LITERS,
                      minimum_liters=MINIMUM, water_liters=0,
                      dead_stock_liters=DEAD_STOCK, quality_status='pass',
                      delivery_id=DELIVERY)
        record_quality(db, 'q-a', SITE, DELIVERY, 0, DEAD_STOCK, 'pass')
        register_tank(db, NEIGHBOR, gauge_liters=NEIGHBOR_GAUGE,
                      minimum_liters=NEIGHBOR_MINIMUM, water_liters=0,
                      dead_stock_liters=0, quality_status='pass',
                      burn_rate_lph=RATE_LPH)
        record_seal(db, 'mobile-out', NEIGHBOR, 'MOBILE-OUT', True)
        record_seal(db, 'mobile-in', SITE, 'MOBILE-IN', True)
        return db

    def test_transfer_restores_committable_hours_without_double_counting(self):
        db = self._prepare()
        before_a = evaluate_reserve(db, SITE)
        self.assertFalse(before_a['ready'])
        before_b = evaluate_reserve(db, NEIGHBOR)
        self.assertTrue(before_b['ready'])

        result = transfer_between_sites(
            db, 't-1', NEIGHBOR, SITE, TRANSFER_LITERS,
            seal_out_id='mobile-out', seal_in_id='mobile-in',
            cost_cents=5000)
        self.assertEqual(result['decision'], 'transferred')
        # Source still holds its minimum: 360 >= 300 usable.
        self.assertTrue(result['source_after']['ready'])
        self.assertEqual(result['source_after']['usable_liters'], 360.0)
        # Destination crosses 270: 246 + 40 = 286 -> 2 h committable.
        self.assertTrue(result['destination_after']['ready'])
        self.assertEqual(result['destination_after']['usable_liters'], 286.0)
        self.assertEqual(result['destination_after']['committable_hours'],
                         (286.0 - MINIMUM) / RATE_LPH)
        # Mass conservation across sites: the batch is never in both reserves.
        self.assertEqual(
            result['source_after']['usable_liters']
            + result['destination_after']['usable_liters'],
            360.0 + 286.0)
        # The transfer cost is its own ledger, never a supplier payable.
        report_a = situation_report(db, SITE)
        self.assertEqual(report_a['cross_site_transfer_cents'], 5000)
        self.assertEqual(report_a['supplier_payable_cents'],
                         TANK_RECEIVED * PRICE)
        db.close()

    def test_transfer_that_breaks_source_minimum_is_refused(self):
        db = self._prepare()
        # 400 - 101 = 299 < 300: the source would lose its minimum reserve.
        with self.assertRaises(CustodyError):
            transfer_between_sites(
                db, 't-bad', NEIGHBOR, SITE, 101.0,
                seal_out_id='mobile-out', seal_in_id='mobile-in',
                cost_cents=1000)
        # Nothing moved: both ledgers and tanks unchanged.
        self.assertEqual(evaluate_reserve(db, SITE)['usable_liters'], 246.0)
        self.assertEqual(evaluate_reserve(db, NEIGHBOR)['usable_liters'],
                         400.0)
        db.close()

    def test_broken_seal_blocks_the_move(self):
        db = connect(':memory:')
        open_case_delivery(db)
        register_tank(db, SITE, gauge_liters=246.0, minimum_liters=MINIMUM,
                      quality_status='pass', delivery_id=DELIVERY)
        register_tank(db, NEIGHBOR, gauge_liters=NEIGHBOR_GAUGE,
                      minimum_liters=NEIGHBOR_MINIMUM,
                      quality_status='pass', burn_rate_lph=RATE_LPH)
        record_seal(db, 'broken', NEIGHBOR, 'MOBILE-X', False)
        record_seal(db, 'ok', SITE, 'MOBILE-Y', True)
        with self.assertRaises(CustodyError):
            transfer_between_sites(db, 't-seal', NEIGHBOR, SITE, 40.0,
                                   seal_out_id='broken', seal_in_id='ok',
                                   cost_cents=100)
        db.close()

    def test_unverified_fuel_cannot_be_transferred(self):
        db = self._prepare()
        db.execute("UPDATE fc_tank_state SET quality_status='unverified' "
                   "WHERE site=?", (NEIGHBOR,))
        with self.assertRaises(CustodyError):
            transfer_between_sites(
                db, 't-q', NEIGHBOR, SITE, 10.0,
                seal_out_id='mobile-out', seal_in_id='mobile-in',
                cost_cents=100)
        db.close()

    def test_neighbor_runs_its_own_temporary_resupply_after_lending(self):
        db = self._prepare()
        transfer_between_sites(db, 't-1', NEIGHBOR, SITE, TRANSFER_LITERS,
                               seal_out_id='mobile-out',
                               seal_in_id='mobile-in', cost_cents=5000)
        resupply = temporary_resupply(db, 'rs-1', NEIGHBOR, 60.0, 95)
        self.assertEqual(resupply['cost_cents'], 5700)
        neighbor = evaluate_reserve(db, NEIGHBOR)
        self.assertEqual(neighbor['gauge_liters'], 420.0)
        self.assertTrue(neighbor['ready'])
        # Resupply money and transfer money stay in separate ledger streams.
        report_b = situation_report(db, NEIGHBOR)
        self.assertEqual(report_b['neighbor_resupply_cents'], 5700)
        self.assertEqual(report_b['cross_site_transfer_cents'], 0)
        db.close()


class IncidentActionTest(unittest.TestCase):
    """The two contract-allowed actions, same originals, different outcomes."""

    def _prepared_db(self):
        db = connect(':memory:')
        open_case_delivery(db)
        register_tank(db, SITE, gauge_liters=GAUGE_AFTER - WATER_LITERS,
                      minimum_liters=MINIMUM, water_liters=0,
                      dead_stock_liters=DEAD_STOCK, quality_status='pass',
                      delivery_id=DELIVERY)
        record_quality(db, 'q-a', SITE, DELIVERY, 0, DEAD_STOCK, 'pass')
        register_tank(db, NEIGHBOR, gauge_liters=NEIGHBOR_GAUGE,
                      minimum_liters=NEIGHBOR_MINIMUM,
                      quality_status='pass', burn_rate_lph=RATE_LPH)
        record_seal(db, 'mobile-out', NEIGHBOR, 'MOBILE-OUT', True)
        record_seal(db, 'mobile-in', SITE, 'MOBILE-IN', True)
        return db

    def test_only_incident_commander_may_choose_an_action(self):
        db = self._prepared_db()
        for role in (DRIVER, CUSTODIAN):
            with self.assertRaises(AuthorityError):
                incident_decision(db, f'd-{role}', SITE,
                                  'suspend_and_reorder', role)
        db.close()

    def test_action_a_suspends_window_and_leaves_neighbor_untouched(self):
        db = self._prepared_db()
        decision = incident_decision(
            db, 'ic-a', SITE, 'suspend_and_reorder', COMMANDER)
        self.assertEqual(decision['decision'], 'suspended')
        self.assertEqual(decision['customer_window_hours'], 0.0)
        self.assertEqual(decision['fuel_source'],
                         'none_pending_remeasurement')
        self.assertFalse(decision['neighbor_affected'])
        # Provisional supplier exposure stays at tank-evidenced volume.
        self.assertEqual(decision['supplier_payable_cents'],
                         TANK_RECEIVED * PRICE)
        # Reorder is illegal until calibration and quality confirmation land.
        with self.assertRaises(CustodyError):
            reorder_qualified_fuel(db, 'ro-early', SITE, DELIVERY, 50.0,
                                   PRICE, COMMANDER)
        # After calibration + pass, qualified replacement oil may be booked.
        finalize_calibration(db, 'cal-1', SITE, DELIVERY, TRUE_DELIVERED,
                             CALIBRATION_AUTHORITY)
        record_quality(db, 'q-pass', SITE, DELIVERY, 0, DEAD_STOCK, 'pass')
        reorder = reorder_qualified_fuel(db, 'ro-1', SITE, DELIVERY, 50.0,
                                         PRICE, COMMANDER)
        self.assertEqual(reorder['cost_cents'], 50 * PRICE)
        state = evaluate_reserve(db, SITE)
        self.assertEqual(state['usable_liters'], 296.0)  # 246 + 50
        self.assertTrue(state['ready'])
        self.assertEqual(state['committable_hours'], (296.0 - MINIMUM) / 8.0)
        db.close()

    def test_action_b_restores_window_and_carries_cross_site_money(self):
        db = self._prepared_db()
        decision = incident_decision(
            db, 'ic-b', SITE, 'sealed_neighbor_transfer', COMMANDER,
            transfer_kwargs={
                'from_site': NEIGHBOR, 'to_site': SITE,
                'liters': TRANSFER_LITERS, 'seal_out_id': 'mobile-out',
                'seal_in_id': 'mobile-in', 'cost_cents': 5000,
            })
        self.assertEqual(decision['decision'], 'transferred')
        self.assertEqual(decision['fuel_source'], NEIGHBOR)
        self.assertTrue(decision['neighbor_affected'])
        self.assertEqual(decision['customer_window_hours'], 2.0)
        self.assertEqual(decision['cross_site_cost_cents'], 5000)
        # Supplier payable is untouched by the transfer.
        self.assertEqual(decision['supplier_payable_cents'],
                         TANK_RECEIVED * PRICE)
        self.assertTrue(decision['source_reserve']['ready'])
        self.assertTrue(decision['destination_reserve']['ready'])
        report = situation_report(db, SITE)
        self.assertEqual(
            report['total_payable_cents'],
            TANK_RECEIVED * PRICE + 5000)
        db.close()

    def test_decisions_are_idempotent_on_the_same_originals(self):
        db = self._prepared_db()
        first = incident_decision(db, 'ic-a', SITE, 'suspend_and_reorder',
                                  COMMANDER)
        second = incident_decision(db, 'ic-a', SITE, 'sealed_neighbor_transfer',
                                   COMMANDER)
        self.assertEqual(first, second)
        db.close()


class CustodyGuardTest(unittest.TestCase):
    """Cross-cutting rules: seals, idempotency and basis discipline."""

    def test_broken_seal_quarantines_the_delivery(self):
        db = connect(':memory:')
        pkg = build_originals(db, 'd-seal', seal_intact=False)
        with self.assertRaises(CustodyError):
            open_delivery(db, 'd-seal', SITE, test_hours=TEST_HOURS,
                          price_cents_per_liter=PRICE, **pkg)
        db.close()

    def test_delivery_is_idempotent_and_never_overwrites_originals(self):
        db = connect(':memory:')
        first = open_case_delivery(db)
        second = open_case_delivery(db)
        self.assertEqual(second['decision'], 'reused')
        self.assertEqual(second['id'], first['id'])
        # Same custody content regardless of first-call or replay.
        for key in ('status', 'signed_hot_liters', 'corrected_ref_liters',
                    'thermal_rejected_liters', 'tank_received_liters',
                    'unexplained_gap_liters',
                    'leak_range_pending_calibration'):
            self.assertEqual(first[key], second[key])
        # The 200 L hot original survives the 185 L correction.
        meter = db.execute(
            "SELECT * FROM fc_measurements WHERE id='d-2026-1:meter'").fetchone()
        correction = db.execute(
            "SELECT * FROM fc_measurements WHERE id='d-2026-1:correction'").fetchone()
        self.assertEqual(meter['value'], SIGNED_HOT)
        self.assertEqual(meter['basis'], TRUCK_HOT)
        self.assertEqual(correction['value'], CORRECTED_REF)
        self.assertEqual(correction['basis'], CONTRACT_REF)
        db.close()

    def test_missing_measurement_original_blocks_custody(self):
        db = connect(':memory:')
        record_measurement(db, 'm', SITE, 'truck_meter', SIGNED_HOT, 'L',
                           TRUCK_HOT, at=1)
        with self.assertRaises(CustodyError):
            open_delivery(db, 'd-missing', SITE, meter_id='m',
                          correction_id='nope', gauge_before_id='x',
                          gauge_after_id='y', burn_id='z', seal_ids=[],
                          test_hours=TEST_HOURS,
                          price_cents_per_liter=PRICE)
        db.close()

    def test_gauge_basis_cannot_be_truck_meter_volume(self):
        db = connect(':memory:')
        record_measurement(db, 'm', SITE, 'truck_meter', SIGNED_HOT, 'L',
                           TRUCK_HOT, at=1)
        record_measurement(db, 'c', SITE, 'volume_correction', CORRECTED_REF,
                           'L', CONTRACT_REF, source_ref='m', at=2)
        record_measurement(db, 'b1', SITE, 'tank_gauge', GAUGE_BEFORE, 'L',
                           TRUCK_HOT, at=3)  # wrong basis on a tank dip
        record_measurement(db, 'b2', SITE, 'tank_gauge', GAUGE_AFTER, 'L',
                           TANK_CHART, at=4)
        record_measurement(db, 'burn', SITE, 'generator_burn', BURN_LITERS,
                           'L', TANK_CHART, at=5)
        record_seal(db, 's', SITE, 'SEAL', True, at=6)
        with self.assertRaises(BasisMismatch):
            open_delivery(db, 'd-basis', SITE, meter_id='m',
                          correction_id='c', gauge_before_id='b1',
                          gauge_after_id='b2', burn_id='burn',
                          seal_ids=['s'], test_hours=TEST_HOURS,
                          price_cents_per_liter=PRICE)
        db.close()


if __name__ == '__main__':
    unittest.main()
