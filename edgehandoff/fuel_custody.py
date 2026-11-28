"""Fuel custody chain: measurement originals, usable reserve and settlements.

``fuel_reserve`` trusts a signed driver receipt. This module does not: every
physical figure is kept as a *measurement original* with its own unit basis
and calibration status. Hot truck-meter liters can never be added to
tank-chart liters; readiness is derived only from verified-quality, pumpable
fuel divided by the generator's measured burn rate; supplier payable, leak
loss, environmental disposal and cross-site transfers are separate ledger
entries that are never netted against each other.

Bases (a basis is part of the unit, not a label):

* ``truck_hot``       - vehicle flow meter volume at observed fuel temperature
* ``contract_ref``    - volume corrected to the contract reference temperature
* ``tank_chart_ref``  - calibrated site tank dip/chart volume (reference basis)
* ``engine_hours``    - generator test run, liters drawn from the site tank

Settlement rule while the meter probe is uncalibrated: only tank-evidenced
volume is undisputed payable; the thermal difference is never payable and the
residual gap is held until an independent calibration makes it recomputable.
"""

DRIVER = 'driver'
CUSTODIAN = 'custodian'
COMMANDER = 'incident_commander'
CALIBRATION_AUTHORITY = 'calibration_authority'
ENV_AUTHORITY = 'environmental_authority'

TRUCK_HOT = 'truck_hot'
CONTRACT_REF = 'contract_ref'
TANK_CHART = 'tank_chart_ref'
ENGINE_HOURS = 'engine_hours'
REF_BASES = (CONTRACT_REF, TANK_CHART)

MEASUREMENT_KINDS = (
    'truck_meter', 'tank_gauge', 'volume_correction', 'generator_burn',
    'soil_sample', 'calibration',
)
QUALITY_RESULTS = ('pass', 'water_detected', 'fail')

# Ledger kinds, kept deliberately separate so a leak can never be quietly
# booked as a supplier short delivery or vice versa.
LEDGER_TYPES = (
    'supplier_provisional', 'supplier_final', 'supplier_short',
    'supplier_reorder', 'thermal_rejected', 'disputed_hold',
    'leak_pending', 'environmental_water', 'environmental_soil',
    'transfer_out', 'transfer_in', 'temporary_resupply',
)


class CustodyError(ValueError):
    """A custody-chain rule was violated."""


class BasisMismatch(CustodyError):
    """Liters on different unit bases were about to be combined."""


class AuthorityError(CustodyError):
    """The role may not take this custody action yet."""


# --------------------------------------------------------------------------
# Pure physics / arithmetic - no database, fully recomputable later.
# --------------------------------------------------------------------------

def correct_to_reference(metered_liters, *, observed_temp_c=None,
                         ref_temp_c=15.0, thermal_coeff_per_c=None,
                         observed_density=None, ref_density=None):
    """Convert hot metered volume to contract reference temperature volume.

    Either give both densities (mass-conserving ratio, the preferred custody
    method) or observed/reference temperatures plus a thermal expansion
    coefficient. The returned value is a *new* measurement original; the hot
    meter reading is never overwritten.
    """
    if metered_liters < 0:
        raise CustodyError('negative metered volume')
    if observed_density is not None and ref_density is not None:
        if observed_density <= 0 or ref_density <= 0:
            raise CustodyError('densities must be positive')
        factor = observed_density / ref_density
    elif (observed_temp_c is not None and thermal_coeff_per_c is not None):
        factor = 1.0 - thermal_coeff_per_c * (observed_temp_c - ref_temp_c)
        if factor <= 0:
            raise CustodyError('thermal correction out of range')
    else:
        raise CustodyError('need densities or temperatures plus coefficient')
    return round(metered_liters * factor, 6)


def burn_rate_from_test(test_burn_liters, test_hours):
    """Real generator burn rate (L/h) from a witnessed test run."""
    if test_hours <= 0:
        raise CustodyError('test run duration must be positive')
    if test_burn_liters < 0:
        raise CustodyError('negative test burn')
    return round(test_burn_liters / test_hours, 6)


def assert_same_basis(left_basis, right_basis):
    """Refuse to combine liters whose unit bases differ."""
    if left_basis != right_basis:
        raise BasisMismatch(
            f'cannot combine {left_basis} liters with {right_basis} liters; '
            'correct to a common reference original first')


def _r(value):
    return round(float(value), 6)


# --------------------------------------------------------------------------
# Schema
# --------------------------------------------------------------------------

_DDL = """
CREATE TABLE IF NOT EXISTS fc_measurements(
  id TEXT PRIMARY KEY, site TEXT, kind TEXT, basis TEXT, value REAL,
  unit TEXT, status TEXT, source_ref TEXT, at INTEGER, detail TEXT);
CREATE TABLE IF NOT EXISTS fc_seals(
  id TEXT PRIMARY KEY, site TEXT, code TEXT, intact INTEGER, at INTEGER);
CREATE TABLE IF NOT EXISTS fc_deliveries(
  id TEXT PRIMARY KEY, site TEXT, meter_id TEXT, correction_id TEXT,
  gauge_before_id TEXT, gauge_after_id TEXT, burn_id TEXT, seal_ids TEXT,
  test_hours REAL, price_cents INTEGER, status TEXT,
  signed_liters REAL, corrected_liters REAL, thermal_delta REAL,
  tank_received REAL, unexplained REAL);
CREATE TABLE IF NOT EXISTS fc_quality(
  id TEXT PRIMARY KEY, site TEXT, delivery_id TEXT, water_liters REAL,
  dead_stock_liters REAL, result TEXT, status TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS fc_tank_state(
  site TEXT PRIMARY KEY, gauge_liters REAL, water_liters REAL,
  dead_stock_liters REAL, quality_status TEXT, minimum_liters REAL,
  burn_rate_lph REAL, delivery_id TEXT);
CREATE TABLE IF NOT EXISTS fc_ledger(
  id TEXT PRIMARY KEY, site TEXT, kind TEXT, liters REAL, cents INTEGER,
  status TEXT, ref_id TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS fc_reserve(
  site TEXT PRIMARY KEY, minimum_liters REAL, burn_rate_lph REAL,
  usable_liters REAL, runtime_hours REAL, committable_hours REAL,
  ready INTEGER, basis_status TEXT, reasons TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS fc_transfers(
  id TEXT PRIMARY KEY, from_site TEXT, to_site TEXT, liters REAL,
  seal_out TEXT, seal_in TEXT, cost_cents INTEGER, status TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS fc_calibrations(
  id TEXT PRIMARY KEY, site TEXT, delivery_id TEXT, true_delivered REAL,
  leak_liters REAL, short_vs_corrected REAL, short_vs_invoice REAL,
  thermal_rejected REAL, payable_cents REAL, at INTEGER);
CREATE TABLE IF NOT EXISTS fc_restatements(
  id TEXT PRIMARY KEY, site TEXT, delivery_id TEXT, book_liters REAL,
  physical_usable REAL, overstated_liters REAL, overstated_hours REAL,
  leak_hours REAL, reasons TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS fc_decisions(
  id TEXT PRIMARY KEY, site TEXT, action TEXT, role TEXT, status TEXT,
  window_hours REAL, detail TEXT, at INTEGER);
"""


def _ensure(db):
    db.executescript(_DDL)


def _get(db, table, key, key_col='id'):
    row = db.execute(
        f'SELECT * FROM {table} WHERE {key_col}=?', (key,)).fetchone()
    return dict(row) if row else None


# --------------------------------------------------------------------------
# Measurement originals and seals
# --------------------------------------------------------------------------

def record_measurement(db, measurement_id, site, kind, value, unit, basis,
                       status='provisional', source_ref=None, at=0,
                       detail=None):
    """Record one measurement original. Never overwritten by later originals."""
    _ensure(db)
    if kind not in MEASUREMENT_KINDS:
        raise CustodyError(f'unknown measurement kind {kind}')
    old = _get(db, 'fc_measurements', measurement_id)
    if old:
        return {'decision': 'reused', 'id': measurement_id,
                'value': old['value'], 'basis': old['basis'],
                'status': old['status']}
    if value < 0:
        raise CustodyError('negative measurement value')
    db.execute(
        'INSERT INTO fc_measurements VALUES(?,?,?,?,?,?,?,?,?,?)',
        (measurement_id, site, kind, basis, float(value), unit, status,
         source_ref, at, detail))
    return {'decision': 'recorded', 'id': measurement_id, 'value': float(value),
            'basis': basis, 'status': status}


def record_seal(db, seal_id, site, code, intact, at=0):
    _ensure(db)
    old = _get(db, 'fc_seals', seal_id)
    if old:
        return {'decision': 'reused', 'id': seal_id, 'intact': bool(old['intact'])}
    db.execute('INSERT INTO fc_seals VALUES(?,?,?,?,?)',
               (seal_id, site, code, 1 if intact else 0, at))
    return {'decision': 'recorded', 'id': seal_id, 'intact': bool(intact)}


# --------------------------------------------------------------------------
# Physical delivery: the custody package
# --------------------------------------------------------------------------

def open_delivery(db, delivery_id, site, *, meter_id, correction_id,
                  gauge_before_id, gauge_after_id, burn_id, seal_ids,
                  test_hours, price_cents_per_liter,
                  role=CUSTODIAN, at=0):
    """Open a custody delivery from its full set of measurement originals.

    The driver's signature only attests the truck meter reading; it never
    proves what the site tank received. A broken seal, a missing original or a
    basis mix (e.g. feeding hot meter liters into the tank balance) blocks
    the delivery.
    """
    _ensure(db)
    if role == DRIVER:
        raise AuthorityError('a driver signature cannot open site custody; '
                             'the site custodian records receipt')
    if role != CUSTODIAN:
        raise AuthorityError(f'role {role} cannot open a delivery')
    old = _get(db, 'fc_deliveries', delivery_id)
    if old is not None:
        return {
            'decision': 'reused', 'id': delivery_id,
            'status': old['status'],
            'signed_hot_liters': old['signed_liters'],
            'corrected_ref_liters': old['corrected_liters'],
            'thermal_rejected_liters': old['thermal_delta'],
            'tank_received_liters': old['tank_received'],
            'unexplained_gap_liters': max(0.0, old['unexplained']),
            'leak_range_pending_calibration':
                [0.0, max(0.0, old['unexplained'])],
        }

    meter = _require_measurement(db, meter_id, 'truck_meter')
    correction = _require_measurement(db, correction_id, 'volume_correction')
    before = _require_measurement(db, gauge_before_id, 'tank_gauge')
    after = _require_measurement(db, gauge_after_id, 'tank_gauge')
    burn = _require_measurement(db, burn_id, 'generator_burn')

    if meter['basis'] != TRUCK_HOT:
        raise BasisMismatch('truck meter must be recorded on its hot basis; '
                            'do not relabel it as reference volume')
    if correction['basis'] != CONTRACT_REF:
        raise BasisMismatch('temperature/density correction must be produced '
                            'on the contract reference basis')
    if correction.get('source_ref') != meter_id:
        raise CustodyError('correction original must derive from this meter')
    # The tank balance may only add tank-chart (reference) quantities.
    for gauge in (before, after):
        if gauge['basis'] != TANK_CHART:
            raise BasisMismatch('tank gauges must use the calibrated tank '
                                'chart basis, not truck meter volume')
    if burn['basis'] != TANK_CHART:
        raise BasisMismatch('generator burn is tank draw-down; record it on '
                            'the tank chart basis')
    assert_same_basis(before['basis'], after['basis'])
    assert_same_basis(before['basis'], burn['basis'])

    for seal_id in seal_ids:
        seal = _get(db, 'fc_seals', seal_id)
        if seal is None:
            raise CustodyError(f'seal {seal_id} missing from custody package')
        if not seal['intact']:
            raise CustodyError(f'seal {seal_id} broken; delivery quarantined')

    signed = _r(meter['value'])
    corrected = _r(correction['value'])
    thermal_delta = _r(signed - corrected)
    if thermal_delta < 0:
        raise CustodyError('corrected volume exceeds hot meter reading')
    # All terms below are tank-chart reference liters: same basis, safe to add.
    tank_received = _r(after['value'] - before['value'] + burn['value'])
    if tank_received < 0:
        raise CustodyError('tank gauge delta implies negative receipt')
    unexplained = _r(corrected - tank_received)

    db.execute(
        'INSERT INTO fc_deliveries VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (delivery_id, site, meter_id, correction_id, gauge_before_id,
         gauge_after_id, burn_id, ','.join(seal_ids), float(test_hours),
         int(price_cents_per_liter), 'signed_pending_verification',
         signed, corrected, thermal_delta, tank_received, unexplained))

    # Four separate provisional positions. Nothing is netted or hidden.
    _ledger(db, f'{delivery_id}:thermal', site, 'thermal_rejected',
            thermal_delta, 0, 'rejected_basis', delivery_id, at)
    _ledger(db, f'{delivery_id}:provisional', site, 'supplier_provisional',
            tank_received, _r(tank_received * price_cents_per_liter),
            'undisputed_tank_evidence', delivery_id, at)
    if unexplained > 0:
        _ledger(db, f'{delivery_id}:hold', site, 'disputed_hold',
                unexplained, _r(unexplained * price_cents_per_liter),
                'held_pending_calibration', delivery_id, at)

    return {
        'decision': 'recorded', 'id': delivery_id,
        'status': 'signed_pending_verification',
        'signed_hot_liters': signed, 'corrected_ref_liters': corrected,
        'thermal_rejected_liters': thermal_delta,
        'tank_received_liters': tank_received,
        'unexplained_gap_liters': max(0.0, unexplained),
        'leak_range_pending_calibration': [0.0, max(0.0, unexplained)],
    }


def _require_measurement(db, measurement_id, expected_kind):
    row = _get(db, 'fc_measurements', measurement_id)
    if row is None:
        raise CustodyError(f'measurement {measurement_id} not on record')
    if row['kind'] != expected_kind:
        raise CustodyError(
            f'{measurement_id} is {row["kind"]}, expected {expected_kind}')
    return row


def _ledger(db, entry_id, site, kind, liters, cents, status, ref_id, at=0):
    if kind not in LEDGER_TYPES:
        raise CustodyError(f'unknown ledger kind {kind}')
    if _get(db, 'fc_ledger', entry_id):
        return False
    db.execute('INSERT INTO fc_ledger VALUES(?,?,?,?,?,?,?,?)',
               (entry_id, site, kind, _r(liters), int(cents), status,
                ref_id, at))
    return True


# --------------------------------------------------------------------------
# Tank state, fuel quality and water remediation
# --------------------------------------------------------------------------

def register_tank(db, site, *, gauge_liters, minimum_liters,
                  water_liters=0.0, dead_stock_liters=0.0,
                  quality_status='unverified', burn_rate_lph=None,
                  delivery_id=None):
    """Register a site tank's physical state and its minimum operable reserve."""
    _ensure(db)
    if gauge_liters < 0 or water_liters < 0 or dead_stock_liters < 0:
        raise CustodyError('negative tank quantity')
    if water_liters + dead_stock_liters > gauge_liters + 1e-9:
        raise CustodyError('water plus dead stock exceed gauged volume')
    db.execute(
        'INSERT INTO fc_tank_state VALUES(?,?,?,?,?,?,?,?) '
        'ON CONFLICT(site) DO UPDATE SET gauge_liters=excluded.gauge_liters,'
        'water_liters=excluded.water_liters,'
        'dead_stock_liters=excluded.dead_stock_liters,'
        'quality_status=excluded.quality_status,'
        'minimum_liters=excluded.minimum_liters,'
        'burn_rate_lph=excluded.burn_rate_lph,'
        'delivery_id=excluded.delivery_id',
        (site, float(gauge_liters), float(water_liters),
         float(dead_stock_liters), quality_status, float(minimum_liters),
         None if burn_rate_lph is None else float(burn_rate_lph),
         delivery_id))
    return {'decision': 'registered', 'site': site,
            'gauge_liters': float(gauge_liters)}


def record_quality(db, sample_id, site, delivery_id, water_liters,
                   dead_stock_liters, result, at=0):
    """Record a fuel quality sample. Water and unpumpable dead stock are
    explicitly excluded from usable fuel."""
    _ensure(db)
    if result not in QUALITY_RESULTS:
        raise CustodyError(f'unknown quality result {result}')
    old = _get(db, 'fc_quality', sample_id)
    if old:
        return {'decision': 'reused', 'id': sample_id, 'result': old['result']}
    state = _get(db, 'fc_tank_state', site, 'site')
    if state is None:
        raise CustodyError(f'tank for site {site} not registered')
    db.execute('INSERT INTO fc_quality VALUES(?,?,?,?,?,?,?,?)',
               (sample_id, site, delivery_id, float(water_liters),
                float(dead_stock_liters), result, 'verified', at))
    db.execute(
        'UPDATE fc_tank_state SET water_liters=?, dead_stock_liters=?,'
        'quality_status=?, delivery_id=? WHERE site=?',
        (float(water_liters), float(dead_stock_liters), result,
         delivery_id, site))
    return {'decision': 'recorded', 'id': sample_id, 'result': result,
            'usable_blocked_liters': _r(water_liters + dead_stock_liters)}


def pump_water(db, action_id, site, quality_sample_id, at=0):
    """Remove tank-bottom water: environmental disposal, not usable fuel."""
    _ensure(db)
    sample = _get(db, 'fc_quality', quality_sample_id)
    if sample is None or sample['site'] != site:
        raise CustodyError('quality sample not found for site')
    if sample['water_liters'] <= 0:
        raise CustodyError('sample shows no water to remove')
    if _get(db, 'fc_ledger', action_id):
        return {'decision': 'reused', 'id': action_id}
    water = _r(sample['water_liters'])
    db.execute(
        'UPDATE fc_tank_state SET gauge_liters=gauge_liters-?, water_liters=0,'
        "quality_status='retest_required' WHERE site=?", (water, site))
    _ledger(db, action_id, site, 'environmental_water', water, 0,
            'disposed_tank_bottom_water', quality_sample_id, at)
    return {'decision': 'disposed', 'id': action_id,
            'environmental_water_liters': water}


# --------------------------------------------------------------------------
# Reserve evaluation: usable liters and committable hours
# --------------------------------------------------------------------------

def _latest_delivery(db, site):
    row = db.execute(
        'SELECT * FROM fc_deliveries WHERE site=? ORDER BY rowid DESC LIMIT 1',
        (site,)).fetchone()
    return dict(row) if row else None


def _measured_rate(db, site, state):
    delivery = _latest_delivery(db, site)
    if delivery is not None:
        rate = burn_rate_from_test(
            _require_measurement(db, delivery['burn_id'], 'generator_burn')
            ['value'], delivery['test_hours'])
        return rate, delivery
    if state['burn_rate_lph']:
        return float(state['burn_rate_lph']), None
    raise CustodyError('no measured generator burn rate for site ' + site)


def evaluate_reserve(db, site, minimum_liters=None, at=0):
    """Evaluate readiness from physical tank state and measured burn rate."""
    _ensure(db)
    state = _get(db, 'fc_tank_state', site, 'site')
    if state is None:
        raise CustodyError(f'tank for site {site} not registered')
    if minimum_liters is not None:
        db.execute('UPDATE fc_tank_state SET minimum_liters=? WHERE site=?',
                   (float(minimum_liters), site))
        state = _get(db, 'fc_tank_state', site, 'site')
    minimum = float(state['minimum_liters'])
    rate, delivery = _measured_rate(db, site, state)

    gauge = float(state['gauge_liters'])
    water = float(state['water_liters'])
    dead = float(state['dead_stock_liters'])
    usable = _r(gauge - water - dead)
    if usable < -1e-9:
        raise CustodyError('water and dead stock exceed gauged volume')
    usable = max(0.0, usable)
    runtime_hours = _r(usable / rate)

    reasons = []
    if state['quality_status'] != 'pass':
        reasons.append('fuel_quality_not_verified:'
                       + state['quality_status'])
    if usable + 1e-9 < minimum:
        reasons.append('below_minimum_reserve')
    ready = not reasons
    committable = (_r(max(0.0, usable - minimum) / rate) if ready else 0.0)

    basis_status = 'calibrated'
    if delivery is not None and delivery['status'] != 'calibrated':
        basis_status = 'provisional_meter_tank_evidence_only'

    db.execute(
        'INSERT INTO fc_reserve VALUES(?,?,?,?,?,?,?,?,?,?) '
        'ON CONFLICT(site) DO UPDATE SET minimum_liters=excluded.minimum_liters,'
        'burn_rate_lph=excluded.burn_rate_lph,'
        'usable_liters=excluded.usable_liters,'
        'runtime_hours=excluded.runtime_hours,'
        'committable_hours=excluded.committable_hours,'
        'ready=excluded.ready,basis_status=excluded.basis_status,'
        'reasons=excluded.reasons,at=excluded.at',
        (site, minimum, rate, usable, runtime_hours, committable,
         1 if ready else 0, basis_status, ','.join(reasons), at))
    return {
        'site': site, 'ready': ready, 'usable_liters': usable,
        'gauge_liters': gauge, 'water_liters': water,
        'dead_stock_liters': dead, 'minimum_liters': minimum,
        'burn_rate_lph': rate, 'runtime_hours_total': runtime_hours,
        'committable_hours': committable, 'basis_status': basis_status,
        'reasons': reasons,
    }


# --------------------------------------------------------------------------
# Probe calibration: recomputable supplier shortfall and leak split
# --------------------------------------------------------------------------

def finalize_calibration(db, calibration_id, site, delivery_id,
                         true_delivered_ref_liters, role, at=0):
    """Independent calibration result. Recomputes every figure from the
    stored originals, so the supplier difference is fully reproducible."""
    _ensure(db)
    if role != CALIBRATION_AUTHORITY:
        raise AuthorityError('only the calibration authority may finalize the '
                             'meter probe; provisional evidence is not enough')
    delivery = _get(db, 'fc_deliveries', delivery_id)
    if delivery is None or delivery['site'] != site:
        raise CustodyError('delivery not found for site')
    if _get(db, 'fc_calibrations', calibration_id):
        old = _get(db, 'fc_calibrations', calibration_id)
        return {'decision': 'reused', 'id': calibration_id,
                'true_delivered_ref_liters': old['true_delivered'],
                'thermal_rejected_liters': old['thermal_rejected'],
                'supplier_short_vs_corrected_liters':
                    max(0.0, old['short_vs_corrected']),
                'supplier_short_vs_invoice_liters':
                    max(0.0, old['short_vs_invoice']),
                'leak_liters_pending_soil': old['leak_liters'],
                'supplier_payable_cents': old['payable_cents']}

    d = _r(true_delivered_ref_liters)
    corrected = delivery['corrected_liters']
    tank_received = delivery['tank_received']
    signed = delivery['signed_liters']
    price = delivery['price_cents']

    leak = _r(d - tank_received)
    short_corrected = _r(corrected - d)
    short_invoice = _r(signed - d)
    payable = _r(d * price)

    record_measurement(
        db, f'{calibration_id}:measurement', site, 'calibration', d, 'L',
        CONTRACT_REF, status='calibrated', source_ref=delivery['meter_id'],
        at=at, detail='independent probe recalibration')

    # Provisional positions are superseded, never deleted: audit trail first.
    db.execute("UPDATE fc_ledger SET status='superseded_by_calibration' "
               "WHERE ref_id=? AND kind IN ('supplier_provisional',"
               "'disputed_hold')", (delivery_id,))
    _ledger(db, f'{delivery_id}:final', site, 'supplier_final', d, payable,
            'calibrated_reference_volume', delivery_id, at)
    if short_invoice > 0:
        _ledger(db, f'{delivery_id}:short', site, 'supplier_short',
                short_invoice, 0, 'rejected_invoice_volume', delivery_id, at)
    if leak > 0:
        _ledger(db, f'{delivery_id}:leak', site, 'leak_pending', leak, 0,
                'awaiting_soil_confirmation', delivery_id, at)
    db.execute("UPDATE fc_deliveries SET status='calibrated' WHERE id=?",
               (delivery_id,))
    db.execute(
        'INSERT INTO fc_calibrations VALUES(?,?,?,?,?,?,?,?,?,?)',
        (calibration_id, site, delivery_id, d, max(0.0, leak),
         short_corrected, short_invoice, delivery['thermal_delta'],
         float(payable), at))
    return {
        'decision': 'calibrated', 'id': calibration_id,
        'true_delivered_ref_liters': d,
        'thermal_rejected_liters': delivery['thermal_delta'],
        'supplier_short_vs_corrected_liters': max(0.0, short_corrected),
        'supplier_short_vs_invoice_liters': max(0.0, short_invoice),
        'leak_liters_pending_soil': max(0.0, leak),
        'supplier_payable_cents': payable,
    }


# --------------------------------------------------------------------------
# Soil confirmation and commitment restatement
# --------------------------------------------------------------------------

def record_soil_sample(db, sample_id, site, delivery_id,
                       hydrocarbons_detected, at=0):
    _ensure(db)
    if _get(db, 'fc_measurements', sample_id):
        return {'decision': 'reused', 'id': sample_id}
    record_measurement(
        db, sample_id, site, 'soil_sample',
        1.0 if hydrocarbons_detected else 0.0, 'boolean', TANK_CHART,
        status='verified', source_ref=delivery_id, at=at,
        detail='hydrocarbons ' + ('detected' if hydrocarbons_detected
                                  else 'not_detected'))
    if not hydrocarbons_detected:
        # Clean soil closes the leak branch: every pending leak liter is
        # reclassified as supplier short delivery on the separate ledger.
        pending = [dict(r) for r in db.execute(
            "SELECT * FROM fc_ledger WHERE ref_id=? AND kind='leak_pending'",
            (delivery_id,))]
        for row in pending:
            db.execute("UPDATE fc_ledger SET status='reclassified_as_short' "
                       'WHERE id=?', (row['id'],))
            _ledger(db, row['id'] + ':short', site, 'supplier_short',
                    row['liters'], 0, 'negative_soil_sample_short_delivery',
                    delivery_id, at)
    return {'decision': 'recorded', 'id': sample_id,
            'hydrocarbons_detected': bool(hydrocarbons_detected)}


def confirm_leak(db, site, delivery_id, leak_liters, role, at=0):
    """Move the calibrated leak into environmental disposal and restate hours."""
    _ensure(db)
    if role != ENV_AUTHORITY:
        raise AuthorityError('only the environmental authority can confirm a '
                             'soil leak from sampling evidence')
    calibration = db.execute(
        'SELECT * FROM fc_calibrations WHERE delivery_id=?',
        (delivery_id,)).fetchone()
    if calibration is None:
        raise CustodyError('calibration required before leak confirmation')
    calibration = dict(calibration)
    leak = _r(leak_liters)
    if abs(leak - calibration['leak_liters']) > 1e-6:
        raise CustodyError(
            f'confirmed leak {leak} disagrees with calibrated '
            f"{calibration['leak_liters']}; reopen the calibration instead")
    entry_id = f'{delivery_id}:soil'
    if not _ledger(db, entry_id, site, 'environmental_soil', leak, 0,
                   'soil_remediation_scope', delivery_id, at):
        return {'decision': 'reused', 'id': entry_id}
    db.execute("UPDATE fc_ledger SET status='confirmed_in_soil' WHERE id=?",
               (f'{delivery_id}:leak',))
    restatement = restate_commitment(
        db, f'{delivery_id}:restatement', site, delivery_id, at=at)
    return {'decision': 'leak_confirmed', 'id': entry_id,
            'environmental_soil_liters': leak,
            'restatement': restatement}


def restate_commitment(db, restatement_id, site, delivery_id, at=0):
    """Compare the paper (signed-receipt) claim against physical usable fuel.

    Any operable hours previously promised from book liters are revoked and
    the overstatement is split into thermal, short-delivery, leak and
    water/dead-stock components, all recomputable from stored originals.
    """
    _ensure(db)
    old = _get(db, 'fc_restatements', restatement_id)
    if old:
        return {'decision': 'reused', 'id': restatement_id,
                'book_claim_liters': old['book_liters'],
                'physical_usable_liters': old['physical_usable'],
                'overstated_liters': old['overstated_liters'],
                'overstated_hours': old['overstated_hours'],
                'leak_component_hours': old['leak_hours'],
                'reasons': old['reasons']}
    delivery = _get(db, 'fc_deliveries', delivery_id)
    state = _get(db, 'fc_tank_state', site, 'site')
    rate, _ = _measured_rate(db, site, state)
    before = _require_measurement(db, delivery['gauge_before_id'],
                                  'tank_gauge')['value']
    # The old paper formula: nominal before + signed receipt - test burn.
    book_liters = _r(before + delivery['signed_liters']
                     - _require_measurement(db, delivery['burn_id'],
                                            'generator_burn')['value'])
    physical = _r(state['gauge_liters'] - state['water_liters']
                  - state['dead_stock_liters'])
    overstated = max(0.0, _r(book_liters - physical))
    overstated_hours = _r(overstated / rate)

    leak_hours = 0.0
    cal = db.execute('SELECT * FROM fc_calibrations WHERE delivery_id=?',
                     (delivery_id,)).fetchone()
    water_pumped = _r(db.execute(
        "SELECT COALESCE(SUM(liters),0) FROM fc_ledger WHERE site=? AND "
        "kind='environmental_water'", (site,)).fetchone()[0])
    water_component = _r(water_pumped + state['water_liters'])
    dead = float(state['dead_stock_liters'])
    components = []
    if cal:
        cal = dict(cal)
        # Invoice-vs-truth overstatement includes the thermal component;
        # keep the split visible so every liter is traceable to an original.
        components.append(f"meter_overstatement_vs_invoice:{_r(delivery['signed_liters'] - cal['true_delivered'])}")
        components.append(f"of_which_thermal:{delivery['thermal_delta']}")
        components.append(f"of_which_probe_error:{cal['short_vs_corrected']}")
        components.append(f"leak:{cal['leak_liters']}")
        leak_hours = _r(cal['leak_liters'] / rate)
    else:
        components.append(f"thermal_rejected:{delivery['thermal_delta']}")
        components.append(
            f"unexplained_gap:{max(0.0, delivery['unexplained'])}")
    components.append(f"water_disposed_or_in_tank:{water_component}")
    components.append(f"unpumpable_dead_stock:{dead}")
    db.execute(
        'INSERT INTO fc_restatements VALUES(?,?,?,?,?,?,?,?,?,?)',
        (restatement_id, site, delivery_id, book_liters, physical,
         overstated, overstated_hours, leak_hours, ';'.join(components), at))
    # A readiness row built on book liters is revoked until re-evaluated on
    # physical evidence.
    db.execute('UPDATE fc_reserve SET ready=0, '
               "basis_status='restated_after_leak' WHERE site=?", (site,))
    return {'decision': 'restated', 'id': restatement_id,
            'book_claim_liters': book_liters,
            'physical_usable_liters': physical,
            'overstated_liters': overstated,
            'overstated_hours': overstated_hours,
            'leak_component_hours': leak_hours,
            'reasons': ';'.join(components)}


# --------------------------------------------------------------------------
# Sealed cross-site transfer: both minimum reserves must survive
# --------------------------------------------------------------------------

def transfer_between_sites(db, transfer_id, from_site, to_site, liters, *,
                           seal_out_id, seal_in_id, cost_cents,
                           role=COMMANDER, at=0):
    """Move tested fuel in a sealed mobile tank between two sites.

    The batch is deducted from the source *before* being added to the
    destination, so it can never appear in both sites' ready reserves. The
    transfer is refused if it would leave the source below its own minimum.
    """
    _ensure(db)
    if role != COMMANDER:
        raise AuthorityError('only the incident commander may order a '
                             'cross-site transfer while calibration is open')
    old = _get(db, 'fc_transfers', transfer_id)
    if old:
        return {'decision': 'reused', 'id': transfer_id,
                'liters': old['liters'], 'status': old['status']}
    liters = _r(liters)
    if liters <= 0:
        raise CustodyError('transfer volume must be positive')
    source = _get(db, 'fc_tank_state', from_site, 'site')
    dest = _get(db, 'fc_tank_state', to_site, 'site')
    if source is None or dest is None:
        raise CustodyError('both sites must have registered tanks')
    if source['quality_status'] != 'pass':
        raise CustodyError('only verified-quality fuel may be transferred')
    for seal_id in (seal_out_id, seal_in_id):
        seal = _get(db, 'fc_seals', seal_id)
        if seal is None or not seal['intact']:
            raise CustodyError(f'seal {seal_id} missing or broken')

    source_usable = _r(source['gauge_liters'] - source['water_liters']
                       - source['dead_stock_liters'])
    source_after = _r(source_usable - liters)
    if source_after + 1e-9 < source['minimum_liters']:
        raise CustodyError(
            f'transfer would leave {from_site} with {source_after}L below its '
            f"{source['minimum_liters']}L minimum; same fuel cannot back two "
            'ready reserves')

    db.execute('UPDATE fc_tank_state SET gauge_liters=gauge_liters-? '
               'WHERE site=?', (liters, from_site))
    db.execute('UPDATE fc_tank_state SET gauge_liters=gauge_liters+? '
               'WHERE site=?', (liters, to_site))
    db.execute(
        'INSERT INTO fc_transfers VALUES(?,?,?,?,?,?,?,?,?)',
        (transfer_id, from_site, to_site, liters, seal_out_id, seal_in_id,
         int(cost_cents), 'sealed_delivered', at))
    _ledger(db, f'{transfer_id}:out', from_site, 'transfer_out', liters, 0,
            'sealed_batch_out', transfer_id, at)
    _ledger(db, f'{transfer_id}:in', to_site, 'transfer_in', liters,
            int(cost_cents), 'sealed_batch_in_cost_due', transfer_id, at)

    source_state = evaluate_reserve(db, from_site, at=at)
    dest_state = evaluate_reserve(db, to_site, at=at)
    if not source_state['ready'] or source_state['usable_liters'] + 1e-9 \
            < source_state['minimum_liters']:
        # Defensive: the pre-check above should already guarantee this.
        raise CustodyError('source minimum reserve failed after transfer')
    return {'decision': 'transferred', 'id': transfer_id, 'liters': liters,
            'cost_cents': int(cost_cents),
            'source_after': source_state, 'destination_after': dest_state}


def temporary_resupply(db, resupply_id, site, liters, price_cents_per_liter,
                       role=COMMANDER, at=0):
    """The neighbor's own temporary replenishment after lending fuel."""
    _ensure(db)
    if role != COMMANDER:
        raise AuthorityError('resupply requires incident commander')
    if _get(db, 'fc_ledger', resupply_id):
        return {'decision': 'reused', 'id': resupply_id}
    liters = _r(liters)
    state = _get(db, 'fc_tank_state', site, 'site')
    if state is None:
        raise CustodyError('tank not registered')
    db.execute('UPDATE fc_tank_state SET gauge_liters=gauge_liters+?,'
               "quality_status='pass' WHERE site=?", (liters, site))
    _ledger(db, resupply_id, site, 'temporary_resupply', liters,
            _r(liters * price_cents_per_liter), 'tested_fuel', resupply_id,
            at)
    return {'decision': 'resupplied', 'id': resupply_id, 'liters': liters,
            'cost_cents': _r(liters * price_cents_per_liter)}


# --------------------------------------------------------------------------
# Incident commander: the two contract-allowed supply actions
# --------------------------------------------------------------------------

def incident_decision(db, decision_id, site, action, role, *,
                      minimum_liters=None, transfer_kwargs=None,
                      reorder_liters=None, reorder_price=None, at=0):
    """Record a contract action while the probe calibration is still open.

    ``suspend_and_reorder`` (action A): the backup-power commitment is
    suspended. No fuel is promised and no supplier reorder is accepted until
    independent calibration and quality confirmation; the neighbor is
    untouched.

    ``sealed_neighbor_transfer`` (action B): tested fuel arrives under seal
    from the neighbor, which must stay above its own minimum and then runs
    its own temporary resupply. Customer window, fuel source and payable are
    all recorded against the same measurement originals.
    """
    _ensure(db)
    if role != COMMANDER:
        raise AuthorityError('only the incident commander selects a supply '
                             'action; the driver and custodian cannot')
    if _get(db, 'fc_decisions', decision_id):
        old = _get(db, 'fc_decisions', decision_id)
        if old['action'] == 'suspend_and_reorder':
            before = situation_report(db, site)
            return {'decision': 'suspended', 'id': decision_id,
                    'action': old['action'],
                    'customer_window_hours': old['window_hours'],
                    'fuel_source': 'none_pending_remeasurement',
                    'supplier_payable_cents':
                        before['supplier_payable_cents'],
                    'cross_site_cost_cents': 0,
                    'neighbor_affected': False}
        report = situation_report(db, site)
        transfer = _get(db, 'fc_transfers', f'{decision_id}:transfer')
        source = _get(db, 'fc_reserve', transfer['from_site'], 'site') \
            if transfer else None
        dest = _get(db, 'fc_reserve', transfer['to_site'], 'site') \
            if transfer else None
        return {'decision': 'transferred', 'id': decision_id,
                'action': old['action'],
                'customer_window_hours': old['window_hours'],
                'fuel_source': transfer['from_site'] if transfer else None,
                'supplier_payable_cents': report['supplier_payable_cents'],
                'cross_site_cost_cents':
                    transfer['cost_cents'] if transfer else 0,
                'neighbor_affected': True,
                'source_reserve': source, 'destination_reserve': dest}

    if action == 'suspend_and_reorder':
        db.execute(
            'INSERT INTO fc_decisions VALUES(?,?,?,?,?,?,?,?)',
            (decision_id, site, action, role, 'commitment_suspended', 0.0,
             'awaiting_independent_calibration_and_quality', at))
        before = situation_report(db, site)
        return {'decision': 'suspended', 'id': decision_id,
                'action': action, 'customer_window_hours': 0.0,
                'fuel_source': 'none_pending_remeasurement',
                'supplier_payable_cents': before['supplier_payable_cents'],
                'cross_site_cost_cents': 0,
                'neighbor_affected': False}

    if action == 'sealed_neighbor_transfer':
        if not transfer_kwargs:
            raise CustodyError('transfer action requires transfer_kwargs')
        transfer = transfer_between_sites(
            db, f'{decision_id}:transfer', role=role, at=at,
            **transfer_kwargs)
        state = evaluate_reserve(
            db, site, minimum_liters=minimum_liters, at=at)
        db.execute(
            'INSERT INTO fc_decisions VALUES(?,?,?,?,?,?,?,?)',
            (decision_id, site, action, role,
             'restored_from_neighbor' if state['ready'] else 'still_short',
             state['committable_hours'],
             f"fuel from {transfer_kwargs['from_site']} under seal", at))
        report = situation_report(db, site)
        return {'decision': 'transferred', 'id': decision_id,
                'action': action,
                'customer_window_hours': state['committable_hours'],
                'fuel_source': transfer_kwargs['from_site'],
                'supplier_payable_cents': report['supplier_payable_cents'],
                'cross_site_cost_cents': transfer['cost_cents'],
                'neighbor_affected': True,
                'source_reserve': transfer['source_after'],
                'destination_reserve': transfer['destination_after']}

    raise CustodyError(f'unknown action {action}')


def reorder_qualified_fuel(db, order_id, site, delivery_id, liters,
                           price_cents_per_liter, role, at=0):
    """Action A's reorder: legal only after calibration and quality pass."""
    _ensure(db)
    if role != COMMANDER:
        raise AuthorityError('reorder requires incident commander')
    delivery = _get(db, 'fc_deliveries', delivery_id)
    if delivery is None or delivery['site'] != site:
        raise CustodyError('delivery not found for site')
    if delivery['status'] != 'calibrated':
        raise CustodyError('cannot reorder before independent calibration; '
                           'the probe finding is not signed out')
    state = _get(db, 'fc_tank_state', site, 'site')
    if state['quality_status'] != 'pass':
        raise CustodyError('cannot accept replacement fuel before tank quality '
                           'is confirmed')
    if _get(db, 'fc_ledger', order_id):
        return {'decision': 'reused', 'id': order_id}
    liters = _r(liters)
    db.execute('UPDATE fc_tank_state SET gauge_liters=gauge_liters+? '
               'WHERE site=?', (liters, site))
    _ledger(db, order_id, site, 'supplier_reorder', liters,
            _r(liters * price_cents_per_liter), 'qualified_tested_fuel',
            order_id, at)
    return {'decision': 'reordered', 'id': order_id, 'liters': liters,
            'cost_cents': _r(liters * price_cents_per_liter)}


# --------------------------------------------------------------------------
# Read model: the three acceptance quantities in one report
# --------------------------------------------------------------------------

def situation_report(db, site):
    """Aggregate the separated ledgers and current reserve evaluation."""
    _ensure(db)
    state = _get(db, 'fc_tank_state', site, 'site')
    if state is None:
        raise CustodyError(f'tank for site {site} not registered')
    reserve = _get(db, 'fc_reserve', site, 'site') or {}
    ledger = [dict(r) for r in db.execute(
        'SELECT * FROM fc_ledger WHERE site=? ORDER BY rowid', (site,))]

    def sum_liters(*kinds):
        return _r(sum(r['liters'] for r in ledger if r['kind'] in kinds))

    environmental = sum_liters('environmental_water', 'environmental_soil')
    transfer_cost = _r(sum(r['cents'] for r in ledger
                           if r['kind'] == 'transfer_in'))
    finals = [r for r in ledger if r['kind'] == 'supplier_final']
    provisionals = [r for r in ledger
                    if r['kind'] == 'supplier_provisional'
                    and r['status'] != 'superseded_by_calibration']
    reorders = [r for r in ledger if r['kind'] == 'supplier_reorder']
    resupplies = [r for r in ledger if r['kind'] == 'temporary_resupply']
    if finals:
        supplier_status = 'calibrated_final'
        supplier_cents = _r(sum(r['cents'] for r in finals)
                            + sum(r['cents'] for r in reorders))
    else:
        supplier_status = 'provisional_tank_evidence'
        supplier_cents = _r(sum(r['cents'] for r in provisionals)
                            + sum(r['cents'] for r in reorders))

    leak_confirmed = sum_liters('environmental_soil')
    pending = [dict(r) for r in db.execute(
        "SELECT * FROM fc_ledger WHERE site=? AND kind='leak_pending' "
        "AND status='awaiting_soil_confirmation'", (site,))]
    if pending:
        # Calibration exists but soil confirmation has not landed yet: the
        # calibrated leak magnitude is fixed, cause not yet environmental.
        leak_range = [0.0, pending[0]['liters']]
    else:
        row = db.execute(
            'SELECT unexplained FROM fc_deliveries WHERE site=? '
            "AND status!='calibrated' ORDER BY rowid DESC LIMIT 1",
            (site,)).fetchone()
        if row is not None and row[0] > 0:
            # Pre-calibration: every unexplained reference liter is either
            # short delivery or leak - the range is recomputable from the
            # stored measurement originals once the probe is signed out.
            leak_range = [0.0, _r(row[0])]
        else:
            leak_range = [leak_confirmed, leak_confirmed]

    return {
        'site': site,
        'ready': bool(reserve.get('ready', 0)),
        'quality_status': state['quality_status'],
        'usable_liters': reserve.get('usable_liters'),
        'minimum_liters': reserve.get('minimum_liters',
                                     state['minimum_liters']),
        'burn_rate_lph': reserve.get('burn_rate_lph'),
        'runtime_hours_total': reserve.get('runtime_hours_total'),
        'committable_hours': reserve.get('committable_hours', 0.0),
        'basis_status': reserve.get('basis_status'),
        'environmental_disposal_liters': environmental,
        'leak_liters_confirmed': leak_confirmed,
        'leak_range_pending': leak_range,
        'supplier_payable_status': supplier_status,
        'supplier_payable_cents': supplier_cents,
        'cross_site_transfer_cents': transfer_cost,
        'neighbor_resupply_cents': _r(sum(r['cents'] for r in resupplies)),
        'total_payable_cents': _r(supplier_cents + transfer_cost
                                  + sum(r['cents'] for r in resupplies)),
        'ledger': ledger,
    }
