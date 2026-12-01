import numpy as np

from fedguard.drift import EnergyDriftDetector, ReservoirBuffer


def test_no_drift_on_same_distribution():
    rng = np.random.default_rng(0)
    d = EnergyDriftDetector()
    d.set_reference(rng.normal(-5, 1, 3000), 0.1)
    drift, _, _ = d.check(rng.normal(-5, 1, 3000), 0.1)
    assert not drift


def test_drift_on_shifted_energy():
    rng = np.random.default_rng(0)
    d = EnergyDriftDetector()
    d.set_reference(rng.normal(-5, 1, 3000), 0.1)
    drift, stat, p = d.check(rng.normal(-3, 1, 3000), 0.3)
    assert drift and p < 1e-3 and stat > 0.2


def test_reservoir_is_bounded_and_keeps_old_items():
    buf = ReservoirBuffer(10, np.random.default_rng(0))
    for i in range(1000):
        buf.add(i)
    assert len(buf.items) == 10
    assert min(buf.items) < 500                           # not just the newest items
