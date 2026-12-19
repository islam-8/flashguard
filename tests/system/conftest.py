"""Fixtures for the system tests.

Every test starts its own ``fg_ecu_sim`` process - the production bootloader and an application
model running against the wall clock - and talks to it through independent open-source tools:
python-can, can-isotp and udsoncan.  Timers of the ECU (P2, S3, the SecurityAccess lock-out, trial
boots) therefore run in real time.
"""
import faulthandler

import pytest

from support import EcuSim


@pytest.fixture(autouse=True)
def hang_watchdog():
    """Abort the whole run with a traceback if one test hangs (no pytest-timeout needed)."""
    faulthandler.dump_traceback_later(240, exit=True)
    yield
    faulthandler.cancel_dump_traceback_later()


@pytest.fixture
def make_ecu():
    made = []

    def factory(**kwargs) -> EcuSim:
        ecu = EcuSim(**kwargs)
        made.append(ecu)
        return ecu

    yield factory
    for ecu in reversed(made):
        ecu.stop()


@pytest.fixture
def ecu(make_ecu) -> EcuSim:
    """An ECU with the factory software (v1.0.0, security version 1) running from slot A."""
    sim = make_ecu()
    with sim.flasher() as f:
        assert f.wait_for_confirmation(5.0), "the factory application did not confirm itself"
    return sim


@pytest.fixture
def blank_ecu(make_ecu) -> EcuSim:
    """An ECU that left the factory without software: it stays in its bootloader."""
    return make_ecu(blank=True)
