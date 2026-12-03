"""Project convention: package ``__init__.py`` files stay empty; import from the defining module."""

from pathlib import Path

import oidcauthlib.cache_gate as cache_gate_package
import oidcauthlib.cache_gate.advisory_lock as advisory_lock_module
import oidcauthlib.cache_gate.version_gate as version_gate_module


def test_cache_gate_init_is_empty() -> None:
    init_file = Path(str(cache_gate_package.__file__))

    assert init_file.name == "__init__.py"
    assert init_file.stat().st_size == 0


def test_cache_gate_names_live_in_their_modules() -> None:
    assert hasattr(advisory_lock_module, "AdvisoryLock")
    assert hasattr(version_gate_module, "VersionGate")
    assert not hasattr(cache_gate_package, "AdvisoryLock")
    assert not hasattr(cache_gate_package, "VersionGate")
