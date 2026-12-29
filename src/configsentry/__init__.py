"""ConfigSentry: offline Infrastructure-as-Code misconfiguration scanner.

Python API:

    from configsentry import Config, Severity, scan

    result = scan("infrastructure/", Config(fail_on=Severity.MEDIUM))
    for finding in result.active_findings:
        print(finding.rule_id, finding.location.file, finding.location.start_line, finding.message)
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

__version__ = "0.1.0"

__all__ = ["Config", "ConfigError", "Finding", "ResourceRisk", "ScanResult", "Severity", "__version__", "scan"]

# The names above are loaded when they are first asked for. A worker process imports only
# `configsentry.parallel` and must not pay for the rule engine, the graph library and the report
# writers before it can parse its first file (tests/test_parallel.py).
_HOME = {
    "Config": "configsentry.config",
    "ConfigError": "configsentry.config",
    "Finding": "configsentry.models",
    "ResourceRisk": "configsentry.models",
    "ScanResult": "configsentry.models",
    "Severity": "configsentry.models",
    "scan": "configsentry.scanner",
}

if TYPE_CHECKING:
    from configsentry.config import Config, ConfigError
    from configsentry.models import Finding, ResourceRisk, ScanResult, Severity
    from configsentry.scanner import scan


def __getattr__(name: str) -> Any:
    home = _HOME.get(name)
    if home is None:
        raise AttributeError(f"module 'configsentry' has no attribute {name!r}")
    value = getattr(import_module(home), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_HOME})
