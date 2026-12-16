"""Trial import path for the repository harness.

The scripts in this directory import `harness` from here. This file loads
the harness at the repository root. It is not a second controller. Pin,
summary, expiry, taint, and spend-cap checks are the ones in that file.
"""
import importlib.util
import os
import sys


_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ROOT_FILE = os.path.join(_ROOT, "harness.py")


def _load():
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    current = sys.modules.get("harness")
    current_file = getattr(current, "__file__", None) if current is not None else None
    if current_file and os.path.abspath(current_file) == os.path.abspath(_ROOT_FILE):
        return current
    name = "_agent_control_kit_harness"
    loaded = sys.modules.get(name)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(name, _ROOT_FILE)
    if spec is None or spec.loader is None:
        raise ImportError("harness.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_mod = _load()

Blocked = _mod.Blocked
Approval = _mod.Approval
human_approval = _mod.human_approval
delegated_approval = _mod.delegated_approval
request_approval = _mod.request_approval
review_for_approval = _mod.review_for_approval
FailureLog = _mod.FailureLog
Controller = _mod.Controller
SpendError = _mod.SpendError
SpendLedger = _mod.SpendLedger
SpendPolicy = _mod.SpendPolicy
