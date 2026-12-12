# pylint: disable=broad-exception-caught
"""Return the shared daemon to its starting app list after an integration module.

The live suites register fixture apps and run one-shot applications whose
temporary registrations outlive the tests. The first module fixture snapshots
the app names; each module teardown deletes every name added since. System and
baseline apps are never touched, and a failed snapshot disables cleanup so a
pre-existing app list can never be deleted by mistake.

Usage (module-level fixture, runs on failures too):

    from _support import app_cleanup
    setUpModule = app_cleanup.setUpModule
    tearDownModule = app_cleanup.tearDownModule
"""
import atexit
import os
import sys
import warnings

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))  # -> src/sdk/python
from appmesh import AppMeshClient
from _support import config

# Apps the standard install ships; never delete these even when the snapshot is empty.
SYSTEM_APPS = frozenset({"dexuser", "identity", "py-exec", "py-task", "workflow"})

_baseline = None  # app names present before this process created any
_atexit_registered = False


def _new_client():
    client = AppMeshClient(base_url=config.BASE_URL)
    config.attach_test_bearer(client)
    return client


def _app_names(client):
    return {app.name for app in client.list_apps()}


def _delete_created_apps():
    """Best-effort, idempotent: delete apps missing from the process baseline."""
    if _baseline is None:
        return
    try:
        client = _new_client()
    except Exception as error:  # daemon or token gone: leave the list alone
        warnings.warn("app cleanup skipped: {!r}".format(error), RuntimeWarning)
        return
    try:
        try:
            current = _app_names(client)
        except Exception as error:
            warnings.warn("app cleanup skipped: {!r}".format(error), RuntimeWarning)
            return
        for name in sorted(current - _baseline - SYSTEM_APPS):
            try:
                client.delete_app(name)
            except Exception:
                pass
    finally:
        client.close()


def setUpModule():
    """Snapshot the starting app list once per process."""
    global _baseline, _atexit_registered
    if _baseline is not None:
        return
    client = None
    try:
        client = _new_client()
        _baseline = _app_names(client)
    except Exception as error:
        warnings.warn("app cleanup disabled, baseline snapshot failed: {!r}".format(error), RuntimeWarning)
        return
    finally:
        if client is not None:
            client.close()
    if not _atexit_registered:
        atexit.register(_delete_created_apps)
        _atexit_registered = True


def tearDownModule():
    """Delete apps registered since the baseline snapshot."""
    _delete_created_apps()
