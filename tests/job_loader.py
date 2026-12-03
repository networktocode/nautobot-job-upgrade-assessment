"""Load the Job file for unit tests without Nautobot, Django or a database.

Minimal stand-ins for ``django.conf``, ``django.db`` and
``nautobot.apps.jobs`` are registered in ``sys.modules`` (only if the real
packages are not already imported), then the Job file is executed as a
module. Only module-level helpers and methods that don't touch the ORM are
exercised by the tests.
"""

import importlib.util
import pathlib
import sys
import types

JOB_FILE = (
    pathlib.Path(__file__).resolve().parent.parent
    / "jobs"
    / "nautobot_upgrade_readiness.py"
)

_MODULE = None


def _install_stubs():
    class _Var:  # stands in for ChoiceVar / BooleanVar / TextVar
        def __init__(self, *args, **kwargs):
            self.kwargs = kwargs

    class _Job:
        pass

    django = types.ModuleType("django")
    django_conf = types.ModuleType("django.conf")
    django_conf.settings = types.SimpleNamespace()
    django_db = types.ModuleType("django.db")
    django_db.connection = None
    django.conf, django.db = django_conf, django_db

    nautobot = types.ModuleType("nautobot")
    nautobot.__version__ = "2.4.0"
    nb_apps = types.ModuleType("nautobot.apps")
    nb_jobs = types.ModuleType("nautobot.apps.jobs")
    nb_jobs.Job = _Job
    nb_jobs.ChoiceVar = nb_jobs.BooleanVar = nb_jobs.TextVar = _Var
    nb_jobs.register_jobs = lambda *jobs: None
    nautobot.apps, nb_apps.jobs = nb_apps, nb_jobs

    for name, module in {
        "django": django,
        "django.conf": django_conf,
        "django.db": django_db,
        "nautobot": nautobot,
        "nautobot.apps": nb_apps,
        "nautobot.apps.jobs": nb_jobs,
    }.items():
        sys.modules.setdefault(name, module)


def load_job_module():
    """Return the Job module (loaded once per test process)."""
    global _MODULE  # pylint: disable=global-statement
    if _MODULE is None:
        _install_stubs()
        spec = importlib.util.spec_from_file_location(
            "nautobot_upgrade_readiness_under_test", JOB_FILE
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULE = module
    return _MODULE
