"""Nautobot Upgrade Readiness Assessment Job.

This Job performs a deep inspection of a Nautobot instance to support an
upgrade readiness assessment. It produces a structured JSON report that
inventories installed apps, analyzes source code for upgrade complexity,
catalogs jobs and integrations, and enumerates data-model objects whose
schema changed across Nautobot major versions.

---------------------------------------------------------------------------
Version-agnostic design
---------------------------------------------------------------------------
The job detects features dynamically (model availability, settings presence,
attribute shapes) instead of assuming a specific Nautobot major version. The
same file runs on Nautobot 1.x, 2.x, and 3.x. Checks that probe a feature
unavailable on the running version emit a ``null``/``skipped`` marker
instead of an error, so the output always has the same shape and reviewers
can tell "not present" from "present but empty".

---------------------------------------------------------------------------
Data safety
---------------------------------------------------------------------------
The output contains NO device credentials, passwords, custom-field values,
or user-generated content. Only schema shape, object counts, import paths,
class names, and deprecated-pattern evidence are included.

URLs (Git remotes, webhook payload URLs) pass through ``_redact_url``:
userinfo is always stripped, and unless the ``include_full_urls`` input is
ticked only ``scheme://host[:port]`` is kept. The report's top-level
``url_detail`` field records which mode was used.

---------------------------------------------------------------------------
What the report covers (mirrors the method ordering below)
---------------------------------------------------------------------------
  A. Environment & infrastructure (Nautobot/Python/Django/DB, queue backend)
  B. Settings checks (removed settings still present)
  C. Installed apps (runtime introspection + source-code deprecation scan)
  D. App compatibility (Requires-Dist constraints vs target version)
  E. Registered jobs (metadata + per-job code analysis)
  F. Data-model inventory (DCIM/IPAM/Extras/Tenancy/Circuits counts)
  G. Integrations (outbound: SSoT, webhooks, Git repos, secrets groups)
  H. API consumers (inbound: tokens, recent changes, auth backends)
  I. Feature audits (dynamic groups, saved views, permission constraints,
     GraphQL queries)
  J. Retention metrics (ObjectChange/JobResult volumes)
  K. Crypto posture (TLS/SSH endpoint inventory from configuration, local
     OpenSSL / crypto-policy posture, optional opt-in handshake probes,
     PQ-readiness flags)

---------------------------------------------------------------------------
Deprecated-pattern catalogs
---------------------------------------------------------------------------
The source-scanner compares each app's installed Python files against a set
of catalogs adapted directly from Network-to-Code's `pylint-nautobot`
linter. Findings therefore stay aligned with what NTC's own tooling would
flag during a code review. Catalogs live in the section labeled "DEPRECATED
PATTERN CATALOGS" below.

---------------------------------------------------------------------------
Usage
---------------------------------------------------------------------------
    1. Install this file in your Nautobot Jobs directory.
    2. Run the Job from the Nautobot UI
       (Jobs -> Jobs -> Upgrade Readiness Assessment).
    3. Retrieve the JSON output from the Job Result page.
    4. Transmit the output to NTC per the agreed secure method.
"""

import importlib
import ipaddress
import json
import pathlib
import platform
import re
import time

from django.conf import settings
from django.db import connection

# The ``Job`` base class and ``ChoiceVar`` moved between ``nautobot.extras``
# (1.x) and ``nautobot.apps`` (2.x). Prefer the 2.x public location and fall
# back to the 1.x path so this file loads on any supported version.
try:
    from nautobot.apps.jobs import Job, BooleanVar, ChoiceVar, TextVar
except ImportError:
    from nautobot.extras.jobs import Job, BooleanVar, ChoiceVar, TextVar

# ``register_jobs`` is required on Nautobot 2.0+ for jobs loaded via
# ``JOBS_ROOT`` / a git repository to be picked up by the registry; it does
# not exist on 1.x, where simply defining the class is enough. Keep its import
# isolated so a missing/renamed ``register_jobs`` never takes ``Job`` or
# ``ChoiceVar`` down with it.
try:
    from nautobot.apps.jobs import register_jobs
except ImportError:
    register_jobs = None


# Path to this script itself. The source scanner excludes this file so the
# deprecated-pattern catalogs below — which necessarily contain the very
# strings we look for — don't match themselves when the job happens to be
# installed inside an app whose source tree is being analyzed.
_SELF_SOURCE_FILE = pathlib.Path(__file__).resolve()


# ============================================================================
#                          VERSION-AGNOSTIC HELPERS
# ============================================================================
# Small utilities that normalize over Nautobot / Django differences so the
# rest of the module can stay concise. Every helper swallows exceptions and
# returns ``None`` (or an empty container) on failure — the assessment must
# complete end-to-end even when individual probes fail.
# ============================================================================


def _nautobot_version_tuple():
    """Return the Nautobot version as a tuple of ints, or ``None``.

    Example: ``(1, 5, 6)``, ``(2, 3, 0)``. Used by callers to gate checks
    whose availability depends on the running major version.
    """
    try:
        import nautobot

        raw = getattr(nautobot, "__version__", "") or ""
    except Exception:
        return None
    parts = []
    for piece in raw.split(".")[:3]:
        match = re.match(r"(\d+)", piece)
        if not match:
            break
        parts.append(int(match.group(1)))
    return tuple(parts) if parts else None


def _get_distribution_metadata(dist_name):
    """Return ``(version, metadata_str)`` for an installed Python distribution.

    Uses :mod:`importlib.metadata` first (stdlib, preferred) and only falls
    back to ``pkg_resources`` if that fails, since ``pkg_resources`` is being
    removed from setuptools in newer releases.
    """
    try:
        from importlib import metadata as importlib_metadata

        try:
            version = importlib_metadata.version(dist_name)
        except importlib_metadata.PackageNotFoundError:
            return None, ""
        try:
            meta_obj = importlib_metadata.metadata(dist_name)
            meta_str = str(meta_obj).lower() if meta_obj else ""
        except Exception:
            meta_str = ""
        return version, meta_str
    except Exception:
        pass

    try:
        import pkg_resources  # pylint: disable=import-outside-toplevel

        dist = pkg_resources.get_distribution(dist_name)
        return dist.version, str(getattr(dist, "metadata", "") or "").lower()
    except Exception:
        return None, ""


def _get_requires_dist(dist_name):
    """Return the ``Requires-Dist`` entries for an installed package.

    Each entry is a raw requirement string (e.g. ``"nautobot>=1.5,<2.0"``).
    Used to read each installed app's declared Nautobot version range so we
    can gate compatibility with a target version.
    """
    try:
        from importlib import metadata as importlib_metadata

        try:
            return list(importlib_metadata.requires(dist_name) or [])
        except importlib_metadata.PackageNotFoundError:
            return []
    except Exception:
        return []


def _safe_get_model(app_label, model_name):
    """Return a Django model class, or ``None`` if it doesn't exist here.

    Using Django's ``apps.get_model`` (not a direct import) keeps this
    non-fatal on Nautobot versions where the model has been removed
    (``Site`` is gone on 2.x, ``Namespace`` is absent on 1.x, and so on).
    """
    try:
        from django.apps import apps

        return apps.get_model(app_label, model_name)
    except Exception:
        return None


def _safe_count(app_label, model_name):
    """Return ``.objects.count()`` for a model, or ``None`` if unavailable.

    ``None`` means the model doesn't exist on this version — a distinct
    signal from ``0`` (model exists, no rows). The caller relies on that
    distinction to plan data migrations.
    """
    model = _safe_get_model(app_label, model_name)
    if model is None:
        return None
    try:
        return model.objects.count()
    except Exception:
        return None


def _parse_version_string(ver):
    """Parse a dotted version string into an ``(int, int)`` major/minor tuple.

    Returns ``None`` if ``ver`` is empty or unparseable. Used for comparing
    the target-version picker choice against declared upper bounds like
    ``nautobot<2.4`` without pulling in :mod:`packaging`.
    """
    if not ver:
        return None
    pieces = str(ver).split(".")
    if not pieces:
        return None
    major_match = re.match(r"\d+", pieces[0])
    if major_match is None:
        return None
    major = int(major_match.group(0))
    minor = 0
    if len(pieces) > 1:
        minor_match = re.match(r"\d+", pieces[1])
        if minor_match is not None:
            minor = int(minor_match.group(0))
    return (major, minor)


def _count_import_occurrences(content, import_path):
    """Count real import statements in ``content`` that target ``import_path``.

    This is what replaces the old ``if imp in content`` substring check.
    Anchoring to real ``import``/``from`` statements eliminates the false
    positives where ``import_path`` simply appears in a string literal,
    docstring, or comment.

    Matched forms:
      * ``import <import_path>`` / ``import <import_path> as alias``
      * ``from <import_path> import ...``
      * ``from <parent> import <leaf>`` where ``import_path == "parent.leaf"``
    """
    escaped = re.escape(import_path)
    count = 0

    # `from <full_path> import ...`  and  `import <full_path>`
    count += len(re.findall(rf"(?m)^\s*from\s+{escaped}\s+import\b", content))
    count += len(
        re.findall(rf"(?m)^\s*import\s+{escaped}(?:\s+as\s+\w+)?\s*(?:#.*)?$", content)
    )

    # `from <parent> import <leaf>` — only meaningful when the path has a dot.
    if "." in import_path:
        parent, leaf = import_path.rsplit(".", 1)
        pattern = (
            rf"(?m)^\s*from\s+{re.escape(parent)}\s+import\s+[^\n#]*?\b"
            rf"{re.escape(leaf)}\b"
        )
        count += len(re.findall(pattern, content))

    return count


# ----------------------------------------------------------------------------
# URL redaction. Every URL that leaves this Job (report or log) goes through
# ``_redact_url``. Userinfo (``user:password@`` / ``token@``) is ALWAYS
# removed. Unless the operator ticks ``include_full_urls``, paths, query
# strings and fragments are dropped too: webhook paths and ``?token=`` query
# strings routinely carry secrets.
# ----------------------------------------------------------------------------
URL_DETAIL_HOST_ONLY = "host_only"
URL_DETAIL_FULL = "full"
_REDACTED = "<redacted>"

# host or [IPv6] with an optional numeric port: the only authority shapes we
# trust. Anything else (e.g. an unencoded "/" inside a password that makes the
# authority ambiguous) is redacted wholesale rather than risk a credential leak.
_URL_HOSTPORT_RE = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~%-]+)(?::\d*)?$")
_URL_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)$", re.DOTALL)
# scp-style Git remote: ``[user@]host:path`` (no scheme, path not "//...").
_URL_SCP_RE = re.compile(
    r"^(?:[^@\s/:]+@)?(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):(?P<path>(?!//).*)$",
    re.DOTALL,
)
# Scheme-less "[user@]host:port[/path]": a numeric port, not an scp path.
_URL_BARE_HOSTPORT_RE = re.compile(
    r"^(?:[^@\s/]+@)?(\[[0-9A-Fa-f:.]+\]:\d+|[^@\s/:\[\]]+:\d+)(/.*)?$",
    re.DOTALL,
)


def _job_input(args, kwargs, name):
    """Return Job input ``name`` from 2.x kwargs or 1.x positional form data.

    Nautobot 1.x calls ``run(data, commit)`` with the form as a dict; 2.x
    passes each field as a keyword argument. Missing inputs return ``None``.
    """
    if name in kwargs:
        return kwargs[name]
    if args and isinstance(args[0], dict):
        return args[0].get(name)
    return None


def _first_segment_has_at(text):
    """Return True if the first ``/``, ``?`` or ``#`` delimited segment of ``text`` holds an ``@``.

    Leading delimiters are skipped. An ``@`` there means an unencoded ``/``,
    ``?`` or ``#`` inside a password cut the authority short, so what looks
    like a path is really the rest of the userinfo.
    """
    return "@" in re.split(r"[/?#]", text.lstrip("/?#"), maxsplit=1)[0]


def _redact_url(url, include_full=False):
    """Return a credential-free rendering of ``url`` for the report.

    ``include_full=False`` (default): ``scheme://host[:port]`` only.
    ``include_full=True``: the full URL minus userinfo.

    Edge cases:
      * ``None`` → ``None``; ``""``/whitespace → ``""``.
      * Passwords containing ``@`` are handled (the authority is split on the
        LAST ``@``); IPv6 literals keep their brackets.
      * scp-style remotes (``git@host:org/repo.git``) render as
        ``ssh://host`` or, in full mode, ``host:org/repo.git``.
      * Strings with no scheme render as ``host[:port]`` / the stripped
        string; local paths as ``<local-path>`` / the path.
      * Anything whose authority can't be parsed unambiguously becomes
        ``<redacted>`` in both modes. That includes a password containing an
        unencoded ``/``, ``?`` or ``#`` (``https://u:1234/x@host``) and
        protocol-relative ``//user:pw@host`` strings.
    """
    if url is None:
        return None
    text = str(url).strip()
    if not text:
        return ""

    match = _URL_SCHEME_RE.match(text)
    if match:
        scheme, netloc, rest = match.groups()
        scheme = scheme.lower()
        hostport = netloc.rpartition("@")[2]
        ambiguous = "@" not in netloc and _first_segment_has_at(rest)
        if ambiguous or (hostport and not _URL_HOSTPORT_RE.match(hostport)):
            return f"{scheme}://{_REDACTED}"
        base = f"{scheme}://{hostport}"
        return base + rest if include_full else base

    if text.startswith("//"):
        return _REDACTED
    if text.startswith(("/", ".", "~")):
        return text if include_full else "<local-path>"

    # "host:6379" / "host:8080/x" — host and numeric port, not an scp path.
    host_port = _URL_BARE_HOSTPORT_RE.match(text)
    if host_port:
        if not _URL_HOSTPORT_RE.match(host_port.group(1)) or _first_segment_has_at(
            host_port.group(2) or ""
        ):
            return _REDACTED
        return (
            host_port.group(1) + (host_port.group(2) or "")
            if include_full
            else host_port.group(1)
        )

    # scp-style, unless the "path" carries an "@" in its first segment: then
    # the string is really "user:password@host/..." and the ":" is userinfo.
    scp = _URL_SCP_RE.match(text)
    if scp and not _first_segment_has_at(scp.group("path")):
        host = scp.group("host")
        return f"{host}:{scp.group('path')}" if include_full else f"ssh://{host}"

    # No scheme: "[user@]host[/path]".
    head, sep, tail = text.partition("/")
    hostport = head.rpartition("@")[2]
    if (
        hostport
        and _URL_HOSTPORT_RE.match(hostport)
        and not _first_segment_has_at(tail)
    ):
        return hostport + sep + tail if include_full else hostport
    return _REDACTED


# ============================================================================
#                       DEPRECATED PATTERN CATALOGS
# ============================================================================
# The source-scanner compares each app's installed Python files against the
# catalogs below and reports every match. Most entries are adapted directly
# from Network-to-Code's ``pylint-nautobot`` linter so findings stay aligned
# with what NTC's official tooling would flag.
#
# Structure:
#   * ``V1_TO_V2_IMPORT_MOVES`` — 1.x → 2.x module/class relocations
#   * ``V2_TO_V3_CLASS_REMOVALS`` — 2.x → 3.x classes that are gone/moved
#   * ``V3_1_TO_V3_2_IMPORT_MOVES`` — 3.1 → 3.2 module relocations
#   * ``V1_TO_V2_MODEL_REPLACEMENTS`` — the six big model consolidations
#   * ``REMOVED_DEPENDENCIES`` — third-party packages Nautobot no longer uses
#   * ``REMOVED_SETTINGS`` — settings.py keys dropped in 2.0
#   * ``DEPRECATED_CODE_PATTERNS`` — regex patterns for non-import deprecations
#   * ``BOOTSTRAP3_CLASSES`` / ``BOOTSTRAP3_AMBIGUOUS_CLASSES`` /
#     ``BOOTSTRAP3_REGEX_RULES`` — Bootstrap 3 → 5 classes, attributes, and
#     jQuery usage removed/renamed when BS3 was dropped (compiled into
#     ``BOOTSTRAP_MIGRATION_RULES``)
# ============================================================================


# ----------------------------------------------------------------------------
# V1 → V2 import moves (84 entries).
# Source: pylint-nautobot's ``data/v2/v2-code-location-changes.yaml``.
# Covers the large-scale restructuring that collapsed ``nautobot.utilities.*``
# into ``nautobot.core.*`` and scattered a handful of classes into
# ``nautobot.apps.*``. Key is the old dotted path, value is the replacement.
# ----------------------------------------------------------------------------
V1_TO_V2_IMPORT_MOVES = {
    # Entire-module moves (everything inside the old module moved as a unit)
    "nautobot.utilities.api": "nautobot.core.api.utils",
    "nautobot.utilities.apps": "nautobot.core.apps",
    "nautobot.utilities.checks": "nautobot.core.checks",
    "nautobot.utilities.choices": "nautobot.core.choices",
    "nautobot.utilities.config": "nautobot.core.utils.config",
    "nautobot.utilities.constants": "nautobot.core.constants",
    "nautobot.utilities.deprecation": "nautobot.core.utils.deprecation",
    "nautobot.utilities.error_handlers": "nautobot.core.views.utils",
    "nautobot.utilities.exceptions": "nautobot.core.exceptions",
    "nautobot.utilities.factory": "nautobot.core.factory",
    "nautobot.utilities.fields": "nautobot.core.models.fields",
    "nautobot.utilities.filters": "nautobot.core.filters",
    "nautobot.utilities.forms": "nautobot.core.forms",
    "nautobot.utilities.git": "nautobot.core.utils.git",
    "nautobot.utilities.logging": "nautobot.core.utils.logging",
    "nautobot.utilities.management": "nautobot.core.management",
    "nautobot.utilities.ordering": "nautobot.core.utils.ordering",
    "nautobot.utilities.paginator": "nautobot.core.views.paginator",
    "nautobot.utilities.permissions": "nautobot.core.utils.permissions",
    "nautobot.utilities.query_functions": "nautobot.core.models.query_functions",
    "nautobot.utilities.querysets": "nautobot.core.models.querysets",
    "nautobot.utilities.tables": "nautobot.core.tables",
    "nautobot.utilities.tasks": "nautobot.core.tasks",
    "nautobot.utilities.templatetags": "nautobot.core.templatetags",
    "nautobot.utilities.testing": "nautobot.core.testing",
    "nautobot.utilities.tree_queries": "nautobot.core.models.tree_queries",
    # 56 individual utilities.utils members were split up — flagging the old
    # module tells the customer their imports need touching.
    "nautobot.utilities.utils": "nautobot.core.utils (multiple targets)",
    "nautobot.utilities.validators": "nautobot.core.models.validators",
    "nautobot.utilities.views": "nautobot.core.views.mixins",
    # Targeted class/field moves
    "nautobot.core.api.utils.TreeModelSerializerMixin": "nautobot.core.api.serializers.TreeModelSerializerMixin",
    "nautobot.core.fields": "nautobot.core.models.fields",
    "nautobot.dcim.fields.MACAddressCharField": "nautobot.core.models.fields.MACAddressCharField",
    "nautobot.dcim.forms.MACAddressField": "nautobot.core.forms.MACAddressField",
}


# ----------------------------------------------------------------------------
# V2 → V3 deprecated/removed classes (27 entries).
# Source: pylint-nautobot's ``data/v3/v3-code-removals.yaml``.
# Primarily "move to ``nautobot.apps.*``" and "``Plugin*`` → unprefixed"
# renames, plus a handful of filterset/form mixin relocations.
# ----------------------------------------------------------------------------
V2_TO_V3_CLASS_REMOVALS = {
    "nautobot.dcim.filters.DeviceComponentFilterSet": "nautobot.dcim.filters.mixins.DeviceComponentModelFilterSetMixin",
    "nautobot.dcim.filters.DeviceTypeComponentFilterSet": "nautobot.dcim.filters.mixins.DeviceComponentTemplateModelFilterSetMixin",
    "nautobot.dcim.filters.CableTerminationFilterSet": "nautobot.dcim.filters.mixins.CableTerminationModelFilterSetMixin",
    "nautobot.dcim.filters.PathEndpointFilterSet": "nautobot.dcim.filters.mixins.PathEndpointModelFilterSetMixin",
    "nautobot.dcim.filters.ConnectionFilterSet": "nautobot.dcim.filters.ConnectionFilterSetMixin",
    "nautobot.dcim.api.serializers.CableTerminationSerializer": "nautobot.dcim.api.serializers.CableTerminationModelSerializerMixin",
    "nautobot.dcim.api.serializers.ConnectedEndpointSerializer": "nautobot.dcim.api.serializers.PathEndpointModelSerializerMixin",
    "nautobot.extras.filters.CreatedUpdatedFilterSet": "nautobot.apps.filters.CreatedUpdatedModelFilterSetMixin",
    "nautobot.extras.filters.RelationshipModelFilterSet": "nautobot.apps.filters.RelationshipModelFilterSetMixin",
    "nautobot.extras.filters.CustomFieldModelFilterSet": "nautobot.apps.filters.CustomFieldModelFilterSetMixin",
    "nautobot.extras.filters.LocalContextFilterSet": "nautobot.apps.filters.LocalContextModelFilterSetMixin",
    "nautobot.extras.forms.forms.CustomFieldBulkCreateForm": "nautobot.apps.forms.CustomFieldModelBulkEditFormMixin",
    "nautobot.extras.forms.mixins.AddRemoveTagsForm": "nautobot.apps.forms.TagsBulkEditFormMixin",
    "nautobot.extras.forms.mixins.CustomFieldBulkEditForm": "nautobot.apps.forms.CustomFieldModelBulkEditFormMixin",
    "nautobot.extras.forms.mixins.CustomFieldModelForm": "nautobot.apps.forms.CustomFieldModelFormMixin",
    "nautobot.extras.forms.mixins.RelationshipModelForm": "nautobot.apps.forms.RelationshipModelFormMixin",
    "nautobot.extras.forms.mixins.StatusBulkEditFormMixin": "nautobot.apps.forms.StatusModelBulkEditFormMixin",
    "nautobot.extras.forms.mixins.StatusFilterFormMixin": "nautobot.apps.forms.StatusModelFilterFormMixin",
    "nautobot.tenancy.filters.TenancyFilterSet": "nautobot.apps.filters.TenancyModelFilterSetMixin",
    "nautobot.core.testing.filters.FilterTestCases.NameOnlyFilterTestCase": "nautobot.apps.testing.FilterTestCases.FilterTestCase",
    "nautobot.core.testing.filters.FilterTestCases.NameSlugFilterTestCase": "nautobot.apps.testing.FilterTestCases.FilterTestCase",
    "nautobot.extras.choices.CustomLinkButtonClassChoices": "nautobot.apps.choices.ButtonClassChoices",
    "nautobot.extras.plugins.PluginConfig": "nautobot.apps.NautobotAppConfig",
    "nautobot.extras.plugins.PluginTemplateExtension": "nautobot.apps.ui.TemplateExtension",
    "nautobot.extras.plugins.PluginBanner": "nautobot.apps.ui.Banner",
    "nautobot.extras.plugins.PluginFilterExtension": "nautobot.apps.filters.FilterExtension",
    "nautobot.extras.plugins.PluginCustomValidator": "nautobot.apps.models.CustomValidator",
    # --- v3.0: data-validation-engine classes folded into core ---
    "nautobot_data_validation_engine.custom_validators.DataComplianceRule": "nautobot.apps.models.DataComplianceRule",
    "nautobot_data_validation_engine.custom_validators.ComplianceError": "nautobot.apps.models.ComplianceError",
}


# ----------------------------------------------------------------------------
# V3.1 → V3.2 module/class moves.
# Source: nautobot/nautobot v3.2.0b1 release notes (#8911). The DCIM SVG
# rendering helpers moved under ``nautobot.dcim.svg`` to make room for the
# breakout-cable data model. Key is the old dotted path, value is the
# replacement. NOTE: 3.2 was in beta when this catalog was written — re-verify
# against the GA release notes before relying on it.
# ----------------------------------------------------------------------------
V3_1_TO_V3_2_IMPORT_MOVES = {
    "nautobot.dcim.elevations": "nautobot.dcim.svg.rack_elevation",
    "nautobot.dcim.breakout_diagram": "nautobot.dcim.svg.cable_breakout",
}


# ----------------------------------------------------------------------------
# V1 → V2 model replacements.
# Source: pylint-nautobot's ``replaced_models.py``.
# These six consolidations drive the single biggest chunk of 1.x → 2.x code
# churn and are flagged with their replacement model.
# ----------------------------------------------------------------------------
V1_TO_V2_MODEL_REPLACEMENTS = {
    "nautobot.dcim.models.Site": "nautobot.dcim.models.Location",
    "nautobot.dcim.models.Region": "nautobot.dcim.models.Location",
    "nautobot.dcim.models.DeviceRole": "nautobot.extras.models.Role",
    "nautobot.dcim.models.RackRole": "nautobot.extras.models.Role",
    "nautobot.ipam.models.Role": "nautobot.extras.models.Role",
    "nautobot.ipam.models.Aggregate": "nautobot.ipam.models.Prefix",
}


# ----------------------------------------------------------------------------
# Third-party dependency packages Nautobot dropped in 2.0. Any app still
# importing one of these will fail on 2.x+.
# ----------------------------------------------------------------------------
REMOVED_DEPENDENCIES = [
    "django_cacheops",  # Nautobot no longer uses cacheops
    "django_cryptography",  # Secrets feature replaces encrypted fields
    "django_mptt",  # Replaced by django-tree-queries
    "django_rq",  # Celery is now the sole queue backend
]


# ----------------------------------------------------------------------------
# Settings that Nautobot 2.0 removed from the supported configuration. If
# any are still present we surface them — behavior changes silently when
# the upgrade ignores them.
# ----------------------------------------------------------------------------
REMOVED_SETTINGS = [
    # --- 2.0 ---
    "CACHEOPS",
    "CACHEOPS_DEFAULTS",
    "CACHEOPS_ENABLED",
    "CACHEOPS_REDIS",
    "ENFORCE_GLOBAL_UNIQUE",  # replaced by IPAM Namespace uniqueness
    "DISABLE_PREFIX_LIST_HIERARCHY",
    "RQ_QUEUES",  # django-rq is gone; Celery-only now
    # --- 2.1 ---
    "HIDE_RESTRICTED_UI",  # restricted UI is now always hidden
    # --- 2.3 ---
    "DYNAMIC_GROUPS_MEMBER_CACHE_TIMEOUT",  # superseded by StaticGroupAssociation
    # --- 2.4 deprecated / 3.1 removed: storage settings merged into STORAGES ---
    "DEFAULT_FILE_STORAGE",
    "STATICFILES_STORAGE",
    "STORAGE_BACKEND",
    "STORAGE_CONFIG",
    "JOB_FILE_IO_STORAGE",
    # --- 3.0 removed branding keys ---
    "HEADER_BULLET",
    "NAV_BULLET",
    "JAVASCRIPT",
    "CSS",
    # --- 3.1 removed: per-user locale preferences now drive formatting ---
    "DATE_FORMAT",
    "DATETIME_FORMAT",
    "TIME_FORMAT",
    "SHORT_DATE_FORMAT",
    "SHORT_DATETIME_FORMAT",
]


# ----------------------------------------------------------------------------
# REST API URL paths removed in Nautobot 2.0. External systems calling these
# endpoints will receive 404s after the upgrade. The scanner looks for these
# path literals in webhook ``payload_url`` values, ConfigContext JSON,
# ExportTemplate bodies, and Python/template source — anywhere a customer
# might have hard-coded a URL to a now-removed endpoint.
#
# Keys are old paths; values are the 2.x replacements (``None`` where there
# is no direct replacement).
# ----------------------------------------------------------------------------
# Field and model identifiers removed or renamed in the Nautobot 2.0
# GraphQL schema. Saved queries that still reference these tokens will
# silently return empty data (or error) after the upgrade. The scanner
# counts whole-word occurrences in each saved query's text — the query
# text itself is NOT emitted, so no customer schema detail leaks out.
REMOVED_GRAPHQL_TOKENS = [
    # --- 2.0: model consolidations ---
    "site",  # dcim.site → dcim.location
    "region",  # dcim.region → dcim.location
    "device_role",  # dcim.device_role → extras.role
    "rack_role",  # dcim.rack_role → extras.role
    "aggregate",  # ipam.aggregate → ipam.prefix (type=Container)
    "assigned_object",  # IPAddress.assigned_object removed
    "ipam_role",  # ipam.role → extras.role
    # --- 2.3: renamed reverse-relations and filters ---
    "static_groups",  # static_groups → dynamic_groups
    "object_metadatas",  # object_metadatas → object_metadata
    "associated_object_metadatas",  # → associated_object_metadata
    "CloudType",  # renamed to CloudResourceType
]


DEPRECATED_API_URLS = {
    # --- 2.0: model consolidations ---
    "/api/dcim/sites/": "/api/dcim/locations/",
    "/api/dcim/regions/": "/api/dcim/locations/",
    "/api/dcim/device-roles/": "/api/extras/roles/",
    "/api/dcim/rack-roles/": "/api/extras/roles/",
    "/api/ipam/roles/": "/api/extras/roles/",
    "/api/ipam/aggregates/": "/api/ipam/prefixes/",  # type=Container
    # --- 2.1: user/token endpoints removed ---
    "/api/users/users/my-profile/": None,
    "/api/users/users/session/": None,
    "/api/users/tokens/authenticate/": None,
    "/api/users/tokens/logout/": None,
    # --- 2.1: file / job-button URL collapse ---
    "/files/get/": None,
    "/extras/job-button/": "/extras/jobs/",  # run URL moved under /jobs/
    # --- 2.3: plural object-metadata slug corrected to singular ---
    "/api/extras/object-metadatas/": "/api/extras/object-metadata/",
}


# ----------------------------------------------------------------------------
# Target-version compatibility matrix.
# Nautobot's official support grid tells us which Python / Django versions
# each Nautobot release supports. The job compares the runtime against the
# target version the user selected on the Job form and flags any mismatch.
#
# NOTE: These ranges are a conservative best-effort as of Nautobot 3.2 and
# should be reviewed against the official release notes before each major
# upgrade. Unknown future versions will gracefully degrade to "unknown".
#
# The 3.2 row is sourced from the v3.2.0b1 pre-release (``pyproject.toml`` at
# tag ``v3.2.0b1`` and the install docs); 3.2 was still in beta when this was
# written, so re-verify it against the GA release notes once 3.2.0 ships.
# ----------------------------------------------------------------------------
TARGET_VERSION_REQUIREMENTS = {
    # ``postgres_min`` / ``mysql_min`` are compared against the running DB
    # server version; 3.1 is the first release to drop PostgreSQL 12/13 and
    # MySQL <8.0.11, so this matters most for that target.
    "2.3": {
        "python_min": (3, 8),
        "python_max": (3, 11),
        "django": "3.2.x",
        "postgres_min": (12, 0),
        "mysql_min": (8, 0, 0),
    },
    "2.4": {
        "python_min": (3, 9),
        "python_max": (3, 12),
        "django": "4.2.x",
        "postgres_min": (12, 0),
        "mysql_min": (8, 0, 0),
    },
    "3.0": {
        "python_min": (3, 10),
        "python_max": (3, 12),
        "django": "4.2.x",
        "postgres_min": (12, 0),
        "mysql_min": (8, 0, 0),
    },
    "3.1": {
        "python_min": (3, 10),
        "python_max": (3, 12),
        "django": "5.2.x",
        "postgres_min": (14, 0),
        "mysql_min": (8, 0, 11),
    },
    # 3.2 keeps 3.1's runtime floor/ceiling — no Python, Django, or database
    # minimums changed. Python 3.13/3.14 are supported and Django stays on
    # 5.2.x. Values confirmed against v3.2.0b1 (beta); re-verify at GA.
    "3.2": {
        "python_min": (3, 10),
        "python_max": (3, 14),
        "django": "5.2.x",
        "postgres_min": (14, 0),
        "mysql_min": (8, 0, 11),
    },
}


# Choices presented in the Job form's "Target Nautobot Version" dropdown.
# Ordered oldest-to-newest so the UI renders chronologically. Build the
# tuples from the requirements dict so adding a new release only has to
# happen in one place.
TARGET_VERSION_CHOICES = tuple((v, v) for v in TARGET_VERSION_REQUIREMENTS)

DEFAULT_TARGET_VERSION = "3.2"


# ----------------------------------------------------------------------------
# Regex patterns for deprecated *code* (as opposed to deprecated *imports*).
# These run across the concatenated text of every Python file in an app and
# record per-file matches so the report can point to the exact file that
# needs refactoring.
#
# Grouped by which major-version boundary introduced the deprecation.
# ----------------------------------------------------------------------------
DEPRECATED_CODE_PATTERNS = {
    # --- v1 → v2: model consolidation ---
    # The ``slug`` field was removed from nearly every core model.
    "slug_field_usage": r"\bslug\s*=\s*models\.",
    # Django ForeignKeys that target removed models.
    "site_foreign_key": r"(?:models\.ForeignKey|ForeignKey)\([^)]*['\"]dcim\.Site['\"]",
    "region_foreign_key": r"(?:models\.ForeignKey|ForeignKey)\([^)]*['\"]dcim\.Region['\"]",
    "aggregate_foreign_key": r"(?:models\.ForeignKey|ForeignKey)\([^)]*['\"]ipam\.Aggregate['\"]",
    "device_role_foreign_key": r"(?:models\.ForeignKey|ForeignKey)\([^)]*['\"]dcim\.DeviceRole['\"]",
    "rack_role_foreign_key": r"(?:models\.ForeignKey|ForeignKey)\([^)]*['\"]dcim\.RackRole['\"]",
    # Uses of the old-style role accessor names on Device/Rack/IPAddress.
    "old_role_reference": r"\b(?:device_role|rack_role|ipam_role)\b",
    # --- v1 → v2: IPAM overhaul ---
    # IPAddress.assigned_object was removed; use IPAddressToInterface M2M.
    "ip_assigned_object": r"\bassigned_object(?:_type|_id)?\b",
    # IPAddress.prefix renamed to IPAddress.parent.
    "ip_prefix_attr": r"\.prefix\s*=\s*[\"'\d]",
    # is_pool boolean replaced by Prefix.type enum.
    "is_pool_boolean": r"\bis_pool\s*=\s*(?:True|False)\b",
    # Prefix.get_child_prefixes() renamed to .descendants().
    "get_child_prefixes": r"\bget_child_prefixes\b",
    # --- v1 → v2: REST API surface changes ---
    # ?brief query param / brief_mode kwarg replaced by ?depth.
    "brief_param": r"\?brief\b|\bbrief_mode\s*=",
    # Nested*Serializer classes were collapsed into depth-aware serializers.
    "nested_serializer": r"\bNested[A-Z]\w*Serializer\b",
    # _id-suffixed filter kwargs were removed; filters now accept name/UUID.
    "id_suffix_filter": r"\b[a-z_]+_id\s*=\s*django_filters\.",
    # --- v1 → v2: JobResult field renames ---
    # Several fields were renamed; this catches attribute access patterns.
    "jobresult_old_fields": r"\bJobResult\.[a-z_]+\b|"
    r"\b(?:job_kwargs|obj_type|job_id)\s*=",
    # --- v1 → v2: django-mptt artifacts ---
    # Tree-fields lft/rght/tree_id/level are gone with django-tree-queries.
    "mptt_fields": r"\b(?:lft|rght|tree_id|level)\s*=\s*models\.",
    # --- v2 → v3: removed Job metadata ---
    # approval_required moved off of Job.Meta onto the Job model row.
    "approval_required": r"\bapproval_required\b",
    # commit_default is gone in the refreshed Job API.
    "commit_default": r"\bcommit_default\b",
    # --- v2 → v3: removed GraphQL helpers ---
    "execute_query": r"\bexecute_query\b",
    "execute_saved_query": r"\bexecute_saved_query\b",
    # --- v2 → v3: StatusModel inheritance deprecated ---
    # New code declares a StatusField explicitly instead of inheriting.
    "status_model_inherit": r"\bStatusModel\b",
    # __filter_fields__ dunder is deprecated.
    "dunder_filter_fields": r"__filter_fields__",
    # --- v1 → v2: legacy view base classes (should be NautobotUIViewSet) ---
    "legacy_object_view": r"\bObjectView\b",
    "legacy_object_list_view": r"\bObjectListView\b",
    "legacy_object_edit_view": r"\bObjectEditView\b",
    "legacy_object_delete_view": r"\bObjectDeleteView\b",
    "legacy_bulk_edit_view": r"\bBulkEditView\b",
    "legacy_bulk_delete_view": r"\bBulkDeleteView\b",
    "legacy_bulk_import_view": r"\bBulkImportView\b",
    # --- v1 → v2: nav menu item class ---
    "plugin_menu_item": r"\bPluginMenuItem\b",
    # --- v1 → v2: legacy manage.py reference (script must be nautobot-server) ---
    "legacy_manage_py": r"\bmanage\.py\b",
    # --- v1 → v2: Job.run() signature change ---
    # 1.x: ``def run(self, data, commit):``  (positional form)
    # 2.x: ``def run(self, **kwargs):``       (kwargs-only form)
    # Any Job still declaring the 1.x signature will silently stop receiving
    # form input on 2.x+.
    "legacy_run_signature": r"def\s+run\s*\(\s*self\s*,\s*data\s*,\s*commit\b",
    # --- 2.3: renames and removals ---
    # StaticGroup was merged into DynamicGroup with group_type="static".
    "static_group_class": r"\bStaticGroup\b",
    # DynamicGroupMixin was renamed to DynamicGroupsModelMixin.
    "dynamic_group_mixin_old": r"\bDynamicGroupMixin\b",
    # CloudType was renamed to CloudResourceType.
    "cloud_type_class": r"\bCloudType\b",
    # TreeManager default flipped — apps relying on automatic tree fields
    # must now explicitly call ``.with_tree_fields()``.
    "with_tree_fields_call": r"\.with_tree_fields\s*\(",
    # --- 2.2: Controller model renames ---
    "controller_device_group_old": r"\bControllerDeviceGroup\b",
    "deployed_controller_device": r"\bdeployed_controller_device\b",
    "deployed_controller_group": r"\bdeployed_controller_group\b",
    # --- 2.4: task-queue attribute deprecated ---
    # ``task_queues`` on Job classes is replaced by ``job_queues`` via the
    # new JobQueue model.
    "task_queues_attr": r"\btask_queues\s*=",
    # --- 3.0: GraphQL response.to_dict() removed ---
    "response_to_dict": r"\.to_dict\s*\(\s*\)",
    # --- 3.1 / Django 5.2: ``Meta.index_together`` removed ---
    "meta_index_together": r"\bindex_together\s*=",
    # --- 3.1: test helper renames (lowercase-s forms) ---
    "assert_queryset_equal_old": r"\bassertQuerysetEqual\b",
    "assert_queryset_equal_nonempty_old": r"\bassertQuerysetEqualAndNotEmpty\b",
    # --- 3.1: deprecated front-end library imported as a Python module ---
    # (CSS-class / template usage of these libraries is caught by the
    # separate frontend scanner further down.)
    "django_ajax_tables": r"\bimport\s+django_ajax_tables\b",
    # --- 1.1: REST query-param rename ``opt_in_fields`` → ``include`` ---
    "opt_in_fields_param": r"\bopt_in_fields\s*=",
    # --- 1.1 / 2.0: ``@job`` decorator was the RQ-era pattern ---
    "rq_job_decorator": r"^\s*@job\b",
    # --- 1.3: class-path-based Job REST URL, removed in 2.0 ---
    "class_path_job_url": r"/api/extras/jobs/[^/\s'\"]+/(?!\w)",
    # --- 2.0: CSV helper methods removed; CSV now goes through serializers ---
    "csv_headers_attr": r"\bcsv_headers\s*=",
    "to_csv_method": r"\bdef\s+to_csv\s*\(",
    # --- 2.0: ``composite_key`` removed from user-facing APIs ---
    "composite_key": r"\bcomposite_key\b",
    # ------------------------------------------------------------------
    # --- 3.2 (sourced from v3.2.0b1; re-verify at GA) -----------------
    # ------------------------------------------------------------------
    # Cable data model reworked for breakout cables (#8974). Terminations no
    # longer carry a single ``cable`` FK / ``_cable_peer`` cache — the link is
    # a ``CableToCableTermination`` join table. Legacy ORM access is translated
    # with a DeprecationWarning; migrate to ``cable_termination__cable``.
    "cable_peer_private_attr": r"\b_cable_peer(?:_type|_id)?\b",
    "cable_termination_type_id": r"\btermination_[ab]_(?:type|id)\b",
    # Cable ORM queries 3.2 does NOT auto-translate — these break silently
    # (unlike ``filter(cable=…)`` / ``select_related("cable")``, which still
    # work with a DeprecationWarning). Rewrite as ``cable_termination__cable``.
    "cable_query_untranslated": r"Q\(\s*cable\s*=|\.order_by\(\s*['\"]-?cable['\"]|\.values(?:_list)?\(\s*['\"]cable['\"]",
    # PathEndpoint._path FK replaced by the ``cable_paths`` GenericRelation;
    # rewrite ``_path__…`` lookups as ``cable_paths__…``.
    "path_endpoint_private_lookup": r"\b_path__\w+",
    # Cable.get_lanes() / Interface.get_breakout_lane() now return
    # CableLane / BreakoutLane dataclasses instead of dicts (#9160).
    "breakout_lane_accessor": r"\bget_breakout_lane\b",
    # --- 3.2: JobResult field renames (#8935, #8991) ---
    # ``terminated_at`` → ``date_terminated``; ``is_alive`` → ``liveness``
    # (JobLiveness enum). Any code touching the old names needs updating.
    "jobresult_terminated_at": r"\bterminated_at\b",
    "jobresult_is_alive": r"\bis_alive\b",
    # --- 3.2: job-execution helpers now require a ``job_kwargs`` dict (#8921) ---
    # ``enqueue_job`` / ``execute_job`` / ``create_schedule`` /
    # ``run_job_for_testing`` deprecate passing job parameters as loose
    # **kwargs. Flag call sites so they can be reviewed for the new signature.
    "job_kwargs_signature": r"\b(?:enqueue_job|execute_job|create_schedule|run_job_for_testing)\s*\(",
}


# ----------------------------------------------------------------------------
# Bootstrap 3 → 5 migration markers. Nautobot 2.4 moved to Bootstrap 5, so the
# legacy classes/attributes below signal template (and JS/CSS) work. Catalog
# mirrors the upstream guide:
#   .../development/apps/migration/from-v2/upgrading-from-bootstrap-v3-to-v5/
#
# Three sub-catalogs feed a single compiled rule set (BOOTSTRAP_MIGRATION_RULES):
#   * ``BOOTSTRAP3_CLASSES`` — hyphenated classes safe to match as a whole token.
#   * ``BOOTSTRAP3_AMBIGUOUS_CLASSES`` — bare words (``label``, ``close`` …) that
#     collide with HTML tags/attributes/prose, so they are matched only inside a
#     ``class="…"`` attribute or as a CSS ``.selector``.
#   * ``BOOTSTRAP3_REGEX_RULES`` — grid prefixes, ``data-*`` attributes, and
#     jQuery usage expressed directly as regex.
# Each match carries its Bootstrap-5 / Nautobot replacement so the report gives
# an inline migration hint (same convention as the deprecated-import catalog).
# ----------------------------------------------------------------------------

# Hyphenated classes — matched as a whole CSS token so substrings of longer
# class names don't false-positive (``well`` won't match ``farewell``).
BOOTSTRAP3_CLASSES = {
    # Panels → Cards
    "panel-heading": "card-header",
    "panel-title": "card-title",
    "panel-body": "card-body",
    "panel-footer": "card-footer",
    "panel-default": "card",
    "panel-primary": "card border-primary",
    "panel-success": "card border-success",
    "panel-info": "card border-info",
    "panel-warning": "card border-warning",
    "panel-danger": "card border-danger",
    # Labels → Badges
    "label-default": "bg-default",
    "label-primary": "bg-primary",
    "label-success": "bg-success",
    "label-info": "bg-info",
    "label-warning": "bg-warning",
    "label-danger": "bg-danger",
    "label-transparent": "bg-transparent",
    # Buttons
    "btn-default": "btn-secondary",
    "btn-lg": "btn",
    "btn-xs": "btn-sm",
    # Forms
    "control-label": "col-form-label",
    "form-control-static": "form-control-plaintext",
    "form-group": "mb-10 d-flex justify-content-center (or nb-form-group)",
    "help-block": "form-text",
    "checkbox-inline": "form-check-input",
    # Dropdowns: directional alignment
    "dropdown-menu-left": "dropdown-menu-start",
    "dropdown-menu-right": "dropdown-menu-end",
    # Float / alignment helpers
    "pull-left": "float-start",
    "pull-right": "float-end",
    "center-block": "d-block mx-auto",
    "text-left": "text-start",
    "text-right": "text-end",
    "text-muted": "text-secondary",
    "text-hide": "removed",
    # Accessibility helpers
    "sr-only": "visually-hidden",
    "sr-only-focusable": "visually-hidden-focusable",
    # Images
    "img-responsive": "img-fluid",
    "img-rounded": "rounded",
    "img-circle": "rounded-circle",
    # Visibility helpers → d-* utilities
    "hidden-xs": "d-block d-sm-none",
    "hidden-sm": "d-* responsive utility",
    "hidden-md": "d-* responsive utility",
    "hidden-lg": "d-* responsive utility",
    "visible-xs": "d-none d-sm-block",
    "visible-sm": "d-* responsive utility",
    "visible-md": "d-* responsive utility",
    "visible-lg": "d-* responsive utility",
    "noprint": "d-print-none",
    # Nautobot-specific renames (all gain an ``nb-`` prefix or are removed)
    "accordion-toggle": "nb-collapse-toggle",
    "accordion-toggle-all": "data-nb-toggle",
    "banner-bottom": "nb-banner-bottom",
    "btn-inline": "nb-btn-inline-hover",
    "color-block": "nb-color-block",
    "editor-container": "nb-editor-container",
    "filter-container": "removed",
    "report-stats": "nb-report-stats",
    "right-side-panel": "nb-right-side-panel",
    "software-image-hierarchy": "nb-software-image-hierarchy",
    "style-line": "nb-style-line",
    "table-headings": "nb-table-headings",
    "tile-description": "nb-tile-description",
    "tile-footer": "nb-tile-footer",
    "tile-header": "nb-tile-header",
    "tree-hierarchy": "nb-tree-hierarchy",
}

# Bare words that collide with HTML tags (``<label>``), attributes (``required``,
# ``hidden``), or prose — matched only when used as a CSS class to keep noise low.
BOOTSTRAP3_AMBIGUOUS_CLASSES = {
    # Components renamed/removed in Bootstrap 5
    "panel": "card",
    "well": "card",
    "thumbnail": "card",
    "glyphicon": "mdi mdi-* icon",
    "caret": "mdi mdi-chevron-down",
    "close": "btn-close",
    "checkbox": "form-check",
    "label": "badge",
    "hidden": "d-none",
    "show": "d-block",
    # Nautobot-specific renames
    "tile": "nb-tile",
    "tiles": "nb-tiles",
    "description": "nb-description",
    "required": "nb-required",
    "loading": "nb-loading",
}

# Grid prefixes, data attributes, and jQuery usage — expressed directly as regex.
# Value is ``(regex, replacement)``.
BOOTSTRAP3_REGEX_RULES = {
    # Grid: xs breakpoint removed (mobile-first is now the default)
    "col-xs-*": (r"(?<![\w-])col-xs-\w+", "col-sm-* (xs breakpoint removed)"),
    # Grid: offset syntax change
    "col-*-offset-*": (
        r"(?<![\w-])col-(?:xs|sm|md|lg)-offset-\d+",
        "offset-*-* (or justify-content-center)",
    ),
    # Grid: push/pull replaced by order-* utilities
    "col-*-push/pull-*": (
        r"(?<![\w-])col-(?:xs|sm|md|lg)-(?:push|pull)-\d+",
        "order-* utilities",
    ),
    # jQuery Bootstrap data-attributes gained a ``bs`` namespace
    "data-* (legacy Bootstrap attrs)": (
        r"\bdata-(?:toggle|target|dismiss|backdrop|title)\s*=",
        "data-bs-*",
    ),
    # Bootstrap 5 dropped jQuery; components are vanilla JS now
    "jQuery usage": (
        r"(?<![\w$.])\$\(|\bjQuery\(",
        "vanilla JS (Bootstrap 5 dropped jQuery)",
    ),
}


def _bootstrap_class_token(cls):
    """Regex matching a CSS class as a whole hyphenated token."""
    return r"(?<![\w-])" + re.escape(cls) + r"(?![\w-])"


def _bootstrap_class_in_context(cls):
    """Regex matching a class only inside a ``class="…"`` attribute or CSS ``.selector``.

    Used for ambiguous bare words so they don't match HTML tags, attributes, or
    prose (e.g. ``hidden`` the attribute vs. ``hidden`` the class).
    """
    token = _bootstrap_class_token(cls)
    return r"""class\s*=\s*['"][^'"]*""" + token + r"|\." + token


def _build_bootstrap_migration_rules():
    """Compile the three Bootstrap sub-catalogs into one ``(label, regex, replacement)`` list."""
    rules = []
    for cls, replacement in BOOTSTRAP3_CLASSES.items():
        rules.append((cls, re.compile(_bootstrap_class_token(cls)), replacement))
    for cls, replacement in BOOTSTRAP3_AMBIGUOUS_CLASSES.items():
        rules.append((cls, re.compile(_bootstrap_class_in_context(cls)), replacement))
    for label, (pattern, replacement) in BOOTSTRAP3_REGEX_RULES.items():
        rules.append((label, re.compile(pattern), replacement))
    return rules


# Precompiled once at import: list of ``(label, compiled_regex, replacement)``.
BOOTSTRAP_MIGRATION_RULES = _build_bootstrap_migration_rules()


# ----------------------------------------------------------------------------
# Deprecated *frontend* patterns.
# These regex rules run against the app's HTML templates AND its JS/CSS
# static assets — places the Python-only ``DEPRECATED_CODE_PATTERNS``
# scanner can't reach. Keep entries narrow so they don't blow up on
# incidental text.
# ----------------------------------------------------------------------------
DEPRECATED_FRONTEND_PATTERNS = {
    # --- 2.3: template-block names deprecated (export/import buttons) ---
    "block_export_button": r"\{%\s*block\s+export_button\b",
    "block_import_button": r"\{%\s*block\s+import_button\b",
    # --- 2.4 / 3.1: ``querystring`` tag conflicts with Django 5.1+ ---
    # App templates should move to ``django_querystring`` / ``legacy_querystring``.
    "querystring_tag": r"\{%\s*querystring\b",
    # --- 3.1: front-end libraries being removed ---
    "bootstrap_filestyle": r"bootstrap[-_]filestyle",
    "django_ajax_tables": r"django[-_]ajax[-_]tables",
    # --- 2.3: ``.with_tree_fields`` calls in templates (rare but possible) ---
    "with_tree_fields_tpl": r"\.with_tree_fields\s*\(",
}


# ----------------------------------------------------------------------------
# ContentTypes pointing at models removed in Nautobot 2.0. Features like
# ``CustomField``, ``Relationship``, ``Status``, ``Tag``, ``Webhook``,
# ``CustomLink``, ``ExportTemplate``, ``ComputedField``, ``JobHook``,
# ``JobButton``, and ``Note`` all associate with one or more content types.
# When the underlying ContentType row no longer resolves (because the model
# is gone in 2.x), those associations stay in the database but become dead
# weight — a Webhook attached to ``dcim.site`` silently stops firing, etc.
#
# The audit iterates each feature model, reads its content-type field(s),
# and flags any entry that targets a model in this set. Values are the
# replacement model name purely for the report.
# ----------------------------------------------------------------------------
REMOVED_CONTENT_TYPES = {
    "dcim.site": "dcim.location",
    "dcim.region": "dcim.location",
    "dcim.devicerole": "extras.role",
    "dcim.rackrole": "extras.role",
    "ipam.aggregate": "ipam.prefix",  # with type=Container
    "ipam.role": "extras.role",
}


# Merged view used by the scanner: every (old_path, new_path) entry from all
# three import catalogs, plus removed dependencies mapped to ``None``. Using
# one flat dict lets the scanner emit a single list of findings, each with
# its specific replacement hint when one is known.
ALL_DEPRECATED_IMPORTS = {}
ALL_DEPRECATED_IMPORTS.update(V1_TO_V2_IMPORT_MOVES)
ALL_DEPRECATED_IMPORTS.update(V2_TO_V3_CLASS_REMOVALS)
ALL_DEPRECATED_IMPORTS.update(V3_1_TO_V3_2_IMPORT_MOVES)
ALL_DEPRECATED_IMPORTS.update(V1_TO_V2_MODEL_REPLACEMENTS)
for _dep in REMOVED_DEPENDENCIES:
    ALL_DEPRECATED_IMPORTS.setdefault(_dep, None)


# ============================================================================
#                     CRYPTO POSTURE (TLS / SSH INVENTORY)
# ============================================================================
# Section T of the report. Answers "which TLS/SSH endpoints is this Nautobot
# installation configured to talk to, and which of them still depend on
# classical (RSA/ECC-only) cryptography?" — the RSA/ECC inventory customers are
# being asked for as part of post-quantum (PQC) migration planning.
#
# Three layers; only the last (OFF by default) opens network connections:
#   1. Discovery: endpoints are read from Django settings and from a handful
#      of Nautobot models. Raw URLs are held only in memory and pass through
#      ``_redact_url`` before they reach the report (userinfo always removed;
#      path/query only when ``include_full_urls`` is ticked).
#   2. Local posture: OpenSSL / Python / OpenSSH versions, system crypto
#      policy and FIPS mode of *the worker this Job runs on*. Shells out to
#      local version/policy commands with short timeouts; every tool is
#      optional.
#   3. Active probes (OFF by default): ``openssl s_client`` / ``ssh-keyscan``
#      handshakes against discovered endpoints that are ALSO on the operator's
#      allowlist. Never connects to anything that wasn't discovered from
#      configuration, and never authenticates.
#
# Everything in this block is a pure function that takes its inputs as
# arguments (settings object, subprocess runner, "now") so it can be
# unit-tested without Nautobot.
# ============================================================================

# ----------------------------------------------------------------------------
# Flag rules. Data-driven so customers can tune severities / thresholds or
# disable a rule without touching the evaluation code. Each key maps to a
# predicate in ``_CRYPTO_RULE_PREDICATES`` further down.
#
#   enabled   — set False to suppress the rule entirely
#   severity  — one of CRYPTO_SEVERITIES
#   scope     — "endpoint" (evaluated per endpoint record) or "local"
#               (evaluated once against the worker's local posture)
#   params    — rule-specific thresholds
# ----------------------------------------------------------------------------
CRYPTO_SEVERITIES = ("critical", "high", "medium", "info")

CRYPTO_FLAG_RULES = {
    # --- transport ---------------------------------------------------------
    "plaintext_transport": {
        "enabled": True,
        "severity": "high",
        "scope": "endpoint",
        "params": {"ignore_loopback": True},
        "description": "Endpoint is configured without TLS (redis://, ldap:// "
        "without StartTLS, DB without TLS options, http://, plain SMTP/syslog).",
    },
    "tls_opportunistic": {
        "enabled": True,
        "severity": "medium",
        "scope": "endpoint",
        "params": {"ignore_loopback": True},
        "description": "TLS is attempted but not required (e.g. sslmode=prefer, "
        "ssl_mode=PREFERRED) — an active attacker can strip it.",
    },
    "tls_verification_disabled": {
        "enabled": True,
        "severity": "medium",
        "scope": "endpoint",
        "params": {"ignore_loopback": True},
        "description": "Certificate verification is disabled for this client "
        "connection (ssl_verification/verify_ssl False, sslmode=require, "
        "ssl_cert_reqs=none, LDAP TLS_REQUIRE_CERT never).",
    },
    "legacy_tls_accepted": {
        "enabled": True,
        "severity": "high",
        "scope": "endpoint",
        "params": {},
        "description": "Probe: endpoint accepted a TLS 1.0 or TLS 1.1 handshake.",
    },
    "rsa_key_exchange_accepted": {
        "enabled": True,
        "severity": "high",
        "scope": "endpoint",
        "params": {},
        "description": "Probe: endpoint accepted a static-RSA key-exchange suite "
        "(TLS 1.2 kRSA) — no forward secrecy; recorded sessions can be "
        "decrypted later with the server key.",
    },
    # --- certificates (probed leaf AND configured certs, e.g. SAML IdP) ----
    "cert_rsa_key_too_small": {
        "enabled": True,
        "severity": "critical",
        "scope": "endpoint",
        "params": {"min_rsa_bits": 2048},
        "description": "Certificate RSA key is below the minimum size.",
    },
    "cert_sha1_signature": {
        "enabled": True,
        "severity": "high",
        "scope": "endpoint",
        "params": {},
        "description": "Certificate is signed with SHA-1 (or MD5).",
    },
    "cert_expired": {
        "enabled": True,
        "severity": "critical",
        "scope": "endpoint",
        "params": {},
        "description": "Certificate is past its notAfter date.",
    },
    "cert_expiring_soon": {
        "enabled": True,
        "severity": "medium",
        "scope": "endpoint",
        "params": {"days": 30},
        "description": "Certificate expires within the configured window.",
    },
    "classical_public_key": {
        "enabled": True,
        "severity": "info",
        "scope": "endpoint",
        "params": {},
        "description": "RSA/ECC inventory item: a certificate or SSH host key "
        "uses a quantum-vulnerable public-key algorithm (RSA, ECDSA, EdDSA, DSA).",
    },
    "saml_sha1_algorithm": {
        "enabled": True,
        "severity": "high",
        "scope": "endpoint",
        "params": {},
        "description": "SAML security config requests a SHA-1 signature or "
        "digest algorithm.",
    },
    # --- post-quantum key exchange (probe) ----------------------------------
    "endpoint_no_hybrid_pq": {
        "enabled": True,
        "severity": "medium",
        "scope": "endpoint",
        # CNSA 2.0 / NSS customers: set to "SecP384r1MLKEM1024" (ML-KEM-1024).
        "params": {"pq_group": "X25519MLKEM768"},
        "description": "Probe: endpoint refused a handshake offering only the "
        "hybrid ML-KEM group — traffic to it is exposed to "
        "harvest-now-decrypt-later.",
    },
    "pq_downgrade_by_policy": {
        "enabled": True,
        "severity": "medium",
        "scope": "endpoint",
        "params": {},
        "description": "Probe: endpoint supports hybrid ML-KEM, but the default "
        "handshake negotiated a classical group (server group preference or "
        "this worker's OpenSSL/crypto-policy settings).",
    },
    "pq_untestable_client": {
        "enabled": True,
        "severity": "info",
        "scope": "endpoint",
        "params": {},
        "description": "The local openssl CLI cannot offer ML-KEM groups "
        "(OpenSSL < 3.5), so PQ support was not tested.",
    },
    # --- SSH (probe) ----------------------------------------------------------
    "ssh_host_key_weak": {
        "enabled": True,
        "severity": "high",
        "scope": "endpoint",
        "params": {"min_rsa_bits": 2048},
        "description": "Probe: SSH server offers a DSA host key or an RSA host "
        "key below the minimum size.",
    },
    # --- local worker posture ----------------------------------------------
    "local_openssl_lacks_pq": {
        "enabled": True,
        "severity": "medium",
        "scope": "local",
        "params": {"min_version": [3, 5]},
        "description": "Python's linked OpenSSL predates ML-KEM support, so "
        "Nautobot's own outbound TLS (DB, Redis, Vault, webhooks) cannot "
        "negotiate hybrid PQ from this worker.",
    },
    "local_policy_lacks_pq_subpolicy": {
        "enabled": True,
        "severity": "medium",
        "scope": "local",
        # RHEL 9.7 introduced an opt-in PQ subpolicy
        # (``update-crypto-policies --set DEFAULT:PQ``, also FIPS:PQ etc.);
        # from RHEL 10.1 the DEFAULT policy prefers hybrid ML-KEM by itself,
        # so the rule stops applying there.
        "params": {
            "applies_from": [9, 7],
            "applies_before": [10, 1],
            "pq_subpolicies": ["PQ"],
            # Tolerated so hosts already on the older/test name aren't
            # flagged; not a recommendation.
            "tolerated_aliases": ["TEST-PQ"],
        },
        "description": "RHEL-family host (9.7 <= version < 10.1) where ML-KEM is "
        "available but the system crypto policy has no PQ subpolicy enabled.",
    },
    "local_cannot_observe_live_groups": {
        "enabled": True,
        "severity": "info",
        "scope": "local",
        "params": {},
        "description": "Python < 3.15 has no ssl.SSLSocket.group(); the groups "
        "Nautobot actually negotiates on live connections cannot be observed "
        "in-process.",
    },
}

# What this section structurally cannot see. Emitted verbatim in the report so
# the reader never mistakes "not flagged" for "verified safe".
CRYPTO_LIMITATIONS = [
    (
        "Without the opt-in probes, discovery reads configuration only: what an "
        "endpoint can actually negotiate is not tested. Probe results show what "
        "an endpoint CAN negotiate with this worker's openssl CLI, which may "
        "differ from Python's linked OpenSSL."
    ),
    (
        "Inbound client TLS (browsers/API clients -> Nautobot) usually terminates "
        "at a load balancer or NGINX in front of Nautobot; this Job cannot see "
        "that configuration. Assess the LB/NGINX listener separately."
    ),
    (
        "Groups actually negotiated on live Nautobot traffic are not observable "
        "in-process on Python < 3.15 (no ssl.SSLSocket.group())."
    ),
    (
        "Server-side posture of Redis, MySQL/PostgreSQL, Vault, LDAP, etc. is only "
        "visible to the extent a handshake reveals it; server cipher/group "
        "preference order and client-cert requirements are not enumerated."
    ),
    (
        "Local posture reflects ONLY the worker that executed this Job. Other "
        "web/worker/scheduler VMs may run different OS, OpenSSL, crypto policy "
        "or FIPS settings — run the Job on each worker queue or inspect them."
    ),
    (
        "Host-level forwarders (e.g. rsyslog -> Splunk), OS package repositories, "
        "and outbound proxies are configured outside Nautobot and are not "
        "discovered."
    ),
    (
        "SSH server PQ key-exchange support is a heuristic inferred from the "
        "server's version banner, not tested, because a full SSH negotiation "
        "would require an authentication attempt."
    ),
]

# Default ports per scheme for URL-shaped settings with no explicit port.
_CRYPTO_DEFAULT_PORTS = {
    "https": 443,
    "http": 80,
    "ssh": 22,
    "git": 9418,
    "ldap": 389,
    "ldaps": 636,
    "redis": 6379,
    "rediss": 6379,
    "sentinel": 26379,
    "sentinels": 26379,
    "mysql": 3306,
    "postgres": 5432,
    "postgresql": 5432,
    "smtp": 25,
    "smtps": 465,
    "amqp": 5672,
    "amqps": 5671,
}

# Schemes that imply TLS from the first byte vs. those that are plaintext.
_CRYPTO_TLS_SCHEMES = {"https", "ldaps", "rediss", "sentinels", "smtps", "amqps"}
_CRYPTO_PLAINTEXT_SCHEMES = {"http", "ldap", "redis", "sentinel", "smtp", "amqp", "git"}

_CRYPTO_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "ip6-localhost"}

# Post-quantum SSH key-exchange name fragments (``ssh -Q kex``).
_CRYPTO_PQ_SSH_KEX_MARKERS = ("mlkem", "sntrup")

# Timeout (seconds) for local version/policy commands.
_CRYPTO_LOCAL_TIMEOUT = 5

# Hostnames are passed as argv to openssl/ssh-keyscan. Only accept plain DNS
# names and IP literals so a crafted remote_url ("-oProxyCommand=...") can
# never be interpreted as a command-line option.
_CRYPTO_SAFE_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})|[0-9A-Fa-f:.]+)$"
)

# Hybrid/pure ML-KEM and legacy Kyber TLS group-name fragments (upper-cased).
_CRYPTO_PQ_GROUP_MARKERS = ("MLKEM", "KYBER")

# Per-handshake timeout (seconds) and a ceiling on probed endpoints per run.
CRYPTO_PROBE_TIMEOUT = 10
CRYPTO_MAX_PROBED_ENDPOINTS = 50
# Wall-clock budget (seconds) for all probes in one run. Endpoints not started
# within it are skipped, so slow or filtered hosts can't push the Job past
# Celery's task time limit (Nautobot's default soft limit is 300 s).
CRYPTO_PROBE_BUDGET = 180
# ssh-keyscan's own connect timeout; the subprocess gets CRYPTO_PROBE_TIMEOUT
# on top of it so a slow but successful scan isn't cut off.
_CRYPTO_SSH_KEYSCAN_TIMEOUT = 5


def _crypto_is_loopback(host):
    """Return True for loopback hostnames/addresses."""
    host = (host or "").strip("[]").lower()
    return host in _CRYPTO_LOOPBACK_HOSTS or host.startswith("127.")


def _crypto_safe_host(host):
    """Return True if ``host`` is safe to pass as a subprocess argument."""
    if not host or host.startswith("-"):
        return False
    if host.startswith("[") != host.endswith("]"):
        return False
    return bool(_CRYPTO_SAFE_HOST_RE.fullmatch(host.strip("[]")))


def _crypto_is_ip_literal(host):
    """Return True if ``host`` is an IPv4 or IPv6 address (no SNI for these)."""
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _crypto_parse_url(url):
    """Split a URL-ish string into ``(scheme, host, port)`` with no secrets.

    Handles normal URLs (``https://user:pw@host:8443/path?token=x``) and
    scp-style Git remotes (``git@github.com:org/repo.git``). Userinfo, path,
    query and fragment are discarded. Returns ``None`` if no host is found.
    """
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    if "://" not in url:
        # scp-like: [user@]host:path  (no scheme). Treated as SSH.
        match = re.match(r"^(?:[^@/\s]+@)?(?P<host>[A-Za-z0-9_.-]+):(?!//)", url)
        if match:
            return ("ssh", match.group("host"), 22)
        return None
    try:
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = parts.hostname
        try:
            port = parts.port
        except ValueError:
            port = None
    except Exception:
        return None
    if scheme in ("unix", "redis+socket"):
        return (scheme, "local-socket", None)
    if not host:
        return None
    if port is None:
        port = _CRYPTO_DEFAULT_PORTS.get(scheme)
    return (scheme, host, port)


def _crypto_compose_url(scheme, host, port):
    """Build ``scheme://host[:port]`` for endpoints defined by parts, not URLs."""
    if not host or not scheme:
        return None
    shown_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{scheme}://{shown_host}:{port}" if port else f"{scheme}://{shown_host}"


def _crypto_endpoint(
    source, category, scheme, host, port, transport, raw_url=None, **extra
):
    """Return a new endpoint record with the common schema populated.

    ``transport`` is one of: ``tls`` (TLS from first byte), ``starttls``,
    ``tls_opportunistic``, ``plaintext``, ``local_socket``, ``ssh``,
    ``unknown``, ``not_applicable``. ``probe_kind`` (in ``extra``) names the
    handshake that would exercise the endpoint (``tls``,
    ``starttls:<proto>``, ``ssh``). Discovery never connects; the field
    only describes how the endpoint *would* be exercised.

    ``raw_url`` is kept in the private ``_raw_urls`` list and rendered by
    ``_crypto_finalize_urls`` before the record leaves the module.
    """
    if raw_url is None and transport != "local_socket":
        raw_url = _crypto_compose_url(scheme, host, port)
    record = {
        "sources": [source],
        "category": category,
        "scheme": scheme,
        "host": host,
        "port": port,
        "url": None,
        "transport": transport,
        "tls_verify": None,
        "probe_kind": None,
        "mode": "discovery_only",
        "probe": None,
        "certificate": None,
        "configured_certificate": None,
        "ssh": None,
        "notes": [],
        "flags": [],
        "_raw_urls": [raw_url] if raw_url else [],
    }
    record.update(extra)
    return record


def _crypto_transport_for_scheme(scheme):
    """Map a URL scheme to (transport, probe_kind)."""
    if scheme in _CRYPTO_TLS_SCHEMES:
        return "tls", "tls"
    if scheme == "ssh":
        return "ssh", "ssh"
    if scheme == "ldap":
        # Plain LDAP may still support StartTLS on the same port.
        return "plaintext", "starttls:ldap"
    if scheme in _CRYPTO_PLAINTEXT_SCHEMES:
        return "plaintext", None
    if scheme in ("unix", "redis+socket", "file"):
        return "local_socket", None
    return "unknown", None


def _crypto_endpoint_from_url(source, category, url, **extra):
    """Build an endpoint record from a URL, or ``None`` if unparseable."""
    parsed = _crypto_parse_url(url)
    if parsed is None:
        return None
    scheme, host, port = parsed
    transport, probe_kind = _crypto_transport_for_scheme(scheme)
    extra.setdefault("probe_kind", probe_kind)
    return _crypto_endpoint(
        source, category, scheme, host, port, transport, raw_url=url, **extra
    )


# ---------------------------------------------------------------------------
# Discovery — every function takes a settings-like object (``cfg``) and
# returns a list of endpoint records. All lookups are guarded with getattr /
# isinstance so missing or unusual settings never raise.
# ---------------------------------------------------------------------------


def _crypto_discover_databases(cfg):
    """DATABASES: engine, host, port and whether TLS is required/optional/off."""
    found = []
    databases = getattr(cfg, "DATABASES", None)
    if not isinstance(databases, dict):
        return found
    for alias, db in databases.items():
        if not isinstance(db, dict):
            continue
        engine = str(db.get("ENGINE", "") or "")
        host = str(db.get("HOST", "") or "")
        options = db.get("OPTIONS") or {}
        if not isinstance(options, dict):
            options = {}
        source = f"settings.DATABASES.{alias}"
        if "mysql" in engine:
            scheme, default_port, starttls = "mysql", 3306, "mysql"
        elif "postgres" in engine:
            scheme, default_port, starttls = "postgres", 5432, "postgres"
        else:
            found.append(
                _crypto_endpoint(
                    source,
                    "database",
                    engine or "unknown",
                    host or None,
                    None,
                    "unknown",
                )
            )
            continue
        try:
            port = int(db.get("PORT") or default_port)
        except (TypeError, ValueError):
            port = default_port
        if (
            not host
            or host.startswith("/")
            or (scheme == "mysql" and host == "localhost")
        ):
            # Unix socket (PostgreSQL "/var/run/..." or empty HOST; the MySQL
            # client library treats "localhost" as the local socket).
            found.append(
                _crypto_endpoint(
                    source,
                    "database",
                    scheme,
                    host or "local-socket",
                    None,
                    "local_socket",
                    engine=engine,
                )
            )
            continue

        transport, verify = "plaintext", None
        tls_options_present = []
        if scheme == "postgres":
            sslmode = str(options.get("sslmode", "") or "").lower()
            if sslmode:
                tls_options_present.append(f"sslmode={sslmode}")
            if sslmode in ("verify-ca", "verify-full"):
                transport, verify = "starttls", True
            elif sslmode == "require":
                transport, verify = "starttls", False
            elif sslmode in ("prefer", "allow", ""):
                # libpq's default is "prefer": TLS if the server offers it.
                transport = "tls_opportunistic"
            elif sslmode == "disable":
                transport = "plaintext"
        else:
            ssl_mode = str(options.get("ssl_mode", "") or "").upper()
            ssl_opts = options.get("ssl")
            if ssl_mode:
                tls_options_present.append(f"ssl_mode={ssl_mode}")
            if isinstance(ssl_opts, dict) and ssl_opts:
                # Report option NAMES only (ca/cert/key paths are not needed).
                tls_options_present.append("ssl={" + ",".join(sorted(ssl_opts)) + "}")
            if ssl_mode in ("VERIFY_CA", "VERIFY_IDENTITY"):
                transport, verify = "starttls", True
            elif ssl_mode == "REQUIRED":
                transport, verify = "starttls", False
            elif ssl_mode == "DISABLED":
                transport = "plaintext"
            elif isinstance(ssl_opts, dict) and ssl_opts:
                transport = "starttls"
                verify = bool(ssl_opts.get("ca") or ssl_opts.get("check_hostname"))
            elif ssl_mode == "PREFERRED":
                transport = "tls_opportunistic"
            # else: no TLS options at all -> plaintext (mysqlclient default
            # may opportunistically use TLS, but nothing *requires* it).
        found.append(
            _crypto_endpoint(
                source,
                "database",
                scheme,
                host,
                port,
                transport,
                tls_verify=verify,
                probe_kind=f"starttls:{starttls}",
                engine=engine,
                tls_options=tls_options_present,
            )
        )
    return found


def _crypto_redis_urls(value):
    """Yield URL strings from a Redis/Celery location setting (str or list)."""
    if isinstance(value, str):
        # Kombu allows "sentinel://a:26379;sentinel://b:26379".
        for piece in re.split(r"[;,\s]+", value):
            if piece:
                yield piece
    elif isinstance(value, (list, tuple)):
        for item in value:
            if isinstance(item, str):
                yield item


def _crypto_redis_verify(opts):
    """Return False if a redis-py/kombu option dict disables cert checks."""
    if not isinstance(opts, dict):
        return None
    reqs = opts.get("ssl_cert_reqs", "__absent__")
    if reqs == "__absent__":
        return None
    return not (
        reqs is None
        or str(reqs).lower()
        in ("none", "cert_none", "0", "ssl.cert_none", "verifymode.cert_none")
    )


def _crypto_discover_redis(cfg):
    """CACHES / CELERY_BROKER_URL / CELERY_RESULT_BACKEND / sentinels."""
    found = []

    def _add_url(source, url, verify=None):
        rec = _crypto_endpoint_from_url(source, "redis", url)
        if rec is None:
            return
        if rec["scheme"] in ("sentinel", "sentinels"):
            rec["category"] = "redis_sentinel"
        if verify is not None and rec["transport"] == "tls":
            rec["tls_verify"] = verify
        found.append(rec)

    caches = getattr(cfg, "CACHES", None)
    if isinstance(caches, dict):
        for alias, cache in caches.items():
            if not isinstance(cache, dict):
                continue
            backend = str(cache.get("BACKEND", "") or "")
            if "redis" not in backend.lower():
                continue
            options = cache.get("OPTIONS") or {}
            pool_kwargs = (
                options.get("CONNECTION_POOL_KWARGS")
                if isinstance(options, dict)
                else None
            )
            verify = _crypto_redis_verify(pool_kwargs)
            # django-redis SentinelClient: OPTIONS["SENTINELS"] = [(host, port)]
            # and LOCATION's "host" is the master's service name, not a server.
            sentinels = options.get("SENTINELS") if isinstance(options, dict) else None
            if not sentinels:
                for url in _crypto_redis_urls(cache.get("LOCATION")):
                    _add_url(f"settings.CACHES.{alias}.LOCATION", url, verify)
            sentinel_kwargs = (
                options.get("SENTINEL_KWARGS") if isinstance(options, dict) else None
            )
            sentinel_tls = bool(
                isinstance(sentinel_kwargs, dict) and sentinel_kwargs.get("ssl")
            )
            for item in sentinels or []:
                try:
                    s_host, s_port = item[0], int(item[1])
                except Exception:
                    continue
                transport = "tls" if sentinel_tls else "plaintext"
                found.append(
                    _crypto_endpoint(
                        f"settings.CACHES.{alias}.OPTIONS.SENTINELS",
                        "redis_sentinel",
                        "sentinels" if sentinel_tls else "sentinel",
                        str(s_host),
                        s_port,
                        transport,
                        probe_kind="tls" if sentinel_tls else None,
                        tls_verify=(
                            _crypto_redis_verify(sentinel_kwargs)
                            if sentinel_tls
                            else None
                        ),
                    )
                )

    broker_ssl = getattr(cfg, "CELERY_BROKER_USE_SSL", None)
    backend_ssl = getattr(cfg, "CELERY_REDIS_BACKEND_USE_SSL", None)
    transport_opts = getattr(cfg, "CELERY_BROKER_TRANSPORT_OPTIONS", None) or {}
    sentinel_kwargs = (
        transport_opts.get("sentinel_kwargs")
        if isinstance(transport_opts, dict)
        else None
    )
    for setting_name, ssl_opts in (
        ("CELERY_BROKER_URL", broker_ssl),
        ("CELERY_RESULT_BACKEND", backend_ssl),
    ):
        for url in _crypto_redis_urls(getattr(cfg, setting_name, None)):
            if not url.lower().startswith(("redis", "sentinel", "amqp")):
                continue  # e.g. "django-db" result backend
            before = len(found)
            _add_url(f"settings.{setting_name}", url, _crypto_redis_verify(ssl_opts))
            # sentinel:// + broker_use_ssl/sentinel_kwargs.ssl => TLS.
            for rec in found[before:]:
                if rec["scheme"] == "sentinel" and (
                    ssl_opts
                    or (
                        isinstance(sentinel_kwargs, dict) and sentinel_kwargs.get("ssl")
                    )
                ):
                    rec["transport"], rec["probe_kind"] = "tls", "tls"
                    rec["notes"].append(
                        "sentinel:// with TLS enabled via Celery SSL options"
                    )
                if ssl_opts and rec["scheme"] == "redis":
                    rec["notes"].append(
                        f"{setting_name} uses redis:// but SSL options are set; verify which wins."
                    )

    # Nautobot 1.x cacheops.
    cacheops = getattr(cfg, "CACHEOPS_REDIS", None)
    if isinstance(cacheops, str):
        _add_url("settings.CACHEOPS_REDIS", cacheops)
    elif isinstance(cacheops, dict) and cacheops.get("host"):
        tls = bool(cacheops.get("ssl"))
        try:
            cacheops_port = int(cacheops.get("port") or 6379)
        except (TypeError, ValueError):
            cacheops_port = None
        found.append(
            _crypto_endpoint(
                "settings.CACHEOPS_REDIS",
                "redis",
                "rediss" if tls else "redis",
                str(cacheops.get("host")),
                cacheops_port,
                "tls" if tls else "plaintext",
                probe_kind="tls" if tls else None,
            )
        )
    return found


def _crypto_discover_ldap(cfg):
    """AUTH_LDAP_SERVER_URI (ldap vs ldaps) plus AUTH_LDAP_START_TLS."""
    found = []
    uri = getattr(cfg, "AUTH_LDAP_SERVER_URI", None)
    if callable(uri) or not uri:
        if callable(uri):
            found.append(
                _crypto_endpoint(
                    "settings.AUTH_LDAP_SERVER_URI",
                    "ldap",
                    "ldap",
                    None,
                    None,
                    "unknown",
                    notes=[
                        "AUTH_LDAP_SERVER_URI is a callable; cannot resolve statically"
                    ],
                )
            )
        return found
    start_tls = bool(getattr(cfg, "AUTH_LDAP_START_TLS", False))
    # OPT_X_TLS_REQUIRE_CERT (0x6006): NEVER (0) and ALLOW (3) both accept a
    # bad server certificate.
    verify = None
    for opt_name in ("AUTH_LDAP_GLOBAL_OPTIONS", "AUTH_LDAP_CONNECTION_OPTIONS"):
        opts = getattr(cfg, opt_name, None)
        if isinstance(opts, dict) and 0x6006 in opts:
            verify = opts.get(0x6006) not in (0, 3)
    for piece in re.split(r"[\s,]+", str(uri)):
        rec = _crypto_endpoint_from_url(
            "settings.AUTH_LDAP_SERVER_URI", "ldap", piece, tls_verify=verify
        )
        if rec is None:
            continue
        if rec["scheme"] == "ldap" and start_tls:
            rec["transport"] = "starttls"
            rec["notes"].append("AUTH_LDAP_START_TLS = True")
        found.append(rec)
    return found


def _crypto_discover_saml(cfg, now=None):
    """SAML IdPs (SSO URL + configured x509cert) and the SP public cert."""
    found = []
    idps = getattr(cfg, "SOCIAL_AUTH_SAML_ENABLED_IDPS", None)
    if isinstance(idps, dict):
        for idp_name, idp in idps.items():
            if not isinstance(idp, dict):
                continue
            source = f"settings.SOCIAL_AUTH_SAML_ENABLED_IDPS.{idp_name}"
            rec = _crypto_endpoint_from_url(source, "saml_idp", idp.get("url"))
            if rec is None:
                rec = _crypto_endpoint(source, "saml_idp", None, None, None, "unknown")
            rec["notes"].append(
                "SAML SSO URL is reached by the user's browser, not by Nautobot "
                "server-side."
            )
            certs = []
            if idp.get("x509cert"):
                certs.append(idp.get("x509cert"))
            multi = idp.get("x509cert_multi")
            if isinstance(multi, dict):
                for values in multi.values():
                    if isinstance(values, (list, tuple)):
                        certs.extend(v for v in values if isinstance(v, str))
            facts = [_crypto_cert_facts(c, now=now) for c in certs]
            if facts:
                rec["configured_certificate"] = facts[0] if len(facts) == 1 else facts
            found.append(rec)

    sp_cert = getattr(cfg, "SOCIAL_AUTH_SAML_SP_PUBLIC_CERT", None)
    if isinstance(sp_cert, str) and sp_cert.strip():
        rec = _crypto_endpoint(
            "settings.SOCIAL_AUTH_SAML_SP_PUBLIC_CERT",
            "saml_sp",
            None,
            None,
            None,
            "not_applicable",
        )
        rec["configured_certificate"] = _crypto_cert_facts(sp_cert, now=now)
        found.append(rec)

    security = getattr(cfg, "SOCIAL_AUTH_SAML_SECURITY_CONFIG", None)
    if isinstance(security, dict):
        algs = {
            key: str(security.get(key))
            for key in ("signatureAlgorithm", "digestAlgorithm")
            if security.get(key)
        }
        if algs:
            rec = _crypto_endpoint(
                "settings.SOCIAL_AUTH_SAML_SECURITY_CONFIG",
                "saml_sp",
                None,
                None,
                None,
                "not_applicable",
                saml_algorithms=algs,
            )
            found.append(rec)
    return found


def _crypto_walk_urls(obj, path, depth=0):
    """Yield ``(keypath, url, sibling_dict)`` for URL-shaped strings in ``obj``.

    Only values that look like ``scheme://...`` are returned, so tokens,
    passwords, and other non-URL secrets are never touched.
    """
    if depth > 6:
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            sub = f"{path}.{key}"
            if isinstance(value, str) and re.match(
                r"^[A-Za-z][A-Za-z0-9+.-]*://", value.strip()
            ):
                yield sub, value, obj
            elif isinstance(value, (dict, list, tuple)):
                for item in _crypto_walk_urls(value, sub, depth + 1):
                    yield item
    elif isinstance(obj, (list, tuple)):
        for idx, value in enumerate(obj):
            sub = f"{path}[{idx}]"
            if isinstance(value, str) and re.match(
                r"^[A-Za-z][A-Za-z0-9+.-]*://", value.strip()
            ):
                yield sub, value, {}
            elif isinstance(value, (dict, list, tuple)):
                for item in _crypto_walk_urls(value, sub, depth + 1):
                    yield item


def _crypto_dict_verify_flag(sibling):
    """Return False if a config dict next to a URL disables TLS verification."""
    if not isinstance(sibling, dict):
        return None
    for key, value in sibling.items():
        if "verify" in str(key).lower() and value is False:
            return False
    return None


def _crypto_discover_plugins(cfg, environ=None):
    """URL-shaped values anywhere in PLUGINS_CONFIG (Vault, SSoT targets, ...)."""
    found = []
    plugins_config = getattr(cfg, "PLUGINS_CONFIG", None)
    if isinstance(plugins_config, dict):
        for app_name, app_cfg in plugins_config.items():
            category = (
                "secrets_provider"
                if app_name == "nautobot_secrets_providers"
                else "app_integration"
            )
            for keypath, url, sibling in _crypto_walk_urls(
                app_cfg, f"settings.PLUGINS_CONFIG.{app_name}"
            ):
                rec = _crypto_endpoint_from_url(
                    keypath, category, url, tls_verify=_crypto_dict_verify_flag(sibling)
                )
                if rec is not None:
                    found.append(rec)
    # hvac (Vault client) falls back to VAULT_ADDR when no url is configured.
    environ = environ if environ is not None else {}
    vault_addr = environ.get("VAULT_ADDR")
    if vault_addr:
        rec = _crypto_endpoint_from_url(
            "env.VAULT_ADDR", "secrets_provider", vault_addr
        )
        if rec is not None:
            found.append(rec)
    return found


def _crypto_discover_email_and_logging(cfg):
    """EMAIL_HOST (SMTP / StartTLS / SMTPS) and remote LOGGING handlers."""
    found = []
    email_host = getattr(cfg, "EMAIL_HOST", None)
    if isinstance(email_host, str) and email_host:
        try:
            port = int(getattr(cfg, "EMAIL_PORT", 25) or 25)
        except (TypeError, ValueError):
            port = 25
        if getattr(cfg, "EMAIL_USE_SSL", False):
            transport, scheme, kind = "tls", "smtps", "tls"
        elif getattr(cfg, "EMAIL_USE_TLS", False):
            transport, scheme, kind = "starttls", "smtp", "starttls:smtp"
        else:
            transport, scheme, kind = "plaintext", "smtp", "starttls:smtp"
        found.append(
            _crypto_endpoint(
                "settings.EMAIL_HOST",
                "smtp",
                scheme,
                email_host,
                port,
                transport,
                probe_kind=kind,
            )
        )

    logging_cfg = getattr(cfg, "LOGGING", None)
    handlers = logging_cfg.get("handlers") if isinstance(logging_cfg, dict) else None
    if isinstance(handlers, dict):
        for name, handler in handlers.items():
            if not isinstance(handler, dict):
                continue
            cls = str(handler.get("class", "") or "")
            source = f"settings.LOGGING.handlers.{name}"
            if "SysLogHandler" in cls:
                address = handler.get("address")
                if isinstance(address, (list, tuple)) and len(address) == 2:
                    try:
                        syslog_port = int(address[1])
                    except (TypeError, ValueError):
                        syslog_port = None
                    found.append(
                        _crypto_endpoint(
                            source,
                            "syslog",
                            "syslog",
                            str(address[0]),
                            syslog_port,
                            "plaintext",
                            notes=["logging.handlers.SysLogHandler has no TLS"],
                        )
                    )
                else:
                    found.append(
                        _crypto_endpoint(
                            source,
                            "syslog",
                            "unix",
                            str(address or "/dev/log"),
                            None,
                            "local_socket",
                            notes=[
                                (
                                    "Local syslog socket; any rsyslog forwarding (e.g. "
                                    "to Splunk) is configured on the host, not visible "
                                    "here."
                                )
                            ],
                        )
                    )
            for keypath, url, sibling in _crypto_walk_urls(handler, source):
                rec = _crypto_endpoint_from_url(
                    keypath,
                    "logging",
                    url,
                    tls_verify=_crypto_dict_verify_flag(sibling),
                )
                if rec is not None:
                    found.append(rec)
    return found


def _crypto_discover_models(get_model):
    """GitRepository / ExternalIntegration / Webhook remote URLs.

    ``get_model`` is ``_safe_get_model`` in production; injected for tests.
    """
    found = []

    def _iter(app_label, model_name):
        model = get_model(app_label, model_name)
        if model is None:
            return []
        try:
            return list(model.objects.all())
        except Exception:
            return []

    for repo in _iter("extras", "GitRepository"):
        rec = _crypto_endpoint_from_url(
            f"GitRepository:{getattr(repo, 'name', '?')}",
            "git",
            getattr(repo, "remote_url", None),
        )
        if rec is not None:
            found.append(rec)

    # ExternalIntegration was added in Nautobot 2.1.
    for integ in _iter("extras", "ExternalIntegration"):
        verify = getattr(integ, "verify_ssl", None)
        rec = _crypto_endpoint_from_url(
            f"ExternalIntegration:{getattr(integ, 'name', '?')}",
            "external_integration",
            getattr(integ, "remote_url", None),
            tls_verify=None if verify is None else bool(verify),
        )
        if rec is not None:
            found.append(rec)

    for hook in _iter("extras", "Webhook"):
        verify = getattr(hook, "ssl_verification", None)
        rec = _crypto_endpoint_from_url(
            f"Webhook:{getattr(hook, 'name', '?')}",
            "webhook",
            getattr(hook, "payload_url", None),
            tls_verify=None if verify is None else bool(verify),
            enabled=getattr(hook, "enabled", None),
        )
        if rec is not None:
            found.append(rec)
    return found


def _crypto_merge_endpoints(records):
    """Collapse records describing the same (host, port, transport, probe_kind).

    The same Redis may back CACHES and CELERY_BROKER_URL; 40 webhooks may
    point at one receiver. Sources and raw URLs are merged; the weakest
    ``tls_verify`` (False beats True beats None) is kept so a single
    unverified consumer is never hidden behind a verified one.
    """
    merged = {}
    order = []
    for rec in records:
        if rec.get("host") is None or rec.get("port") is None:
            key = ("__unique__", id(rec))
        else:
            key = (
                rec["host"].lower(),
                rec["port"],
                rec["transport"],
                rec["probe_kind"],
                rec["category"],
            )
        if key not in merged:
            merged[key] = rec
            order.append(key)
            continue
        existing = merged[key]
        for src in rec["sources"]:
            if src not in existing["sources"]:
                existing["sources"].append(src)
        for raw in rec.get("_raw_urls", []):
            if raw not in existing["_raw_urls"]:
                existing["_raw_urls"].append(raw)
        # Weakest wins: False beats True beats None.
        if rec.get("tls_verify") is False or (
            existing.get("tls_verify") is None and rec.get("tls_verify") is not None
        ):
            existing["tls_verify"] = rec["tls_verify"]
        for note in rec.get("notes", []):
            if note not in existing["notes"]:
                existing["notes"].append(note)
    return [merged[k] for k in order]


def _crypto_finalize_urls(records, include_full_urls=False):
    """Render each record's raw URLs through ``_redact_url`` and drop them.

    ``url`` is the first rendered URL; further distinct renderings (only
    possible in full mode, e.g. two webhook paths on one receiver) go to
    ``other_urls``.
    """
    for rec in records:
        rendered = []
        for raw in rec.pop("_raw_urls", []) or []:
            shown = _redact_url(raw, include_full_urls)
            if shown and shown not in rendered:
                rendered.append(shown)
        rec["url"] = rendered[0] if rendered else None
        if len(rendered) > 1:
            rec["other_urls"] = rendered[1:]
    return records


# ---------------------------------------------------------------------------
# Certificate parsing (uses ``cryptography``, a Nautobot dependency).
# ---------------------------------------------------------------------------


def _crypto_cert_facts(cert_text, now=None):
    """Return key type/size, signature, validity facts for a certificate.

    Accepts PEM or bare base64 DER (the SAML ``x509cert`` form, which may be
    wrapped across lines). Never raises — returns ``{"error": ...}`` instead.
    """
    import base64
    import datetime

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import (
            dsa,
            ec,
            ed448,
            ed25519,
            rsa,
        )
    except (
        Exception
    ) as exc:  # pragma: no cover - cryptography always present in Nautobot
        return {"error": f"cryptography unavailable: {exc}"}

    if not cert_text or not isinstance(cert_text, str):
        return {"error": "empty certificate"}
    try:
        if "-----BEGIN" in cert_text:
            cert = x509.load_pem_x509_certificate(cert_text.strip().encode())
        else:
            der = base64.b64decode(re.sub(r"\s+", "", cert_text))
            cert = x509.load_der_x509_certificate(der)
    except Exception as exc:
        return {"error": f"unparseable certificate: {exc.__class__.__name__}"}

    facts = {}
    try:
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            facts["key_type"], facts["key_size"] = "RSA", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            facts["key_type"], facts["key_size"] = "EC", key.key_size
            facts["curve"] = key.curve.name
        elif isinstance(key, ed25519.Ed25519PublicKey):
            facts["key_type"], facts["key_size"] = "Ed25519", 256
        elif isinstance(key, ed448.Ed448PublicKey):
            facts["key_type"], facts["key_size"] = "Ed448", 456
        elif isinstance(key, dsa.DSAPublicKey):
            facts["key_type"], facts["key_size"] = "DSA", key.key_size
        else:
            # Future ML-DSA / SLH-DSA keys land here.
            facts["key_type"], facts["key_size"] = type(key).__name__, None
    except Exception as exc:
        facts["key_type"], facts["key_size"] = (
            f"unsupported ({exc.__class__.__name__})",
            None,
        )
    facts["quantum_vulnerable_key"] = facts.get("key_type") in (
        "RSA",
        "EC",
        "Ed25519",
        "Ed448",
        "DSA",
    )

    oid = cert.signature_algorithm_oid
    facts["signature_algorithm"] = getattr(oid, "_name", None) or oid.dotted_string
    try:
        hash_alg = cert.signature_hash_algorithm
        facts["signature_hash"] = hash_alg.name if hash_alg is not None else None
    except Exception:
        facts["signature_hash"] = None

    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    facts["not_after"] = not_after.isoformat()
    facts["days_remaining"] = (not_after - now).days

    def _cn(name):
        try:
            attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            return attrs[0].value if attrs else name.rfc4514_string()
        except Exception:
            return None

    facts["subject_cn"] = _cn(cert.subject)
    facts["issuer_cn"] = _cn(cert.issuer)
    facts["self_signed"] = cert.subject == cert.issuer
    return facts


# ---------------------------------------------------------------------------
# Local posture of THIS worker (local commands only; no network).
# ---------------------------------------------------------------------------


def _crypto_run(cmd, runner=None, timeout=_CRYPTO_LOCAL_TIMEOUT):
    """Run ``cmd`` and return ``(returncode, combined_text, error)``.

    ``error`` is ``"missing"``, ``"timeout"`` or an exception string when the
    command could not be run; otherwise ``None``. ``runner`` defaults to
    ``subprocess.run`` and is injectable for tests. Never uses a shell.
    """
    import os
    import subprocess

    runner = runner or subprocess.run
    env = dict(os.environ)
    env["LC_ALL"] = "C"  # stable, parseable output
    try:
        proc = runner(
            cmd,
            input=b"",  # EOF on stdin: nothing can block waiting for input
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
            env=env,
        )
    except FileNotFoundError:
        return None, "", "missing"
    except subprocess.TimeoutExpired:
        return None, "", "timeout"
    except Exception as exc:
        return None, "", str(exc)

    def _text(value):
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    return proc.returncode, _text(proc.stdout) + "\n" + _text(proc.stderr), None


def _crypto_parse_version(text):
    """Return the first ``X.Y[.Z]`` in ``text`` as a list of ints, or None."""
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    if not match:
        return None
    return [int(p) for p in match.groups() if p is not None]


def _crypto_read_file(path):
    """Return stripped file contents, or None."""
    try:
        return pathlib.Path(path).read_text(errors="replace").strip()
    except Exception:
        return None


def _crypto_local_posture(runner=None, read_file=None):
    """Collect OpenSSL/Python/OpenSSH/crypto-policy/FIPS facts for this worker."""
    import ssl

    read_file = read_file or _crypto_read_file
    posture = {
        "scope_note": "Reflects ONLY the Nautobot worker that executed this Job.",
        "python_version": platform.python_version(),
        "python_ssl_openssl_version": getattr(ssl, "OPENSSL_VERSION", None),
        "python_ssl_openssl_version_info": list(
            getattr(ssl, "OPENSSL_VERSION_INFO", ())[:3]
        )
        or None,
        "python_ssl_has_tls13": bool(getattr(ssl, "HAS_TLSv1_3", False)),
        "python_ssl_socket_group_api": hasattr(ssl.SSLSocket, "group"),
        "openssl_cli_version": None,
        "openssl_cli_supports_mlkem": None,
        "crypto_policy": None,
        "fips_enabled": None,
        "os_release": None,
        "ssh_client_version": None,
        "ssh_client_pq_kex": None,
    }

    rc, out, err = _crypto_run(["openssl", "version"], runner=runner, timeout=5)
    if err is None and rc == 0:
        posture["openssl_cli_version"] = (
            out.strip().splitlines()[0] if out.strip() else None
        )
        rc2, kems, err2 = _crypto_run(
            ["openssl", "list", "-kem-algorithms"], runner=runner, timeout=5
        )
        if err2 is None and rc2 == 0 and "MLKEM" in kems.upper():
            posture["openssl_cli_supports_mlkem"] = True
        else:
            cli_ver = _crypto_parse_version(posture["openssl_cli_version"] or "")
            posture["openssl_cli_supports_mlkem"] = bool(
                cli_ver and cli_ver[:2] >= [3, 5]
            )
    else:
        posture["openssl_cli_version"] = f"unavailable ({err or rc})"
        posture["openssl_cli_supports_mlkem"] = False

    rc, out, err = _crypto_run(
        ["update-crypto-policies", "--show"], runner=runner, timeout=5
    )
    if err is None and rc == 0 and out.strip():
        posture["crypto_policy"] = out.strip().splitlines()[0]

    fips = read_file("/proc/sys/crypto/fips_enabled")
    if fips is not None:
        posture["fips_enabled"] = fips == "1"

    os_release = read_file("/etc/os-release")
    if os_release:
        info = {}
        for line in os_release.splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                if key in ("ID", "ID_LIKE", "VERSION_ID", "PRETTY_NAME"):
                    info[key.lower()] = value.strip().strip('"')
        posture["os_release"] = info or None

    rc, out, err = _crypto_run(["ssh", "-V"], runner=runner, timeout=5)
    if err is None and out.strip():
        posture["ssh_client_version"] = out.strip().splitlines()[0]
        rc, out, err = _crypto_run(["ssh", "-Q", "kex"], runner=runner, timeout=5)
        if err is None and rc == 0:
            pq = [
                k
                for k in out.split()
                if any(m in k.lower() for m in _CRYPTO_PQ_SSH_KEX_MARKERS)
            ]
            posture["ssh_client_pq_kex"] = pq
    return posture


# ---------------------------------------------------------------------------
# Active probes (only ever called when the operator opts in).
# ---------------------------------------------------------------------------


def _crypto_ssh_key_bits(key_type, blob_b64):
    """Return the size in bits of an OpenSSH public key blob."""
    import base64
    import struct

    if key_type == "ssh-ed25519":
        return 256
    if key_type == "ssh-ed448":
        return 456
    if key_type.startswith("ecdsa-sha2-nistp"):
        try:
            return int(key_type.rsplit("nistp", 1)[1])
        except ValueError:
            return None
    if key_type not in ("ssh-rsa", "ssh-dss"):
        return None
    try:
        blob = base64.b64decode(blob_b64)
        fields, offset = [], 0
        while offset < len(blob) and len(fields) < 3:
            (length,) = struct.unpack(">I", blob[offset : offset + 4])
            fields.append(blob[offset + 4 : offset + 4 + length])
            offset += 4 + length
        # ssh-rsa: [type, e, n]; ssh-dss: [type, p, q, ...]
        modulus = fields[2] if key_type == "ssh-rsa" else fields[1]
        return int.from_bytes(modulus, "big").bit_length()
    except Exception:
        return None


def _crypto_is_pq_group(name):
    """True for hybrid / pure ML-KEM (and draft Kyber) group names."""
    upper = (name or "").upper()
    return any(marker in upper for marker in _CRYPTO_PQ_GROUP_MARKERS)


def _crypto_parse_s_client(text):
    """Extract handshake facts from ``openssl s_client`` output (brief or full)."""
    facts = {
        "established": False,
        "protocol": None,
        "cipher": None,
        "group": None,
        "group_is_pq": None,
        "peer_signature_type": None,
        "verification": None,
        "outcome": "rejected",
    }
    text = text or ""

    def _first(*patterns):
        for pattern in patterns:
            match = re.search(pattern, text, re.MULTILINE)
            if match:
                return match.group(1).strip()
        return None

    facts["protocol"] = _first(
        r"^Protocol version:\s*(\S+)",
        r"^New, (TLSv[\d.]+|SSLv\d), Cipher is",
        r"^\s*Protocol\s*:\s*(\S+)",
    )
    cipher = _first(
        r"^Ciphersuite:\s*(\S+)", r"Cipher is (\S+)", r"^\s*Cipher\s*:\s*(\S+)"
    )
    facts["cipher"] = None if cipher in (None, "(NONE)", "0000") else cipher
    # OpenSSL 3.5+ prints the TLS 1.3 group directly; older versions only
    # print the ephemeral key ("Server Temp Key: X25519, 253 bits" or
    # "Server Temp Key: ECDH, prime256v1, 256 bits").
    group = _first(r"Negotiated TLS1\.3 group:\s*(\S+)", r"^Negotiated group:\s*(\S+)")
    if not group:
        temp = _first(r"Server Temp Key:\s*([^\n]+)")
        if temp:
            parts = [p.strip() for p in temp.split(",")]
            group = (
                parts[1]
                if parts and parts[0] in ("ECDH", "DH") and len(parts) > 2
                else parts[0]
            )
            if parts[0] == "DH":
                group = "DH-" + parts[-1].replace(" bits", "")
    facts["group"] = group
    facts["group_is_pq"] = _crypto_is_pq_group(group) if group else None
    facts["peer_signature_type"] = _first(
        r"^(?:Peer signature type|Signature type):\s*(\S+)"
    )
    facts["verification"] = _first(
        r"^Verification(?: error)?:\s*([^\n]+)", r"Verify return code:\s*([^\n]+)"
    )
    facts["established"] = bool(facts["cipher"]) and (
        "CONNECTION ESTABLISHED" in text
        or "New, " in text
        or facts["protocol"] is not None
    )

    lowered = text.lower()
    if facts["established"]:
        facts["outcome"] = "accepted"
    elif any(
        marker in lowered
        for marker in (
            "no protocols available",
            "no cipher match",
            "cannot be set",
            "call to ssl_conf_cmd",
            "unknown option",
            "invalid argument",
        )
    ):
        facts["outcome"] = "untested_client"
    elif any(
        marker in lowered
        for marker in (
            "connection refused",
            "connect:errno",
            "name or service not known",
            "no route to host",
            "timed out",
            "could not resolve",
            "bio_lookup",
        )
    ):
        facts["outcome"] = "unreachable"
    return facts


def _crypto_extract_pem(text):
    """Return the first PEM certificate block in ``text``, or None."""
    match = re.search(
        r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
        text or "",
        re.DOTALL,
    )
    return match.group(0) if match else None


def _crypto_probe_tls(host, port, probe_kind, local, runner=None, now=None):
    """Probe a TLS / StartTLS endpoint with the system ``openssl s_client``.

    Up to six short handshakes per endpoint (default, cert, hybrid-PQ-only,
    TLS 1.0, TLS 1.1, TLS 1.2 kRSA). No credentials or queries are sent;
    StartTLS endpoints only see the protocol's TLS upgrade request. After a
    timeout the remaining handshakes are not attempted.
    """
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    base = ["openssl", "s_client", "-connect", connect]
    if not _crypto_is_ip_literal(host):
        base += ["-servername", host]
    if probe_kind and probe_kind.startswith("starttls:"):
        base += ["-starttls", probe_kind.split(":", 1)[1]]

    result = {"tool": "openssl s_client", "client": local.get("openssl_cli_version")}

    _rc, out, err = _crypto_run(
        base + ["-brief"], runner=runner, timeout=CRYPTO_PROBE_TIMEOUT
    )
    if err:
        result["error"] = err
        return result, None
    default = _crypto_parse_s_client(out)
    result["default_handshake"] = default
    if default["outcome"] != "accepted":
        result["error"] = f"default handshake {default['outcome']}"
        return result, None
    result["negotiated_protocol"] = default["protocol"]
    result["negotiated_cipher"] = default["cipher"]
    result["negotiated_group"] = default["group"]
    result["negotiated_group_is_pq"] = default["group_is_pq"]

    certificate = None
    _rc, out, err = _crypto_run(base, runner=runner, timeout=CRYPTO_PROBE_TIMEOUT)
    pem = _crypto_extract_pem(out) if not err else None
    if pem:
        certificate = _crypto_cert_facts(pem, now=now)
    timed_out = err == "timeout"

    pq_group = (
        CRYPTO_FLAG_RULES.get("endpoint_no_hybrid_pq", {})
        .get("params", {})
        .get("pq_group", "X25519MLKEM768")
    )
    if timed_out:
        result["hybrid_pq"] = "not_run"
    elif local.get("openssl_cli_supports_mlkem"):
        _rc, out, err = _crypto_run(
            base + ["-brief", "-tls1_3", "-groups", pq_group],
            runner=runner,
            timeout=CRYPTO_PROBE_TIMEOUT,
        )
        result["hybrid_pq"] = _crypto_parse_s_client(out)["outcome"] if not err else err
        timed_out = err == "timeout"
    else:
        result["hybrid_pq"] = "client_cannot_test_pq"
    result["hybrid_pq_group_offered"] = pq_group

    # Legacy protocol / static-RSA tests drop the client security level so a
    # refusal reflects the SERVER, not this worker's policy. If the client
    # still cannot offer it (e.g. FIPS), the outcome is "untested_client".
    for label, extra in (
        ("tls1_0", ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"]),
        ("tls1_1", ["-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"]),
        ("rsa_kex_tls1_2", ["-tls1_2", "-cipher", "kRSA:@SECLEVEL=0"]),
    ):
        if timed_out:
            result[label] = "not_run"
            continue
        _rc, out, err = _crypto_run(
            base + ["-brief"] + extra, runner=runner, timeout=CRYPTO_PROBE_TIMEOUT
        )
        result[label] = _crypto_parse_s_client(out)["outcome"] if not err else err
        timed_out = err == "timeout"
    return result, certificate


def _crypto_probe_ssh(host, port, runner=None):
    """Collect SSH host key types/sizes via ``ssh-keyscan`` (no auth)."""
    # "--" ends option parsing, so the host can never be read as an option.
    cmd = [
        "ssh-keyscan",
        "-T",
        str(_CRYPTO_SSH_KEYSCAN_TIMEOUT),
        "-p",
        str(port),
        "--",
        host,
    ]
    _rc, out, err = _crypto_run(
        cmd,
        runner=runner,
        timeout=_CRYPTO_SSH_KEYSCAN_TIMEOUT + CRYPTO_PROBE_TIMEOUT,
    )
    result = {
        "tool": "ssh-keyscan",
        "host_keys": [],
        "banner": None,
        "server_pq_kex": "unknown",
        "server_pq_kex_basis": "heuristic: inferred from the version banner, not tested",
    }
    if err:
        result["error"] = err
        return result
    for line in out.splitlines():
        line = line.strip()
        banner = re.match(r"^#\s*\S+\s+(SSH-[\d.]+-\S+)", line)
        if banner:
            result["banner"] = banner.group(1)
            continue
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            key_type = parts[1]
            entry = {"type": key_type, "bits": _crypto_ssh_key_bits(key_type, parts[2])}
            if entry not in result["host_keys"]:
                result["host_keys"].append(entry)
    if not result["host_keys"]:
        result["error"] = "no host keys returned"
    # HEURISTIC ONLY. Upstream OpenSSH made sntrup761x25519-sha512 the default
    # KEX in 9.0, added mlkem768x25519-sha256 in 9.9 and made it the default
    # in 10.0. RHEL 9.8 ships OpenSSH 9.9 with mlkem768x25519 enabled through
    # crypto-policies. A server admin can disable any of these, and vendors
    # backport, so the banner is only a hint.
    match = re.search(r"OpenSSH_(\d+)\.(\d+)", result["banner"] or "")
    if match:
        version = (int(match.group(1)), int(match.group(2)))
        if version >= (10, 0):
            result["server_pq_kex"] = (
                "likely: mlkem768x25519-sha256 (upstream default since OpenSSH 10.0)"
            )
        elif version == (9, 9):
            result["server_pq_kex"] = (
                "possible: mlkem768x25519-sha256 available since OpenSSH 9.9 "
                "(enabled via crypto-policies on RHEL 9.8; upstream default only "
                "from 10.0); sntrup761x25519-sha512 is the upstream default"
            )
        elif version >= (9, 0):
            result["server_pq_kex"] = (
                "likely: sntrup761x25519-sha512 (upstream default since OpenSSH "
                "9.0); no ML-KEM before 9.9"
            )
        else:
            result["server_pq_kex"] = "unlikely (OpenSSH < 9.0)"
    return result


def _crypto_select_probe_targets(records, allowlist_text, log=None):
    """Return records eligible for probing given the operator allowlist.

    ``allowlist_text`` is comma/space/newline-separated hostnames, or
    ``all`` for every discovered endpoint. Hosts not discovered from
    configuration are NEVER probed, even if listed. Entries that match no
    discovered host are logged as a warning.
    """
    tokens = {
        t.strip().lower()
        for t in re.split(r"[\s,;]+", allowlist_text or "")
        if t.strip()
    }
    allow_all = "all" in tokens
    targets = []
    for rec in records:
        if not rec.get("probe_kind") or not rec.get("host") or not rec.get("port"):
            continue
        if not allow_all and rec["host"].lower() not in tokens:
            rec["mode"] = "probe_skipped"
            rec["notes"].append("Not in probe allowlist.")
            continue
        if not _crypto_safe_host(rec["host"]):
            rec["mode"] = "probe_skipped"
            rec["notes"].append("Host string rejected by safety filter; not probed.")
            continue
        targets.append(rec)
    unmatched = tokens - {"all"} - {(r.get("host") or "").lower() for r in records}
    if unmatched and log:
        log(
            "warning",
            "Crypto probe allowlist entries match no discovered host (use bare "
            "hostnames, not URLs or host:port): %s",
            ", ".join(sorted(unmatched)),
        )
    return targets


# ---------------------------------------------------------------------------
# Flag evaluation.
# ---------------------------------------------------------------------------


def _crypto_certs_of(rec):
    """Yield ``(label, facts)`` for the probed leaf and configured certs."""
    probed = rec.get("certificate")
    if isinstance(probed, dict) and "error" not in probed:
        yield "probed leaf certificate", probed
    configured = rec.get("configured_certificate")
    if isinstance(configured, dict):
        configured = [configured]
    for facts in configured or []:
        if isinstance(facts, dict) and "error" not in facts:
            yield "configured certificate", facts


def _rule_plaintext_transport(rec, params, local):
    if rec.get("transport") != "plaintext":
        return None
    if params.get("ignore_loopback") and _crypto_is_loopback(rec.get("host")):
        return None
    return (
        f"{rec.get('scheme')} to {rec.get('host')}:{rec.get('port')} is not encrypted"
    )


def _rule_tls_opportunistic(rec, params, local):
    if params.get("ignore_loopback") and _crypto_is_loopback(rec.get("host")):
        return None
    if rec.get("transport") == "tls_opportunistic":
        return "TLS is preferred but not required; can be downgraded to plaintext"
    return None


def _rule_tls_verification_disabled(rec, params, local):
    if params.get("ignore_loopback") and _crypto_is_loopback(rec.get("host")):
        return None
    if rec.get("tls_verify") is False and rec.get("transport") in ("tls", "starttls"):
        return "client does not verify the server certificate"
    return None


def _rule_legacy_tls_accepted(rec, params, local):
    probe = rec.get("probe") or {}
    accepted = [v for v in ("tls1_0", "tls1_1") if probe.get(v) == "accepted"]
    return f"accepted {', '.join(accepted)}" if accepted else None


def _rule_rsa_key_exchange_accepted(rec, params, local):
    if (rec.get("probe") or {}).get("rsa_kex_tls1_2") == "accepted":
        return "accepted TLS 1.2 static-RSA key exchange"
    return None


def _rule_cert_rsa_key_too_small(rec, params, local):
    minimum = params.get("min_rsa_bits", 2048)
    for label, facts in _crypto_certs_of(rec):
        if facts.get("key_type") == "RSA" and (facts.get("key_size") or 0) < minimum:
            return f"{label} RSA-{facts.get('key_size')} < {minimum}"
    return None


def _rule_cert_sha1_signature(rec, params, local):
    for label, facts in _crypto_certs_of(rec):
        if (facts.get("signature_hash") or "").lower() in ("sha1", "md5"):
            return f"{label} signed with {facts.get('signature_hash')}"
    return None


def _rule_cert_expired(rec, params, local):
    for label, facts in _crypto_certs_of(rec):
        if facts.get("days_remaining") is not None and facts["days_remaining"] < 0:
            return f"{label} expired {facts.get('not_after')}"
    return None


def _rule_cert_expiring_soon(rec, params, local):
    window = params.get("days", 30)
    for label, facts in _crypto_certs_of(rec):
        days = facts.get("days_remaining")
        if days is not None and 0 <= days < window:
            return f"{label} expires in {days} days"
    return None


def _rule_classical_public_key(rec, params, local):
    items = [
        f"{label}: {facts.get('key_type')}-{facts.get('key_size')}"
        for label, facts in _crypto_certs_of(rec)
        if facts.get("quantum_vulnerable_key")
    ]
    for key in (rec.get("ssh") or {}).get("host_keys", []):
        bits = key.get("bits")
        items.append(f"SSH host key: {key.get('type')}" + (f"-{bits}" if bits else ""))
    return "; ".join(items) if items else None


def _rule_saml_sha1_algorithm(rec, params, local):
    algs = rec.get("saml_algorithms") or {}
    weak = [f"{k}={v}" for k, v in algs.items() if "sha1" in v.lower()]
    return ", ".join(weak) if weak else None


def _rule_endpoint_no_hybrid_pq(rec, params, local):
    if (rec.get("probe") or {}).get("hybrid_pq") == "rejected":
        return f"refused handshake offering only {params.get('pq_group', 'X25519MLKEM768')}"
    return None


def _rule_pq_downgrade_by_policy(rec, params, local):
    probe = rec.get("probe") or {}
    if (
        probe.get("hybrid_pq") == "accepted"
        and probe.get("negotiated_group_is_pq") is False
    ):
        return (
            f"endpoint supports hybrid PQ but the default handshake negotiated "
            f"{probe.get('negotiated_group')} (server group preference or this "
            f"worker's OpenSSL/crypto-policy settings)"
        )
    return None


def _rule_pq_untestable_client(rec, params, local):
    if (rec.get("probe") or {}).get("hybrid_pq") == "client_cannot_test_pq":
        return "local openssl CLI cannot offer ML-KEM (needs OpenSSL >= 3.5)"
    return None


def _rule_ssh_host_key_weak(rec, params, local):
    minimum = params.get("min_rsa_bits", 2048)
    weak = []
    for key in (rec.get("ssh") or {}).get("host_keys", []):
        if key.get("type") == "ssh-dss":
            weak.append("ssh-dss")
        elif key.get("type") == "ssh-rsa" and key.get("bits") and key["bits"] < minimum:
            weak.append(f"ssh-rsa-{key['bits']}")
    return ", ".join(weak) if weak else None


def _rule_local_openssl_lacks_pq(rec, params, local):
    info = local.get("python_ssl_openssl_version_info") or []
    minimum = list(params.get("min_version", [3, 5]))
    if info and list(info[:2]) < minimum:
        return f"Python ssl links {local.get('python_ssl_openssl_version')}"
    return None


def _rule_local_policy_lacks_pq_subpolicy(rec, params, local):
    os_info = local.get("os_release") or {}
    ids = f"{os_info.get('id', '')} {os_info.get('id_like', '')}".lower()
    if not set(ids.split()) & {"rhel", "centos", "fedora", "rocky", "almalinux", "ol"}:
        return None
    version = _crypto_parse_version(os_info.get("version_id", ""))
    if not version:
        return None
    version = (version + [0])[:2]
    if not (
        list(params.get("applies_from", [9, 7]))
        <= version
        < list(params.get("applies_before", [10, 1]))
    ):
        return None
    policy = local.get("crypto_policy")
    if not policy:
        return None
    subpolicies = {p.upper() for p in policy.split(":")[1:]}
    accepted = list(params.get("pq_subpolicies", ["PQ"])) + list(
        params.get("tolerated_aliases", [])
    )
    if subpolicies & {sp.upper() for sp in accepted}:
        return None
    return (
        f"crypto policy '{policy}' on {os_info.get('pretty_name') or ids.strip()} "
        f"has no PQ subpolicy (e.g. update-crypto-policies --set {policy.split(':')[0]}:PQ)"
    )


def _rule_local_cannot_observe_live_groups(rec, params, local):
    if not local.get("python_ssl_socket_group_api"):
        return f"Python {local.get('python_version')} lacks ssl.SSLSocket.group()"
    return None


_CRYPTO_RULE_PREDICATES = {
    "plaintext_transport": _rule_plaintext_transport,
    "tls_opportunistic": _rule_tls_opportunistic,
    "tls_verification_disabled": _rule_tls_verification_disabled,
    "legacy_tls_accepted": _rule_legacy_tls_accepted,
    "rsa_key_exchange_accepted": _rule_rsa_key_exchange_accepted,
    "cert_rsa_key_too_small": _rule_cert_rsa_key_too_small,
    "cert_sha1_signature": _rule_cert_sha1_signature,
    "cert_expired": _rule_cert_expired,
    "cert_expiring_soon": _rule_cert_expiring_soon,
    "classical_public_key": _rule_classical_public_key,
    "saml_sha1_algorithm": _rule_saml_sha1_algorithm,
    "endpoint_no_hybrid_pq": _rule_endpoint_no_hybrid_pq,
    "pq_downgrade_by_policy": _rule_pq_downgrade_by_policy,
    "pq_untestable_client": _rule_pq_untestable_client,
    "ssh_host_key_weak": _rule_ssh_host_key_weak,
    "local_openssl_lacks_pq": _rule_local_openssl_lacks_pq,
    "local_policy_lacks_pq_subpolicy": _rule_local_policy_lacks_pq_subpolicy,
    "local_cannot_observe_live_groups": _rule_local_cannot_observe_live_groups,
}


def _crypto_evaluate(subject, scope, local, rules=None):
    """Apply every enabled rule of ``scope`` to ``subject``; return flags."""
    rules = rules if rules is not None else CRYPTO_FLAG_RULES
    flags = []
    for rule_id, rule in rules.items():
        if not rule.get("enabled", True) or rule.get("scope") != scope:
            continue
        predicate = _CRYPTO_RULE_PREDICATES.get(rule_id)
        if predicate is None:
            continue
        try:
            message = predicate(subject, rule.get("params") or {}, local)
        except Exception as exc:
            message = None
            flags.append(
                {"rule": rule_id, "severity": "info", "message": f"rule error: {exc}"}
            )
        if message:
            flags.append(
                {
                    "rule": rule_id,
                    "severity": rule.get("severity", "info"),
                    "message": message,
                }
            )
    return flags


def _crypto_summarize(endpoints, local_flags):
    """Count flags by severity and endpoints by mode."""
    counts = {sev: 0 for sev in CRYPTO_SEVERITIES}
    for flag in local_flags:
        counts[flag["severity"]] = counts.get(flag["severity"], 0) + 1
    for rec in endpoints:
        for flag in rec["flags"]:
            counts[flag["severity"]] = counts.get(flag["severity"], 0) + 1
    modes = {}
    for rec in endpoints:
        modes[rec["mode"]] = modes.get(rec["mode"], 0) + 1
    return {
        "endpoint_count": len(endpoints),
        "endpoints_by_mode": modes,
        "flags_by_severity": counts,
        "endpoints_hybrid_pq_confirmed": sum(
            1
            for rec in endpoints
            if (rec.get("probe") or {}).get("hybrid_pq") == "accepted"
        ),
        "endpoints_hybrid_pq_refused": sum(
            1
            for rec in endpoints
            if (rec.get("probe") or {}).get("hybrid_pq") == "rejected"
        ),
    }


def _crypto_build_posture(
    cfg,
    get_model,
    include_full_urls=False,
    probe_enabled=False,
    probe_allowlist="",
    runner=None,
    environ=None,
    now=None,
    read_file=None,
    log=None,
    clock=None,
):
    """Assemble the full ``crypto_posture`` report section.

    Pure orchestration over the helpers above; every external dependency is
    injectable. ``log(level, msg, *args)`` is the Job's ``_emit_log``;
    ``clock`` is a monotonic seconds source for the probe budget.
    """
    log = log or (lambda *a, **k: None)
    clock = clock or time.monotonic
    records = []
    for label, discover in (
        ("databases", lambda: _crypto_discover_databases(cfg)),
        ("redis", lambda: _crypto_discover_redis(cfg)),
        ("ldap", lambda: _crypto_discover_ldap(cfg)),
        ("saml", lambda: _crypto_discover_saml(cfg, now=now)),
        ("plugins_config", lambda: _crypto_discover_plugins(cfg, environ=environ)),
        ("email_logging", lambda: _crypto_discover_email_and_logging(cfg)),
        ("models", lambda: _crypto_discover_models(get_model)),
    ):
        try:
            records.extend(discover())
        except Exception as exc:
            log("warning", "Crypto posture discovery '%s' failed: %s", label, exc)
    endpoints = _crypto_merge_endpoints(records)

    local = _crypto_local_posture(runner=runner, read_file=read_file)

    probe_meta = {
        "enabled": bool(probe_enabled),
        "allowlist": None,
        "probed": 0,
        "failed": 0,
        "truncated": False,
        "budget_exhausted": False,
    }
    if probe_enabled:
        probe_meta["allowlist"] = probe_allowlist or ""
        targets = _crypto_select_probe_targets(endpoints, probe_allowlist, log=log)
        if not (probe_allowlist or "").strip():
            log(
                "warning",
                "Crypto probes enabled but the allowlist is empty; nothing will be probed.",
            )
        if len(targets) > CRYPTO_MAX_PROBED_ENDPOINTS:
            probe_meta["truncated"] = True
            for rec in targets[CRYPTO_MAX_PROBED_ENDPOINTS:]:
                rec["mode"] = "probe_skipped"
                rec["notes"].append(
                    f"Exceeded CRYPTO_MAX_PROBED_ENDPOINTS ({CRYPTO_MAX_PROBED_ENDPOINTS})."
                )
            targets = targets[:CRYPTO_MAX_PROBED_ENDPOINTS]
        deadline = clock() + CRYPTO_PROBE_BUDGET
        for rec in targets:
            if clock() >= deadline:
                probe_meta["budget_exhausted"] = True
                rec["mode"] = "probe_skipped"
                rec["notes"].append(
                    f"Probe budget of {CRYPTO_PROBE_BUDGET}s exhausted; not probed."
                )
                continue
            log(
                "info",
                "Crypto probe: %s %s:%s",
                rec["probe_kind"],
                rec["host"],
                rec["port"],
            )
            try:
                if rec["probe_kind"] == "ssh":
                    rec["ssh"] = _crypto_probe_ssh(
                        rec["host"], rec["port"], runner=runner
                    )
                    rec["ssh"]["local_client_pq_kex"] = local.get("ssh_client_pq_kex")
                else:
                    rec["probe"], rec["certificate"] = _crypto_probe_tls(
                        rec["host"],
                        rec["port"],
                        rec["probe_kind"],
                        local,
                        runner=runner,
                        now=now,
                    )
                result = rec["ssh"] if rec["probe_kind"] == "ssh" else rec["probe"]
                if result.get("error"):
                    rec["mode"] = "probe_error"
                    probe_meta["failed"] += 1
                else:
                    rec["mode"] = "probed"
                    probe_meta["probed"] += 1
            except Exception as exc:
                rec["mode"] = "probe_error"
                probe_meta["failed"] += 1
                rec["notes"].append(f"probe error: {exc}")
    else:
        for rec in endpoints:
            if rec.get("probe_kind"):
                rec["notes"].append("Active probing disabled (job input).")

    for rec in endpoints:
        rec["flags"] = _crypto_evaluate(rec, "endpoint", local)
    local_flags = _crypto_evaluate(local, "local", local)
    _crypto_finalize_urls(endpoints, include_full_urls)

    return {
        "schema_version": 1,
        "url_detail": URL_DETAIL_FULL if include_full_urls else URL_DETAIL_HOST_ONLY,
        "summary": _crypto_summarize(endpoints, local_flags),
        "probes": probe_meta,
        "local_posture": local,
        "local_flags": local_flags,
        "endpoints": endpoints,
        "rules": {
            rule_id: {k: v for k, v in rule.items() if k != "description"}
            for rule_id, rule in CRYPTO_FLAG_RULES.items()
        },
        "limitations": CRYPTO_LIMITATIONS,
    }


# ============================================================================
#                              THE JOB CLASS
# ============================================================================
# The class is a thin orchestrator: ``run()`` calls one method per check
# category and assembles a flat JSON document. Each ``_get_*`` method is
# independent, handles its own errors, and gracefully degrades on any
# Nautobot version.
#
# Section map (matches the module docstring):
#     A  _get_environment / _get_settings_checks
#     B  _get_installed_apps (+ helpers)
#     C  _get_app_compatibility
#     D  _get_registered_jobs (+ _analyze_job_code)
#     E  _get_data_model_inventory (+ per-app helpers)
#     F  _get_integrations
#     G  _get_api_consumers
#     H  _get_dynamic_groups / _get_saved_views / _get_permission_constraints
#        / _get_graphql_queries
#     I  _get_retention_metrics
#     T  _get_crypto_posture (module-level ``_crypto_*`` helpers)
# ============================================================================


class UpgradeReadinessAssessment(Job):
    """Collect Nautobot environment data for upgrade readiness assessment."""

    name = "Upgrade Readiness Assessment"
    description = (
        "Deep inspection of the Nautobot environment for NTC upgrade assessment. "
        "Analyzes app source code, job complexity, integrations, API consumers, "
        "and inventories objects whose schema changed between major versions. "
        "No device data, credentials, or secrets are included in the output."
    )
    read_only = True

    # ------------------------------------------------------------------
    # Job form inputs
    # ------------------------------------------------------------------
    # ``ChoiceVar`` renders as a Nautobot Job-form dropdown with enforced
    # choices. The selected value is passed into ``run()`` via kwargs and
    # drives the ``compatibility_matrix`` and ``app_compatibility`` checks,
    # as well as which version-specific notes appear in the output.
    target_version = ChoiceVar(
        choices=TARGET_VERSION_CHOICES,
        default=DEFAULT_TARGET_VERSION,
        required=False,
        label="Target Nautobot Version",
        description=(
            "The Nautobot version the customer is upgrading toward. Drives "
            "per-app compatibility gating and the Python/Django matrix check."
        ),
    )
    # Data-safety control honoured by every section that emits a URL. Off:
    # ``scheme://host[:port]`` only. On: full URL. Userinfo is stripped in
    # both modes.
    include_full_urls = BooleanVar(
        default=False,
        required=False,
        label="Include full URLs",
        description=(
            "Off (default): URLs in the report are reduced to scheme://host[:port]. "
            "On: paths and query strings are kept. Embedded usernames, "
            "passwords and tokens (userinfo) are removed in both modes."
        ),
    )
    # Crypto posture (Section T) active probes: OFF unless the operator ticks
    # the box AND lists the hosts they approved (or "all").
    crypto_probe_enabled = BooleanVar(
        default=False,
        required=False,
        label="Crypto posture: run active TLS/SSH probes",
        description=(
            "Opt-in. Performs short openssl s_client / ssh-keyscan handshakes "
            "(no authentication, credentials or queries) against endpoints "
            "discovered from Nautobot's own configuration. Leave off unless "
            "change control has approved outbound probes from the worker."
        ),
    )
    crypto_probe_hosts = TextVar(
        default="",
        required=False,
        label="Crypto posture: probe allowlist",
        description=(
            "Hostnames to probe (comma/space/newline separated), or 'all' for "
            "every discovered endpoint. Hosts that were not discovered from "
            "configuration are never probed, even if listed."
        ),
    )

    class Meta:
        name = "Upgrade Readiness Assessment"
        description = (
            "Deep inspection of the Nautobot environment for NTC upgrade assessment."
        )
        has_sensitive_variables = False

    # ------------------------------------------------------------------
    # Logging shim (Nautobot 1.x vs 2.x differ)
    # ------------------------------------------------------------------
    def _url(self, url):
        """Render ``url`` per this run's ``include_full_urls`` choice."""
        return _redact_url(url, getattr(self, "_include_full_urls", False))

    def _emit_log(self, level, msg, *args):
        """Version-agnostic logging.

        Nautobot 2.x exposes ``self.logger`` (a standard :mod:`logging`
        logger). Nautobot 1.x exposes ``self.log_info`` / ``self.log_warning``
        methods that take a single pre-formatted string.

        Do NOT name this ``_log`` — the 1.x base class defines its own
        ``_log`` and our method would shadow it.
        """
        nb_logger = getattr(self, "logger", None)
        if nb_logger is not None and not callable(nb_logger):
            getattr(nb_logger, level)(msg, *args)
            return
        method = getattr(self, f"log_{level}", None) or getattr(self, "log_info", None)
        if method:
            method(msg % args if args else msg)

    # ==================================================================
    # ENTRY POINT
    # ==================================================================

    def run(self, *args, **kwargs):
        """Execute the full assessment and return a structured result.

        The ``*args, **kwargs`` signature accepts both calling conventions:
        Nautobot 1.x calls ``run(data, commit)`` and Nautobot 2.x calls
        ``run()`` with only keyword arguments. On 1.x the form data is the
        first positional argument (a dict); on 2.x each form field is
        delivered as a named kwarg.

        Returns a dict (not a JSON string). Nautobot stores it directly in
        ``JobResult.result``, giving the customer a clean structured
        document rather than the nested escaped-string wrapping that used
        to ship. A pretty-printed JSON copy is also emitted to the log.
        """
        # --- Pull target_version from either 1.x form-data or 2.x kwargs ---
        # 1.x delivers the form as ``data`` (positional); 2.x delivers each
        # field as a named kwarg. Accept both.
        target_version = (
            _job_input(args, kwargs, "target_version") or DEFAULT_TARGET_VERSION
        )
        # Only a real ``True`` turns on outbound probes.
        crypto_probe_enabled = _job_input(args, kwargs, "crypto_probe_enabled") is True
        crypto_probe_hosts = _job_input(args, kwargs, "crypto_probe_hosts") or ""

        # Stored on the instance so every ``_get_*`` section can honour it
        # without changing their signatures. Only a real ``True`` enables full
        # URLs, so any unexpected value falls back to redacting.
        self._include_full_urls = _job_input(args, kwargs, "include_full_urls") is True

        results = {
            # Which URL rendering every section used (see ``_redact_url``).
            "url_detail": (
                URL_DETAIL_FULL if self._include_full_urls else URL_DETAIL_HOST_ONLY
            ),
            # Assessment metadata — what target the rest of the report is
            # evaluated against.
            "assessment_metadata": {
                "target_version": target_version,
                "target_version_requirements": TARGET_VERSION_REQUIREMENTS.get(
                    target_version,
                    {"note": "unknown target — verify against release notes"},
                ),
            },
            # Section A — environment & infrastructure
            "environment": self._get_environment(),
            "settings_checks": self._get_settings_checks(),
            "compatibility_matrix": self._get_compatibility_matrix(target_version),
            # Section B — installed apps (runtime introspection + source scan)
            "installed_apps": self._get_installed_apps(),
            # Section C — dependency compatibility gating (per-app Requires-Dist)
            "app_compatibility": self._get_app_compatibility(target_version),
            # Section D — registered + scheduled jobs
            "registered_jobs": self._get_registered_jobs(),
            "scheduled_jobs": self._get_scheduled_jobs(),
            # Section N — Approval Workflow migration readiness (3.0/3.1)
            "job_approval_readiness": self._get_job_approval_readiness(),
            # Section O — JobQueue migration (2.4)
            "task_queue_migration": self._get_task_queue_migration(),
            # Section E — data-model inventory (counts of models that changed)
            "data_model_inventory": self._get_data_model_inventory(),
            # Section P — field-state deltas (single-FK → M2M migrations)
            "field_state_deltas": self._get_field_state_deltas(),
            # Section Q — UI Component Framework impact (2.4 detail-view migrations)
            "ui_component_framework": self._get_ui_component_framework_impact(),
            # Section R — feature rows (CustomField/Webhook/etc.) pinned to removed ContentTypes
            "content_type_feature_usage": self._get_content_type_feature_usage(),
            # Section S — opportunistic read-traffic detection
            "read_traffic_signals": self._get_read_traffic_signals(),
            # Section F — integrations (outbound)
            "integrations": self._get_integrations(),
            # Section G — API consumers (inbound)
            "api_consumers": self._get_api_consumers(),
            # Section H — cross-version feature audits
            "dynamic_groups": self._get_dynamic_groups(),
            "saved_views": self._get_saved_views(),
            "permission_constraints": self._get_permission_constraints(),
            "graphql_queries": self._get_graphql_queries(),
            "deprecated_api_urls": self._get_deprecated_api_urls(),
            # Section I — retention / migration-window planning
            "retention_metrics": self._get_retention_metrics(),
            "migration_audit": self._get_migration_audit(),
            # Section J — run Nautobot's own pre-migration validators
            "pre_migrate_report": self._get_pre_migrate_report(),
            # Section T — TLS/SSH crypto posture (PQC readiness inventory)
            "crypto_posture": self._get_crypto_posture(
                crypto_probe_enabled, crypto_probe_hosts
            ),
        }

        self._emit_log("info", "Assessment data collection complete.")
        # Log a pretty copy so the Job Result page is human-readable even
        # when the customer reads the log pane rather than the structured
        # result pane.
        self._emit_log(
            "info", "Output JSON:\n%s", json.dumps(results, indent=2, default=str)
        )

        # --- Return-value shaping (cross-version) ----------------------
        # Nautobot 2.x+ stores the ``run()`` return value in
        # ``JobResult.result`` as a proper JSONField — returning a dict
        # gives the customer clean structured data.
        #
        # Nautobot 1.x, however, coerces any non-string return via
        # ``str()`` before storing it. That turns a dict into Python repr
        # ({'key': 'value'} with single quotes) which is ugly and not
        # machine-parseable. On 1.x we therefore pre-serialize to a
        # *compact* JSON string (no indent / no newlines) so the outer
        # JobResult wrapper doesn't fill the file with ``\n`` escape
        # sequences. The customer parses the ``output`` string with
        # ``json.loads()`` and gets a clean object.
        version_tuple = _nautobot_version_tuple()
        if version_tuple and version_tuple[0] >= 2:
            return results
        return json.dumps(results, default=str)

    # ==================================================================
    # SECTION A — ENVIRONMENT & INFRASTRUCTURE
    # ==================================================================
    # Establish what we're running on: Nautobot/Python/Django versions, the
    # database backend, and which queue backend is active. This is the
    # foundation against which every other finding is interpreted.
    # ==================================================================

    def _get_environment(self):
        """Collect platform, runtime, and database details.

        Also exposes a parsed version tuple so downstream consumers can
        reason about major-version boundaries without re-parsing the string.
        """
        nautobot_version = "unknown"
        try:
            import nautobot

            nautobot_version = nautobot.__version__
        except ImportError:
            pass

        version_tuple = _nautobot_version_tuple()

        # Django version — helps gate Django-version-specific upgrade paths.
        django_version = "unknown"
        try:
            import django

            django_version = django.get_version()
        except Exception:
            pass

        # Database engine + server version (via a cheap SELECT version()).
        db_settings = settings.DATABASES.get("default", {})
        engine = db_settings.get("ENGINE", "unknown")
        db_version = "unknown"
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT version();")
                db_version = cursor.fetchone()[0]
        except Exception as exc:
            db_version = f"error: {exc}"

        return {
            "nautobot_version": nautobot_version,
            "nautobot_major": version_tuple[0] if version_tuple else None,
            "nautobot_version_tuple": list(version_tuple) if version_tuple else None,
            "python_version": platform.python_version(),
            "django_version": django_version,
            "database_engine": engine,
            "database_version": db_version,
        }

    def _get_settings_checks(self):
        """Flag settings removed or repurposed in newer Nautobot versions.

        We only report the *presence* of removed keys, never their values —
        settings often hold connection strings.

        Also detects which queue backend is active so the NTC team can plan
        Celery adoption (Nautobot 2.x is Celery-only).
        """
        removed_present = [name for name in REMOVED_SETTINGS if hasattr(settings, name)]

        # --- 1.4: STRICT_FILTERING defaults to True. Setting it to False
        # silences unknown-filter errors — great for migration-era
        # compatibility hacks, bad for long-term data integrity. Flag it.
        strict_filtering_disabled = (
            hasattr(settings, "STRICT_FILTERING")
            and getattr(settings, "STRICT_FILTERING") is False
        )

        # --- 1.5: Celery default queue renamed from ``celery`` to ``default``.
        # Deployments whose workers were pinned to the old name (or whose
        # ``CELERY_TASK_DEFAULT_QUEUE`` still explicitly sets ``"celery"``)
        # will silently stop executing jobs after upgrade until queue
        # plumbing is realigned.
        legacy_celery_queue = (
            str(getattr(settings, "CELERY_TASK_DEFAULT_QUEUE", "")) == "celery"
        )

        return {
            "removed_settings_present": removed_present,
            "queue_backend": self._detect_queue_backend(),
            "debug_mode": bool(getattr(settings, "DEBUG", False)),
            "auth_backends": list(getattr(settings, "AUTHENTICATION_BACKENDS", [])),
            "strict_filtering_disabled": strict_filtering_disabled,
            "legacy_celery_default_queue": legacy_celery_queue,
        }

    def _detect_queue_backend(self):
        """Determine whether the instance runs on Celery, RQ, or both.

        Returns one of: ``"celery"``, ``"rq"``, ``"both"``, ``"unknown"``.
        A "both" result means the deployment is mid-migration.
        """
        installed_apps = list(getattr(settings, "INSTALLED_APPS", []))
        has_celery = "django_celery_beat" in installed_apps or bool(
            getattr(settings, "CELERY_BROKER_URL", None)
        )
        has_rq = "django_rq" in installed_apps or bool(
            getattr(settings, "RQ_QUEUES", None)
        )
        if has_celery and has_rq:
            return "both"
        if has_celery:
            return "celery"
        if has_rq:
            return "rq"
        return "unknown"

    # ==================================================================
    # SECTION B — INSTALLED APPS
    # ==================================================================
    # Every Nautobot app installed on this instance is analyzed with two
    # complementary strategies:
    #   1. Runtime introspection (primary) — inspect live Python objects
    #      via Django's app registry, ``inspect``, and ``issubclass``.
    #   2. Source scanning (supplementary) — read installed source files
    #      for patterns that can't be detected at runtime (CSS in templates,
    #      import conventions, deprecated-pattern catalogs, asset counts).
    # ==================================================================

    def _get_installed_apps(self):
        """Inventory every installed Nautobot app with source-code analysis."""
        apps = []
        nautobot_apps = getattr(settings, "PLUGINS", [])
        for app_name in nautobot_apps:
            app_info = self._analyze_app(app_name)
            apps.append(app_info)
            self._emit_log("info", "Analyzed app: %s", app_name)
        return apps

    def _analyze_app(self, app_name):
        """Return a detailed profile of a single Nautobot app."""
        import inspect as _inspect

        info = {
            "name": app_name,
            "version": "unknown",
            "source": "unknown",  # ntc | community | custom
            "runtime": {},  # from live introspection
            "source_scan": {},  # from reading installed files
        }

        # ---- Package metadata -----------------------------------------
        # Apps may be declared with hyphens or underscores; distribution
        # names normally use hyphens. Try the hyphenated form first.
        version, meta = _get_distribution_metadata(app_name.replace("_", "-"))
        if version:
            info["version"] = version
            # Infer source: NTC-authored vs community vs bespoke.
            if "network to code" in meta or "networktocode" in meta:
                info["source"] = "ntc"
            else:
                info["source"] = "community"
        else:
            info["source"] = "custom"

        # ---- Runtime introspection (primary) --------------------------
        info["runtime"] = self._introspect_app(app_name, _inspect)

        # ---- Source file scanning (supplementary) ---------------------
        try:
            mod = importlib.import_module(app_name)
            app_root = pathlib.Path(mod.__file__).parent
            info["source_scan"] = self._scan_app_source(app_root)
        except Exception as exc:
            info["source_scan"] = {"error": f"unable to locate source: {exc}"}

        return info

    # ------------------------------------------------------------------
    # Runtime introspection — inspect live objects in memory
    # ------------------------------------------------------------------

    def _introspect_app(self, app_name, _inspect):
        """Inspect a running app via Django registries and Python introspection."""
        return {
            "models": self._introspect_models(app_name),
            "views": self._introspect_views(app_name, _inspect),
            "api_endpoints": self._introspect_api(app_name, _inspect),
            "filtersets": self._introspect_filtersets(app_name, _inspect),
            "template_extensions": self._introspect_template_extensions(app_name),
            "nav_items": self._introspect_nav(app_name),
        }

    def _introspect_models(self, app_name):
        """Use Django's app registry to enumerate models owned by this app."""
        from django.apps import apps as django_apps

        models = []
        try:
            app_config = django_apps.get_app_config(app_name.split(".")[-1])
            for model in app_config.get_models():
                model_info = {
                    "name": model.__name__,
                    "db_table": model._meta.db_table,
                    "field_count": len(model._meta.get_fields()),
                    "fields": {},
                }
                # Capture ForeignKey / M2M targets — lets NTC see whether the
                # model points at removed models like dcim.Site.
                for field in model._meta.get_fields():
                    if hasattr(field, "related_model") and field.related_model:
                        target = (
                            f"{field.related_model._meta.app_label}."
                            f"{field.related_model.__name__}"
                        )
                        model_info["fields"][field.name] = {
                            "type": type(field).__name__,
                            "target": target,
                        }
                models.append(model_info)
        except LookupError:
            pass  # App may use a different label than its module name
        except Exception as exc:
            return {"error": str(exc)}

        return {"count": len(models), "models": models}

    def _introspect_views(self, app_name, _inspect):
        """Inspect view classes to see how close the app is to UIViewSet adoption.

        Classifies every ``View`` subclass defined in ``<app>.views`` into
        one of three buckets: NautobotUIViewSet (modern), legacy Nautobot
        view classes (needs migration), or generic Django view classes
        (which also require review).
        """
        views_info = {
            "uiviewset_classes": [],
            "legacy_view_classes": [],
            "other_view_classes": [],
            "url_pattern_count": 0,
        }

        # Resolve the modern UIViewSet base class (only present on 2.x+).
        uiviewset_base = None
        try:
            from nautobot.apps.views import NautobotUIViewSet

            uiviewset_base = NautobotUIViewSet
        except ImportError:
            pass

        # Resolve the classic Nautobot view bases — any subclass of these
        # should be migrated to NautobotUIViewSet.
        legacy_bases = []
        for cls_name in [
            "ObjectView",
            "ObjectListView",
            "ObjectEditView",
            "ObjectDeleteView",
            "ObjectBulkEditView",
            "ObjectBulkDeleteView",
            "ObjectBulkImportView",
            "ObjectChangeLogView",
            "ObjectNotesView",
        ]:
            try:
                mod = importlib.import_module("nautobot.apps.views")
                cls = getattr(mod, cls_name, None)
                if cls:
                    legacy_bases.append(cls)
            except ImportError:
                pass

        try:
            views_mod = importlib.import_module(f"{app_name}.views")
            for name, obj in _inspect.getmembers(views_mod, _inspect.isclass):
                # Skip classes imported into the views module but not defined there.
                if not obj.__module__.startswith(app_name):
                    continue
                if uiviewset_base and issubclass(obj, uiviewset_base):
                    views_info["uiviewset_classes"].append(name)
                elif any(issubclass(obj, lb) for lb in legacy_bases if lb):
                    views_info["legacy_view_classes"].append(name)
                else:
                    try:
                        from django.views import View

                        if issubclass(obj, View):
                            views_info["other_view_classes"].append(name)
                    except ImportError:
                        pass
        except (ImportError, ModuleNotFoundError):
            pass

        # Count registered URL patterns that mention this app.
        try:
            from django.urls import URLResolver, URLPattern
            from nautobot.core.urls import urlpatterns as root_patterns

            def _count_patterns(patterns, prefix=""):
                count = 0
                for p in patterns:
                    full = prefix + str(getattr(p, "pattern", ""))
                    if isinstance(p, URLResolver):
                        count += _count_patterns(p.url_patterns, full)
                    elif isinstance(p, URLPattern):
                        if app_name.replace("_", "-") in full or app_name in full:
                            count += 1
                return count

            views_info["url_pattern_count"] = _count_patterns(root_patterns)
        except Exception:
            pass

        views_info["uses_uiviewsets"] = bool(views_info["uiviewset_classes"])
        views_info["views_needing_migration"] = len(
            views_info["legacy_view_classes"]
        ) + len(views_info["other_view_classes"])
        return views_info

    def _introspect_api(self, app_name, _inspect):
        """Inspect API serializer and viewset classes at runtime."""
        api_info = {"serializers": [], "viewsets": []}

        # REST Framework Serializers declared by the app.
        try:
            api_ser_mod = importlib.import_module(f"{app_name}.api.serializers")
            from rest_framework.serializers import Serializer

            for name, obj in _inspect.getmembers(api_ser_mod, _inspect.isclass):
                if obj.__module__.startswith(app_name) and issubclass(obj, Serializer):
                    api_info["serializers"].append(name)
        except (ImportError, ModuleNotFoundError):
            pass

        # REST Framework ViewSets declared by the app.
        try:
            api_views_mod = importlib.import_module(f"{app_name}.api.views")
            from rest_framework.viewsets import ViewSetMixin

            for name, obj in _inspect.getmembers(api_views_mod, _inspect.isclass):
                if obj.__module__.startswith(app_name) and issubclass(
                    obj, ViewSetMixin
                ):
                    api_info["viewsets"].append(name)
        except (ImportError, ModuleNotFoundError):
            pass

        return api_info

    def _introspect_filtersets(self, app_name, _inspect):
        """Inspect FilterSet classes at runtime, capturing declared filters."""
        filtersets = []
        try:
            filters_mod = importlib.import_module(f"{app_name}.filters")
            from django_filters import FilterSet

            for name, obj in _inspect.getmembers(filters_mod, _inspect.isclass):
                if obj.__module__.startswith(app_name) and issubclass(obj, FilterSet):
                    declared = (
                        list(obj.declared_filters.keys())
                        if hasattr(obj, "declared_filters")
                        else []
                    )
                    filtersets.append(
                        {
                            "name": name,
                            "declared_filter_count": len(declared),
                            "declared_filters": declared,
                        }
                    )
        except (ImportError, ModuleNotFoundError):
            pass
        except Exception:
            pass
        return {"count": len(filtersets), "filtersets": filtersets}

    def _introspect_template_extensions(self, app_name):
        """Check for ``template_content.py`` (banner / panel / tab hooks)."""
        try:
            mod = importlib.import_module(f"{app_name}.template_content")
            import inspect as _inspect

            extensions = [
                name
                for name, obj in _inspect.getmembers(mod, _inspect.isclass)
                if obj.__module__.startswith(app_name)
            ]
            return {"has_template_extensions": True, "classes": extensions}
        except (ImportError, ModuleNotFoundError):
            return {"has_template_extensions": False}

    def _introspect_nav(self, app_name):
        """Detect navbar menu entries exposed by the app."""
        try:
            mod = importlib.import_module(f"{app_name}.navigation")
            items = getattr(mod, "menu_items", None) or getattr(mod, "nav_menu", None)
            return {"has_navigation": items is not None}
        except (ImportError, ModuleNotFoundError):
            return {"has_navigation": False}

    # ------------------------------------------------------------------
    # Source file scanning — supplements runtime introspection where it
    # can't reach (templates, static assets, import style, deprecated
    # string patterns in source).
    # ------------------------------------------------------------------

    def _scan_app_source(self, app_root):
        """Read installed source files for patterns invisible to runtime."""
        scan = {
            "size": {},
            "import_conventions": {},
            "deprecated_patterns": {},
            "templates": {},
            "static_assets": {},
            "html_in_python": [],
            "html_in_python_bootstrap_issues": {},
        }

        # Exclude this file itself so the deprecated-pattern catalogs above
        # don't get matched against their own string literals.
        py_files = [
            p for p in app_root.rglob("*.py") if p.resolve() != _SELF_SOURCE_FILE
        ]
        html_files = list(app_root.rglob("*.html"))
        js_files = list(app_root.rglob("*.js"))
        css_files = list(app_root.rglob("*.css"))

        # Read every Python file once and cache the content — the scanner
        # passes the dict to several downstream helpers.
        all_py_content = {}
        total_lines = 0
        for pf in py_files:
            try:
                content = pf.read_text(errors="replace")
                all_py_content[str(pf.relative_to(app_root))] = content
                total_lines += len(content.splitlines())
            except Exception:
                pass

        scan["size"] = {
            "python_files": len(py_files),
            "python_lines": total_lines,
            "template_files": len(html_files),
            "javascript_files": len(js_files),
            "css_files": len(css_files),
        }

        scan["import_conventions"] = self._check_import_conventions(all_py_content)
        scan["deprecated_patterns"] = self._scan_deprecated_patterns(all_py_content)

        # HTML embedded in Python source files (tables, etc.) often needs
        # migration when Bootstrap changes — flag the file and run the same
        # Bootstrap catalog against its contents.
        for path, content in all_py_content.items():
            if re.search(
                r"<(?:div|span|table|tr|td|th|a|button|form|input)\b", content
            ):
                scan["html_in_python"].append(path)
                bootstrap_hits = self._scan_bootstrap_content(content)
                if bootstrap_hits:
                    scan["html_in_python_bootstrap_issues"][path] = bootstrap_hits

        scan["templates"] = self._analyze_templates(app_root, html_files)

        scan["static_assets"] = {
            "javascript_files": [str(f.relative_to(app_root)) for f in js_files],
            "css_files": [str(f.relative_to(app_root)) for f in css_files],
            "total_js_lines": sum(
                len(f.read_text(errors="replace").splitlines())
                for f in js_files
                if f.stat().st_size < 500_000  # skip vendored bundles
            ),
            # Run the same deprecated-frontend-pattern catalog against JS/CSS
            # files — ``bootstrap-filestyle`` and ``django-ajax-tables``
            # typically appear as CSS classes or script tags here.
            "frontend_pattern_hits": self._scan_frontend_static(
                app_root, js_files + css_files
            ),
            # Bootstrap 3 → 5 classes/attributes/jQuery can also live in JS/CSS
            # (e.g. ``classList.add("panel")`` or ``.panel { … }``).
            "bootstrap_hits": self._scan_files_for_bootstrap(
                app_root, js_files + css_files
            ),
        }
        return scan

    def _scan_frontend_static(self, app_root, files):
        """Apply DEPRECATED_FRONTEND_PATTERNS to JS/CSS files.

        Skips vendored bundles (files >500 KB) to keep the scan fast and
        avoid accidental matches inside minified blobs.
        """
        hits: dict = {}
        for f in files:
            try:
                if f.stat().st_size >= 500_000:
                    continue
                content = f.read_text(errors="replace")
            except Exception:
                continue
            file_hits = []
            for name, pattern in DEPRECATED_FRONTEND_PATTERNS.items():
                matches = re.findall(pattern, content)
                if matches:
                    file_hits.append({"pattern": name, "occurrences": len(matches)})
            if file_hits:
                hits[str(f.relative_to(app_root))] = file_hits
        return hits

    def _scan_bootstrap_content(self, content):
        """Match the Bootstrap 3 → 5 migration catalog against a blob of text.

        Returns ``[{"pattern", "occurrences", "replacement"}, ...]``. Shared by
        the template, JS/CSS, and HTML-in-Python scanners so all three surface
        the same findings (and the same inline replacement hints).
        """
        hits = []
        for label, regex, replacement in BOOTSTRAP_MIGRATION_RULES:
            count = len(regex.findall(content))
            if count:
                hits.append(
                    {
                        "pattern": label,
                        "occurrences": count,
                        "replacement": replacement,
                    }
                )
        return hits

    def _scan_files_for_bootstrap(self, app_root, files):
        """Apply the Bootstrap 3 → 5 catalog to JS/CSS files.

        Skips vendored bundles (files >500 KB), mirroring
        :meth:`_scan_frontend_static`.
        """
        hits: dict = {}
        for f in files:
            try:
                if f.stat().st_size >= 500_000:
                    continue
                content = f.read_text(errors="replace")
            except Exception:
                continue
            file_hits = self._scan_bootstrap_content(content)
            if file_hits:
                hits[str(f.relative_to(app_root))] = file_hits
        return hits

    def _check_import_conventions(self, py_files):
        """Check whether the app follows the recommended ``nautobot.apps.*`` convention."""
        all_content = "\n".join(py_files.values())

        # ``nautobot.apps.*`` is the blessed public API for apps and jobs.
        apps_imports = len(re.findall(r"from nautobot\.apps\.", all_content))
        # ``nautobot.core.*`` works but is not the recommended convention.
        core_imports = len(re.findall(r"from nautobot\.core\.", all_content))
        # ``nautobot.utilities.*`` is fully removed in v2+.
        utilities_imports = len(re.findall(r"from nautobot\.utilities\.", all_content))
        # Direct model imports are fragile — they bypass the public API.
        direct_model_imports = len(
            re.findall(
                r"from nautobot\.(?:dcim|ipam|extras|circuits|tenancy|virtualization)\.",
                all_content,
            )
        )

        return {
            "nautobot_apps_imports": apps_imports,
            "nautobot_core_imports": core_imports,
            "nautobot_utilities_imports": utilities_imports,
            "direct_model_imports": direct_model_imports,
            "uses_recommended_convention": apps_imports > 0 and utilities_imports == 0,
        }

    def _scan_deprecated_patterns(self, py_files):
        """Scan all Python files for deprecated imports and code patterns.

        Uses :func:`_count_import_occurrences` (anchored regex against real
        ``import``/``from`` statements) instead of substring matching, which
        keeps false-positive noise low. Each finding is tagged with its
        known replacement so reviewers get a migration hint inline.
        """
        results = {"deprecated_imports": [], "deprecated_code": {}}

        # --- Deprecated imports (from the combined catalog) ------------
        for old_path, new_path in ALL_DEPRECATED_IMPORTS.items():
            per_file = []  # [(relpath, n_occurrences), ...]
            for relpath, content in py_files.items():
                n = _count_import_occurrences(content, old_path)
                if n:
                    per_file.append((relpath, n))
            if not per_file:
                continue
            results["deprecated_imports"].append(
                {
                    "import": old_path,
                    "replacement": new_path,
                    "file_count": len(per_file),
                    "total_occurrences": sum(n for _, n in per_file),
                    "files": [relpath for relpath, _ in per_file],
                }
            )

        # --- Deprecated code patterns (regex) --------------------------
        all_content = "\n".join(py_files.values())
        for pattern_name, pattern in DEPRECATED_CODE_PATTERNS.items():
            total = len(re.findall(pattern, all_content))
            if not total:
                continue
            files_with = [
                relpath
                for relpath, content in py_files.items()
                if re.search(pattern, content)
            ]
            results["deprecated_code"][pattern_name] = {
                "match_count": total,
                "file_count": len(files_with),
                "files": files_with,
            }
        return results

    def _analyze_templates(self, app_root, html_files):
        """Analyze HTML templates for Bootstrap 3 and deprecated-frontend patterns."""
        template_analysis: dict = {
            "template_count": len(html_files),
            "template_files": [str(f.relative_to(app_root)) for f in html_files],
            "bootstrap3_issues": {},
            "frontend_pattern_hits": {},  # matches from DEPRECATED_FRONTEND_PATTERNS
            "templates_needing_migration": [],
            "total_template_lines": 0,
        }

        for tf in html_files:
            try:
                content = tf.read_text(errors="replace")
                template_analysis["total_template_lines"] += len(content.splitlines())
                rel_path = str(tf.relative_to(app_root))

                issues_in_file = self._scan_bootstrap_content(content)

                # Additional regex: breadcrumb <li> missing breadcrumb-item.
                if re.search(
                    r"<li(?![^>]*breadcrumb-item)[^>]*>.*</li>\s*<!--.*breadcrumb",
                    content,
                ):
                    issues_in_file.append(
                        {
                            "pattern": "breadcrumb <li> missing breadcrumb-item class",
                            "occurrences": 1,
                        }
                    )

                if issues_in_file:
                    template_analysis["bootstrap3_issues"][rel_path] = issues_in_file
                    template_analysis["templates_needing_migration"].append(rel_path)

                # Deprecated-frontend regex catalog (querystring tag, block
                # names, filestyle refs, etc.). Anything matching here also
                # counts as "needs migration" even without Bootstrap 3 hits.
                fe_hits = []
                for name, pattern in DEPRECATED_FRONTEND_PATTERNS.items():
                    matches = re.findall(pattern, content)
                    if matches:
                        fe_hits.append({"pattern": name, "occurrences": len(matches)})
                if fe_hits:
                    template_analysis["frontend_pattern_hits"][rel_path] = fe_hits
                    if rel_path not in template_analysis["templates_needing_migration"]:
                        template_analysis["templates_needing_migration"].append(
                            rel_path
                        )
            except Exception:
                pass

        template_analysis["templates_needing_migration_count"] = len(
            template_analysis["templates_needing_migration"]
        )
        return template_analysis

    # ==================================================================
    # SECTION C — APP COMPATIBILITY GATING
    # ==================================================================
    # For each installed app, read the package metadata ``Requires-Dist``
    # entries and surface the declared Nautobot version range. If an app
    # says ``nautobot>=1.5,<2.0`` it's actively blocking a 2.x upgrade
    # until it ships a 2.x-compatible release.
    # ==================================================================

    def _get_app_compatibility(self, target_version):
        """Per-app Nautobot version constraints from package metadata.

        For each installed app:
          * ``nautobot_requirements`` — the raw ``Requires-Dist`` entries
            that mention Nautobot.
          * ``blocks_upgrade_to_v2`` / ``blocks_upgrade_to_v3`` — whether
            any declared upper bound excludes the earliest v2 / v3 release.
            A ``<2.0.0`` pin sets both flags; a ``<3.0.0`` pin sets only v3.
          * ``blocks_target_version`` — whether any declared upper bound
            excludes the specific target chosen on the form.
          * ``all_requirements`` — every ``Requires-Dist`` entry so
            transitive compat issues (e.g. a pinned ``django-rq``) surface.
        """
        # Parse the target once so each app comparison is cheap.
        target_parts = _parse_version_string(target_version)

        apps_info = []
        for app_name in getattr(settings, "PLUGINS", []):
            dist_name = app_name.replace("_", "-")
            requires = _get_requires_dist(dist_name)

            # Keep only requirements that name Nautobot itself.
            nautobot_reqs = [
                r for r in requires if re.match(r"^\s*nautobot\b", r, re.IGNORECASE)
            ]

            # Parse every declared upper bound once so the v2 / v3 / target
            # checks all use the same version-aware comparison. A pin like
            # ``nautobot<2.4`` yields upper = (2, 4), which excludes v2.4 and
            # everything above — including all of v3.
            upper_bounds = []
            for req in nautobot_reqs:
                match = re.search(r"<\s*(\d+)(?:\.(\d+))?", req)
                if match:
                    upper_bounds.append((int(match.group(1)), int(match.group(2) or 0)))

            def _excluded_by_any_upper(version):
                return any(version >= ub for ub in upper_bounds)

            # An app blocks upgrade to a given release line when any declared
            # upper bound excludes its earliest release. ``<2.0.0`` blocks
            # both v2 and v3; ``<2.4`` blocks v3 but still allows v2.0-v2.3.
            blocks_v2 = _excluded_by_any_upper((2, 0))
            blocks_v3 = _excluded_by_any_upper((3, 0))
            blocks_target = bool(target_parts) and _excluded_by_any_upper(target_parts)

            apps_info.append(
                {
                    "name": app_name,
                    "distribution": dist_name,
                    "nautobot_requirements": nautobot_reqs,
                    "blocks_upgrade_to_v2": blocks_v2,
                    "blocks_upgrade_to_v3": blocks_v3,
                    "blocks_target_version": blocks_target,
                    "all_requirements": requires,
                }
            )
        return apps_info

    # ==================================================================
    # SECTION D — REGISTERED JOBS
    # ==================================================================
    # Enumerate every Nautobot Job (from apps or local modules), capture
    # its metadata, and run the deprecated-pattern catalog against its
    # source file. The assessment Job itself is skipped to avoid matching
    # its own pattern strings.
    # ==================================================================

    def _get_registered_jobs(self):
        """Inventory all registered Nautobot Jobs with per-job code analysis."""
        from nautobot.extras.models import Job as JobModel

        jobs = []
        # Precompute this job's identity so we can skip it in the loop.
        self_module = type(self).__module__
        self_class = type(self).__name__

        try:
            for job in JobModel.objects.all():
                # Skip self — its source contains every deprecated pattern
                # we look for (as string literals).
                if job.module_name == self_module and job.job_class_name == self_class:
                    continue

                job_info = {
                    "name": job.name,
                    "module_name": job.module_name,
                    "job_class_name": job.job_class_name,
                    "installed": job.installed,
                    "enabled": job.enabled,
                    "source": "unknown",
                    "code_analysis": {},
                }

                # ``approval_required`` exists on Nautobot 2.x Job rows but
                # is being deprecated — surface its value where available.
                if hasattr(job, "approval_required"):
                    job_info["uses_approval_required"] = job.approval_required

                # Classify source: core, app-provided, or local file.
                module = job.module_name or ""
                if module.startswith("nautobot."):
                    job_info["source"] = "nautobot_core"
                elif any(
                    module.startswith(app) for app in getattr(settings, "PLUGINS", [])
                ):
                    job_info["source"] = "app"
                else:
                    job_info["source"] = "local"

                job_info["code_analysis"] = self._analyze_job_code(job)
                jobs.append(job_info)
        except Exception as exc:
            self._emit_log("warning", "Could not enumerate jobs: %s", exc)

        return jobs

    def _analyze_job_code(self, job):
        """Inspect a Job's source file for deprecated patterns and size.

        Runs both the import catalog and the regex pattern catalog against
        the Job's own Python file so the per-job report mirrors the per-app
        scan.
        """
        try:
            module = importlib.import_module(job.module_name)
            source_file = getattr(module, "__file__", None)
            if not source_file:
                return {"error": "no source file"}

            # Same self-skip safeguard — if a Job's source file happens to
            # match this script, it produces catalog-poisoned findings.
            if pathlib.Path(source_file).resolve() == _SELF_SOURCE_FILE:
                return {"skipped": "source is the assessment Job itself"}

            content = pathlib.Path(source_file).read_text(errors="replace")
            lines = len(content.splitlines())

            deprecated = []
            # Import-based deprecations (anchored to real imports).
            for imp, replacement in ALL_DEPRECATED_IMPORTS.items():
                if _count_import_occurrences(content, imp):
                    deprecated.append({"import": imp, "replacement": replacement})
            # Regex-based code deprecations.
            pattern_hits = []
            for pattern_name, pattern in DEPRECATED_CODE_PATTERNS.items():
                if re.search(pattern, content):
                    pattern_hits.append(pattern_name)

            return {
                "source_file": source_file,
                "line_count": lines,
                "deprecated_imports": deprecated,
                "deprecated_patterns": pattern_hits,
                "deprecated_total": len(deprecated) + len(pattern_hits),
            }
        except Exception as exc:
            return {"error": f"unable to analyze: {exc}"}

    # ==================================================================
    # SECTION E — DATA-MODEL INVENTORY
    # ==================================================================
    # The single biggest chunk of 1.x → 2.x effort is data migration — the
    # counts below let NTC size the migration work concretely.
    #
    # Convention: ``None`` means the model doesn't exist on this Nautobot
    # version (removed or not yet introduced); ``0`` means the model exists
    # but is empty.
    # ==================================================================

    def _get_data_model_inventory(self):
        """Counts of objects in models that change across major versions."""
        return {
            "dcim": self._inventory_dcim(),
            "ipam": self._inventory_ipam(),
            "extras": self._inventory_extras(),
            "tenancy": self._inventory_tenancy(),
            "circuits": self._inventory_circuits(),
            "virtualization": self._inventory_virtualization(),
        }

    def _inventory_dcim(self):
        """DCIM object counts, covering both 1.x and 2.x+ schemas."""
        return {
            # --- Removed in 2.0 (migrated into Location) ---
            "site_count": _safe_count("dcim", "Site"),
            "region_count": _safe_count("dcim", "Region"),
            # --- Added in 2.0 ---
            "location_count": _safe_count("dcim", "Location"),
            "location_type_count": _safe_count("dcim", "LocationType"),
            # --- Removed in 2.0 (migrated into extras.Role) ---
            "device_role_count": _safe_count("dcim", "DeviceRole"),
            "rack_role_count": _safe_count("dcim", "RackRole"),
            # --- Unchanged across versions ---
            "device_count": _safe_count("dcim", "Device"),
            "device_type_count": _safe_count("dcim", "DeviceType"),
            "manufacturer_count": _safe_count("dcim", "Manufacturer"),
            "platform_count": _safe_count("dcim", "Platform"),
            "rack_count": _safe_count("dcim", "Rack"),
            "rack_group_count": _safe_count("dcim", "RackGroup"),
            "interface_count": _safe_count("dcim", "Interface"),
            "cable_count": _safe_count("dcim", "Cable"),
            "power_panel_count": _safe_count("dcim", "PowerPanel"),
            "power_feed_count": _safe_count("dcim", "PowerFeed"),
            "virtual_chassis_count": _safe_count("dcim", "VirtualChassis"),
            # --- Added in 1.5 (DeviceRedundancyGroup) / 1.6 (InterfaceRedundancyGroup) ---
            # Counts here are ``None`` on older instances where the model
            # didn't exist yet.
            "device_redundancy_group_count": _safe_count(
                "dcim", "DeviceRedundancyGroup"
            ),
            "interface_redundancy_group_count": _safe_count(
                "dcim", "InterfaceRedundancyGroup"
            ),
        }

    def _inventory_ipam(self):
        """IPAM object counts.

        The IPAM schema was overhauled in 2.0 (Namespace introduced, Prefix
        gained a ``type`` field and self-parent FK, IPAddress.parent is
        mandatory), so we capture counts that directly drive the migration
        plan.
        """
        # Typed as plain ``dict`` (not narrowed) so we can layer in per-type
        # breakdown dicts and error strings alongside the integer counts.
        out: dict = {
            # --- Removed in 2.0 (migrated into Prefix with type='Container') ---
            "aggregate_count": _safe_count("ipam", "Aggregate"),
            # --- Added in 2.0 ---
            "namespace_count": _safe_count("ipam", "Namespace"),
            # --- Added in 3.2 (None on older versions) ---
            "ip_address_range_count": _safe_count("ipam", "IPAddressRange"),
            # --- Unchanged names, but schema shifted ---
            "prefix_count": _safe_count("ipam", "Prefix"),
            "ip_address_count": _safe_count("ipam", "IPAddress"),
            "vlan_count": _safe_count("ipam", "VLAN"),
            "vlan_group_count": _safe_count("ipam", "VLANGroup"),
            "vrf_count": _safe_count("ipam", "VRF"),
            "route_target_count": _safe_count("ipam", "RouteTarget"),
            "service_count": _safe_count("ipam", "Service"),
            # --- Removed in 2.0 (migrated into extras.Role) ---
            "ipam_role_count": _safe_count("ipam", "Role"),
        }

        # Prefix type breakdown — only meaningful on 2.x+ where the Prefix
        # model has a ``type`` field. On 1.x, Prefix has ``is_pool`` (bool).
        prefix_model = _safe_get_model("ipam", "Prefix")
        if prefix_model is not None:
            fields = {f.name for f in prefix_model._meta.get_fields()}
            if "type" in fields:
                try:
                    breakdown = {}
                    for row in prefix_model.objects.values("type"):
                        key = row["type"] or "unset"
                        breakdown[key] = breakdown.get(key, 0) + 1
                    out["prefix_type_breakdown"] = breakdown
                except Exception as exc:
                    out["prefix_type_breakdown_error"] = str(exc)
            if "is_pool" in fields:
                try:
                    out["prefix_is_pool_count"] = prefix_model.objects.filter(
                        is_pool=True
                    ).count()
                except Exception as exc:
                    out["prefix_is_pool_error"] = str(exc)

        # IPAddress.assigned_object exists on 1.x; count IPs bound to an
        # interface so we know how many IPAddressToInterface rows will be
        # created during the migration.
        ip_model = _safe_get_model("ipam", "IPAddress")
        if ip_model is not None:
            ip_fields = {f.name for f in ip_model._meta.get_fields()}
            if "assigned_object_id" in ip_fields:
                try:
                    out["ip_with_assigned_object"] = ip_model.objects.exclude(
                        assigned_object_id=None
                    ).count()
                except Exception as exc:
                    out["ip_with_assigned_object_error"] = str(exc)

        # ---------- NAMESPACE MIGRATION FORECAST ----------
        # The single largest 1.x → 2.x pain point we've seen in the field
        # is the introduction of ``ipam.Namespace``. On 1.x, prefix/VRF
        # uniqueness was governed by ``VRF.enforce_unique`` and the global
        # ``ENFORCE_GLOBAL_UNIQUE`` setting. The 2.x migration maps each
        # VRF with ``enforce_unique=True`` into its own Namespace, moves
        # non-VRF prefixes into the default "Global" Namespace, and shunts
        # anything that would create a duplicate into a "Cleanup
        # Namespace". Big counts here = lots of post-upgrade cleanup work.
        out["namespace_migration"] = self._forecast_namespace_migration()

        return out

    def _forecast_namespace_migration(self):
        """Estimate the scope of the 1.x → 2.x Namespace migration.

        Returns a dict describing the current IPAM layout in terms of
        future Namespaces. On 1.x this is a forecast; on 2.x+ it reports
        the actual per-Namespace distribution.
        """
        forecast: dict = {}

        vrf_model = _safe_get_model("ipam", "VRF")
        prefix_model = _safe_get_model("ipam", "Prefix")
        ip_model = _safe_get_model("ipam", "IPAddress")
        namespace_model = _safe_get_model("ipam", "Namespace")

        # --- 1.x VRF posture ---------------------------------------------
        # Each VRF with enforce_unique=True becomes a dedicated Namespace
        # on 2.x, so the count is a direct "new Namespace" prediction.
        if vrf_model is not None:
            vrf_fields = {f.name for f in vrf_model._meta.get_fields()}
            if "enforce_unique" in vrf_fields:
                try:
                    forecast["vrfs_with_enforce_unique"] = vrf_model.objects.filter(
                        enforce_unique=True
                    ).count()
                    forecast["vrfs_without_enforce_unique"] = vrf_model.objects.filter(
                        enforce_unique=False
                    ).count()
                except Exception as exc:
                    forecast["vrf_enforce_unique_error"] = str(exc)

        # --- Prefix distribution -----------------------------------------
        # 1.x: group by VRF to predict Namespace membership.
        # 2.x: group by actual Namespace (truth on the ground).
        if prefix_model is not None:
            pfx_fields = {f.name for f in prefix_model._meta.get_fields()}
            if "namespace" in pfx_fields:
                # 2.x schema — group by real namespace name.
                try:
                    dist: dict = {}
                    for row in prefix_model.objects.values("namespace__name"):
                        key = row.get("namespace__name") or "(none)"
                        dist[key] = dist.get(key, 0) + 1
                    forecast["prefixes_by_namespace"] = dist
                except Exception as exc:
                    forecast["prefixes_by_namespace_error"] = str(exc)
            elif "vrf" in pfx_fields:
                # 1.x schema — forecast.
                try:
                    forecast["prefixes_without_vrf_default_global_ns"] = (
                        prefix_model.objects.filter(vrf__isnull=True).count()
                    )
                    forecast["prefixes_with_vrf"] = prefix_model.objects.exclude(
                        vrf__isnull=True
                    ).count()
                except Exception as exc:
                    forecast["prefix_vrf_distribution_error"] = str(exc)

                # Duplicate-prefix detection. Two prefixes with the same
                # CIDR+VRF land in the Cleanup Namespace on 2.x, which is
                # what usually bites people. Count pairs rather than
                # enumerating them (enumeration could be large).
                try:
                    seen: dict = {}
                    for row in prefix_model.objects.values("prefix", "vrf_id"):
                        key = (str(row.get("prefix")), row.get("vrf_id"))
                        seen[key] = seen.get(key, 0) + 1
                    dup_count = sum(n - 1 for n in seen.values() if n > 1)
                    forecast["duplicate_prefix_candidates"] = dup_count
                except Exception as exc:
                    forecast["duplicate_prefix_error"] = str(exc)

        # --- IPAddress distribution --------------------------------------
        if ip_model is not None:
            ip_fields = {f.name for f in ip_model._meta.get_fields()}
            if "parent" in ip_fields:
                # 2.x — each IP has a Namespace via its parent Prefix.
                try:
                    dist = {}
                    for row in ip_model.objects.values("parent__namespace__name"):
                        key = row.get("parent__namespace__name") or "(none)"
                        dist[key] = dist.get(key, 0) + 1
                    forecast["ips_by_namespace"] = dist
                except Exception as exc:
                    forecast["ips_by_namespace_error"] = str(exc)
            elif "vrf" in ip_fields:
                # 1.x — group by VRF (predicts future namespace).
                try:
                    forecast["ips_without_vrf_default_global_ns"] = (
                        ip_model.objects.filter(vrf__isnull=True).count()
                    )
                    forecast["ips_with_vrf"] = ip_model.objects.exclude(
                        vrf__isnull=True
                    ).count()
                except Exception as exc:
                    forecast["ip_vrf_distribution_error"] = str(exc)

                # Duplicate (address, vrf) pairs end up in the Cleanup
                # Namespace — same rule as for Prefixes.
                try:
                    seen = {}
                    for row in ip_model.objects.values("address", "vrf_id"):
                        key = (str(row.get("address")), row.get("vrf_id"))
                        seen[key] = seen.get(key, 0) + 1
                    dup_count = sum(n - 1 for n in seen.values() if n > 1)
                    forecast["duplicate_ip_candidates"] = dup_count
                except Exception as exc:
                    forecast["duplicate_ip_error"] = str(exc)

        # --- Existing Namespace rows (2.x only) --------------------------
        if namespace_model is not None:
            try:
                forecast["existing_namespaces"] = list(
                    namespace_model.objects.values_list("name", flat=True)
                )
            except Exception as exc:
                forecast["existing_namespaces_error"] = str(exc)

        return forecast

    def _inventory_extras(self):
        """Extras object counts, including the new unified Role model."""
        # Typed as plain ``dict`` so we can mix integer counts with
        # breakdown dicts (e.g. custom-field type histogram).
        out: dict = {
            # --- 2.0+: consolidated Role model ---
            "role_count": _safe_count("extras", "Role"),
            # --- Unchanged ---
            "status_count": _safe_count("extras", "Status"),
            "tag_count": _safe_count("extras", "Tag"),
            "custom_field_count": _safe_count("extras", "CustomField"),
            "custom_field_choice_count": _safe_count("extras", "CustomFieldChoice"),
            "relationship_count": _safe_count("extras", "Relationship"),
            "relationship_association_count": _safe_count(
                "extras", "RelationshipAssociation"
            ),
            "config_context_count": _safe_count("extras", "ConfigContext"),
            "config_context_schema_count": _safe_count("extras", "ConfigContextSchema"),
            "custom_link_count": _safe_count("extras", "CustomLink"),
            "export_template_count": _safe_count("extras", "ExportTemplate"),
            "graphql_query_count": _safe_count("extras", "GraphQLQuery"),
            "webhook_count": _safe_count("extras", "Webhook"),
            "job_count": _safe_count("extras", "Job"),
            "scheduled_job_count": _safe_count("extras", "ScheduledJob"),
            "job_hook_count": _safe_count("extras", "JobHook"),
            "job_button_count": _safe_count("extras", "JobButton"),
            "git_repository_count": _safe_count("extras", "GitRepository"),
            "secrets_group_count": _safe_count("extras", "SecretsGroup"),
            "note_count": _safe_count("extras", "Note"),
            "dynamic_group_count": _safe_count("extras", "DynamicGroup"),
        }

        # Custom field type breakdown — the ``select`` / ``multi-select``
        # choice schemas changed between versions.
        cf_model = _safe_get_model("extras", "CustomField")
        if cf_model is not None:
            try:
                type_field = (
                    "type"
                    if any(f.name == "type" for f in cf_model._meta.get_fields())
                    else None
                )
                if type_field:
                    breakdown = {}
                    for row in cf_model.objects.values(type_field):
                        key = str(row[type_field] or "unset")
                        breakdown[key] = breakdown.get(key, 0) + 1
                    out["custom_field_type_breakdown"] = breakdown
            except Exception as exc:
                out["custom_field_type_breakdown_error"] = str(exc)

        # Relationship type breakdown — peer vs directional matters for the
        # 2.x migration of extras.Relationship.
        rel_model = _safe_get_model("extras", "Relationship")
        if rel_model is not None:
            try:
                breakdown = {}
                for row in rel_model.objects.values("type"):
                    key = str(row["type"] or "unset")
                    breakdown[key] = breakdown.get(key, 0) + 1
                out["relationship_type_breakdown"] = breakdown
            except Exception as exc:
                out["relationship_type_breakdown_error"] = str(exc)

        return out

    def _inventory_tenancy(self):
        """Tenancy object counts."""
        return {
            "tenant_count": _safe_count("tenancy", "Tenant"),
            "tenant_group_count": _safe_count("tenancy", "TenantGroup"),
        }

    def _inventory_circuits(self):
        """Circuits object counts."""
        return {
            "provider_count": _safe_count("circuits", "Provider"),
            "circuit_count": _safe_count("circuits", "Circuit"),
            "circuit_type_count": _safe_count("circuits", "CircuitType"),
            "circuit_termination_count": _safe_count("circuits", "CircuitTermination"),
            "provider_network_count": _safe_count("circuits", "ProviderNetwork"),
        }

    def _inventory_virtualization(self):
        """Virtualization (VM/cluster) object counts."""
        return {
            "cluster_count": _safe_count("virtualization", "Cluster"),
            "cluster_group_count": _safe_count("virtualization", "ClusterGroup"),
            "cluster_type_count": _safe_count("virtualization", "ClusterType"),
            "virtual_machine_count": _safe_count("virtualization", "VirtualMachine"),
            "vm_interface_count": _safe_count("virtualization", "VMInterface"),
        }

    # ==================================================================
    # SECTION F — INTEGRATIONS (OUTBOUND)
    # ==================================================================
    # Enumerate systems that Nautobot talks *out* to: SSoT adapters,
    # webhooks, Git repos for config/job delivery, and secrets groups
    # (which imply external secret stores).
    # ==================================================================

    def _get_integrations(self):
        """Detect outbound integrations: SSoT, webhooks, Git repos, secrets."""
        integrations = {
            "ssot_adapters": [],
            "webhooks": [],
            "git_repositories": [],
            "secrets_groups": [],
        }

        # SSoT adapters — only present if the nautobot-ssot app is installed.
        try:
            from nautobot_ssot.models import Sync

            recent_syncs = Sync.objects.values_list("source", "target").distinct()
            for source, target in recent_syncs:
                integrations["ssot_adapters"].append(
                    {"source": source, "target": target}
                )
        except ImportError:
            integrations["ssot_installed"] = False
        except Exception as exc:
            integrations["ssot_error"] = str(exc)

        # Webhooks (outbound notifications to external systems).
        try:
            from nautobot.extras.models import Webhook

            for wh in Webhook.objects.all():
                integrations["webhooks"].append(
                    {
                        "name": wh.name,
                        "payload_url": self._url(wh.payload_url),
                        "type_create": wh.type_create,
                        "type_update": wh.type_update,
                        "type_delete": wh.type_delete,
                        "enabled": wh.enabled,
                    }
                )
        except Exception as exc:
            integrations["webhooks_error"] = str(exc)

        # Git repositories (external config/data inputs).
        try:
            from nautobot.extras.models import GitRepository

            for repo in GitRepository.objects.all():
                # ``provided_contents`` is a list on 1.x and a RelatedManager
                # on some 2.x versions — normalize defensively.
                raw_contents = getattr(repo, "provided_contents", None)
                if raw_contents is None:
                    contents = []
                else:
                    try:
                        contents = list(raw_contents.all())
                    except AttributeError:
                        try:
                            contents = list(raw_contents)
                        except TypeError:
                            contents = [str(raw_contents)]

                # Credential-storage style detection.
                # 1.x stored auth directly on GitRepository: ``username``,
                # ``_token`` (encrypted), and sometimes ``password``.
                # 2.x moved auth to a linked ``SecretsGroup``. Any repo
                # still using inline credentials needs to be rewired to a
                # SecretsGroup before the upgrade — we report *presence*
                # as booleans, never the credential values themselves.
                has_inline_username = bool(getattr(repo, "username", None))
                has_inline_token = bool(
                    getattr(repo, "_token", None) or getattr(repo, "token", None)
                )
                has_inline_password = bool(getattr(repo, "password", None))
                secrets_group_obj = getattr(repo, "secrets_group", None)
                secrets_group_name = (
                    str(secrets_group_obj) if secrets_group_obj else None
                )
                if has_inline_username or has_inline_token or has_inline_password:
                    credential_style = "legacy_inline"
                elif secrets_group_name:
                    credential_style = "secrets_group"
                else:
                    credential_style = "none"

                integrations["git_repositories"].append(
                    {
                        "name": repo.name,
                        "remote_url": self._url(repo.remote_url),
                        "provided_contents": [str(c) for c in contents],
                        "credential_style": credential_style,
                        "has_inline_username": has_inline_username,
                        "has_inline_token": has_inline_token,
                        "has_inline_password": has_inline_password,
                        "secrets_group": secrets_group_name,
                    }
                )
        except Exception as exc:
            integrations["git_repositories_error"] = str(exc)

        # Secrets groups (indicate external secrets backends are wired up).
        try:
            from nautobot.extras.models import SecretsGroup

            for sg in SecretsGroup.objects.all():
                integrations["secrets_groups"].append({"name": sg.name})
        except Exception as exc:
            integrations["secrets_groups_error"] = str(exc)

        return integrations

    # ==================================================================
    # SECTION G — API CONSUMERS (INBOUND)
    # ==================================================================
    # Identify external systems that "reach in" to this Nautobot: API
    # tokens, recent API-authored ObjectChange records, non-default auth
    # backends (SSO/LDAP/SAML), and admin log volume.
    # ==================================================================

    def _get_api_consumers(self):
        """Detect external systems consuming the Nautobot API."""
        consumers = {
            "api_tokens": [],
            "recent_api_activity": {},
            "external_auth_backends": [],
        }

        # ---- API tokens ------------------------------------------------
        # Each token represents a potential external consumer. Tokens
        # themselves are never emitted — only the owning user's username,
        # description, and timestamps.
        try:
            from nautobot.users.models import Token

            for token in Token.objects.select_related("user").all():
                consumers["api_tokens"].append(
                    {
                        "user": token.user.username,
                        "description": token.description or "",
                        "created": str(token.created),
                        "expires": str(token.expires) if token.expires else None,
                        # ``write_enabled`` exists on 1.x/early 2.x; dropped later.
                        "write_enabled": getattr(token, "write_enabled", None),
                        # ``last_used`` is only on newer Nautobot versions.
                        "last_used": str(getattr(token, "last_used", None)),
                    }
                )
        except Exception as exc:
            consumers["api_tokens_error"] = str(exc)

        # ---- Recent API-sourced changes --------------------------------
        # ObjectChange rows reveal which models external systems write to.
        try:
            from nautobot.extras.models import ObjectChange

            from datetime import timedelta
            from django.utils import timezone

            cutoff = timezone.now() - timedelta(days=90)

            # Also pull the ContentType's ``app_label`` so we can build the
            # "app_label.model" key used by ``REMOVED_CONTENT_TYPES`` and
            # flag writes that are hitting models 2.0 will remove.
            api_changes = (
                ObjectChange.objects.filter(time__gte=cutoff)
                .exclude(user_name="")
                .values(
                    "user_name",
                    "changed_object_type__app_label",
                    "changed_object_type__model",
                )
                .distinct()
            )

            user_activity: dict = {}
            legacy_writes: list = []
            for change in api_changes:
                user = change["user_name"]
                app_label = change["changed_object_type__app_label"] or ""
                model = change["changed_object_type__model"] or ""
                key = f"{app_label}.{model}".lower()
                user_activity.setdefault(user, {"models_changed": set()})
                user_activity[user]["models_changed"].add(model)
                # A write against a removed-in-2.0 model is the strongest
                # signal we can produce (without external logs) that
                # something is still using deprecated API endpoints.
                if key in REMOVED_CONTENT_TYPES:
                    legacy_writes.append(
                        {
                            "user": user,
                            "content_type": key,
                            "replacement": REMOVED_CONTENT_TYPES[key],
                        }
                    )

            # Convert sets to sorted lists for JSON serialization.
            for data in user_activity.values():
                data["models_changed"] = sorted(data["models_changed"])

            consumers["recent_api_activity"] = {
                "period_days": 90,
                "users_with_changes": user_activity,
                "writes_to_deprecated_models": legacy_writes,
                "writes_to_deprecated_models_count": len(legacy_writes),
            }
        except Exception as exc:
            consumers["recent_api_activity_error"] = str(exc)

        # ---- Admin log volume ------------------------------------------
        try:
            from django.contrib.admin.models import LogEntry
            from datetime import timedelta
            from django.utils import timezone

            cutoff = timezone.now() - timedelta(days=90)
            consumers["admin_log_entries_90d"] = LogEntry.objects.filter(
                action_time__gte=cutoff
            ).count()
        except Exception:
            pass

        # ---- External auth backends ------------------------------------
        # Non-default auth backends indicate SSO/LDAP/SAML integrations.
        # The shipped default set varies between major versions, so union
        # the known defaults.
        backends = getattr(settings, "AUTHENTICATION_BACKENDS", [])
        default_backends = {
            # 1.x defaults
            "nautobot.core.authentication.ObjectPermissionBackend",
            "django.contrib.auth.backends.ModelBackend",
            "django.contrib.auth.backends.RemoteUserBackend",
            # 2.x+ defaults
            "nautobot.core.authentication.RemoteUserBackend",
            "social_core.backends.utils.load_backends",
        }
        consumers["external_auth_backends"] = [
            b for b in backends if b not in default_backends
        ]
        return consumers

    # ==================================================================
    # SECTION H — FEATURE AUDITS
    # ==================================================================
    # Features whose filter syntax or model definitions change across
    # major versions. Each helper degrades gracefully if the feature
    # wasn't available on the running Nautobot version.
    # ==================================================================

    def _get_dynamic_groups(self):
        """Audit Dynamic Groups for filter syntax that may need migration.

        DynamicGroup was added in Nautobot 1.3.
        """
        try:
            from nautobot.extras.models import DynamicGroup
        except ImportError:
            return {
                "skipped": "DynamicGroup model not present (requires Nautobot >= 1.3)"
            }
        try:
            groups = []
            for dg in DynamicGroup.objects.all():
                # ``filter`` is a JSONField in 1.x; 2.x may rename or
                # restructure the attribute — getattr keeps this safe.
                groups.append(
                    {
                        "name": dg.name,
                        "content_type": str(getattr(dg, "content_type", "")),
                        "filter": getattr(dg, "filter", None),
                    }
                )
            return {"count": len(groups), "groups": groups}
        except Exception as exc:
            return {"error": str(exc)}

    def _get_saved_views(self):
        """Audit Saved Views. The SavedView model was added in Nautobot 2.3."""
        try:
            from nautobot.extras.models import SavedView
        except ImportError:
            return {"skipped": "SavedView model not present (requires Nautobot >= 2.3)"}
        try:
            views = []
            for sv in SavedView.objects.all():
                views.append(
                    {
                        "name": sv.name,
                        "view": getattr(sv, "view", None),
                        "config": getattr(sv, "config", None),
                    }
                )
            return {"count": len(views), "views": views}
        except Exception as exc:
            return {"error": str(exc)}

    def _get_permission_constraints(self):
        """Audit ObjectPermission constraints for references to renamed/removed models.

        Finds constraints whose JSON payload still mentions legacy terms
        (``site``, ``region``, ``device_role``, etc.). Those constraints
        silently stop matching after the upgrade and require hand-editing.
        """
        # Full list of terms that changed meaning or disappeared in 2.x.
        deprecated_refs = [
            "site",
            "region",
            "device_role",
            "rack_role",
            "aggregate",
            "ipam_role",
            "group",  # Rack.group → Rack.rack_group
            "vrf",  # namespace-scoped on 2.x
        ]

        try:
            from nautobot.users.models import ObjectPermission

            flagged = []
            for perm in ObjectPermission.objects.all():
                constraints = perm.constraints or {}
                constraint_str = json.dumps(constraints).lower()
                # A constraint is suspect if its JSON text contains any of
                # the deprecated terms as a substring.
                matches = [ref for ref in deprecated_refs if ref in constraint_str]
                if matches:
                    flagged.append(
                        {
                            "name": perm.name,
                            "deprecated_references": matches,
                            "constraints": constraints,
                        }
                    )
            return {
                "total_permissions": ObjectPermission.objects.count(),
                "flagged": flagged,
                "flagged_count": len(flagged),
            }
        except Exception as exc:
            return {"error": str(exc)}

    def _get_graphql_queries(self):
        """Inventory saved GraphQL queries and count deprecated tokens.

        GraphQL schema changes across major versions silently break saved
        queries — a query that references ``site`` or ``device_role`` on
        2.x returns empty data because the field simply no longer exists.

        For each query we emit:
          * ``name`` — the saved query name
          * ``length`` — the query text size (character count, not content)
          * ``deprecated_token_hits`` — count of whole-word occurrences of
            each removed identifier from ``REMOVED_GRAPHQL_TOKENS``

        The query text itself is never emitted. Token hits let reviewers
        spot queries that need hand-editing without exposing the
        customer's GraphQL surface.
        """
        try:
            from nautobot.extras.models import GraphQLQuery
        except ImportError:
            return {"skipped": "GraphQLQuery model not present"}
        try:
            queries = []
            for q in GraphQLQuery.objects.all():
                # Some versions store text on ``query`` vs ``query_text``.
                text = getattr(q, "query", "") or getattr(q, "query_text", "") or ""
                # Whole-word counts keep the check precise — we don't
                # want ``website`` matching the token ``site``.
                token_hits = {}
                for token in REMOVED_GRAPHQL_TOKENS:
                    n = len(re.findall(rf"\b{re.escape(token)}\b", text))
                    if n:
                        token_hits[token] = n
                queries.append(
                    {
                        "name": getattr(q, "name", ""),
                        "length": len(text),
                        "deprecated_token_hits": token_hits,
                    }
                )
            return {"count": len(queries), "queries": queries}
        except Exception as exc:
            return {"error": str(exc)}

    # ==================================================================
    # SECTION I — RETENTION METRICS
    # ==================================================================
    # Row counts for the "tall" logging tables. These drive the
    # migration-window estimate: large ObjectChange / JobResult tables
    # can extend the upgrade downtime by hours if not pruned first.
    # ==================================================================

    def _get_retention_metrics(self):
        """Row counts for retention-sensitive log tables.

        These tables grow continuously and can extend migration windows.
        The customer may want to prune them before the upgrade.
        """
        return {
            "object_change_count": _safe_count("extras", "ObjectChange"),
            "job_result_count": _safe_count("extras", "JobResult"),
            "job_log_entry_count": _safe_count("extras", "JobLogEntry"),
            # Admin log table is populated by the Django admin UI; useful
            # as a secondary indicator of how much human-driven change
            # occurs on this instance.
            "admin_log_entry_count": self._safe_admin_log_count(),
        }

    @staticmethod
    def _safe_admin_log_count():
        """Count rows in django.contrib.admin's LogEntry table."""
        try:
            from django.contrib.admin.models import LogEntry

            return LogEntry.objects.count()
        except Exception:
            return None

    # ==================================================================
    # SECTION J — TARGET-VERSION COMPATIBILITY
    # ==================================================================
    # Evaluate the current runtime (Python, Django) against the version
    # the customer is trying to reach. Flags "your runtime can't host the
    # target version" situations up front — those need to be resolved
    # before any other migration work begins.
    # ==================================================================

    def _get_compatibility_matrix(self, target_version):
        """Compare running Python/Django versions against target requirements.

        Returns a ``status`` verdict for each axis:
          * ``ok`` — runtime is inside the supported range
          * ``runtime_too_old`` / ``runtime_too_new`` — needs a runtime
            upgrade before the Nautobot upgrade can proceed
          * ``unknown`` — we don't have requirements on record for the
            target version; the customer should verify the release notes

        The matrix itself (``TARGET_VERSION_REQUIREMENTS``) is defined at
        module scope so it's easy to audit and update.
        """
        requirements = TARGET_VERSION_REQUIREMENTS.get(target_version)
        if not requirements:
            return {
                "target_version": target_version,
                "status": "unknown",
                "note": "No requirements on record; verify the Nautobot release notes.",
            }

        # --- Python axis ---------------------------------------------------
        py_current = (
            int(platform.python_version_tuple()[0]),
            int(platform.python_version_tuple()[1]),
        )
        py_min = requirements["python_min"]
        py_max = requirements["python_max"]
        if py_current < py_min:
            py_status = "runtime_too_old"
        elif py_current > py_max:
            py_status = "runtime_too_new"
        else:
            py_status = "ok"

        # --- Django axis ---------------------------------------------------
        django_version = "unknown"
        try:
            import django

            django_version = django.get_version()
        except Exception:
            pass
        # Django requirements are expressed as a single "A.B.x" pin-to-minor
        # band — an exact major+minor match is what Nautobot certifies.
        target_django = requirements["django"]
        target_django_mm = ".".join(target_django.split(".")[:2])
        current_django_mm = ".".join(str(django_version).split(".")[:2])
        django_status = "ok" if current_django_mm == target_django_mm else "mismatch"

        # --- Database server axis -----------------------------------------
        # Pull ``SELECT version()`` and parse the first number sequence out
        # of the result. Compare to the target's ``postgres_min`` /
        # ``mysql_min`` tuple. This matters most for the 3.1 target because
        # PostgreSQL <14 and MySQL <8.0.11 are no longer supported.
        db_status = "ok"
        db_engine = settings.DATABASES.get("default", {}).get("ENGINE", "")
        db_version_str = "unknown"
        db_required = None
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT version();")
                db_version_str = cursor.fetchone()[0]
        except Exception as exc:
            db_version_str = f"error: {exc}"

        def _parse_triplet(raw):
            """Return (major, minor, patch) from the first numeric run in raw."""
            m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(raw) or "")
            if not m:
                return None
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))

        current_db = _parse_triplet(db_version_str)
        if "postgres" in db_engine.lower():
            db_required = requirements.get("postgres_min")
            engine_label = "postgresql"
        elif "mysql" in db_engine.lower():
            db_required = requirements.get("mysql_min")
            engine_label = "mysql"
        else:
            engine_label = db_engine or "unknown"

        if db_required is not None and current_db is not None:
            # Pad/truncate both to the same length for an apples-to-apples cmp.
            required_len = len(db_required)
            cur = current_db[:required_len]
            if cur < db_required:
                db_status = "db_too_old"
        elif db_required is not None and current_db is None:
            db_status = "unknown"

        return {
            "target_version": target_version,
            "python": {
                "current": platform.python_version(),
                "required_min": "{}.{}".format(*py_min),
                "required_max": "{}.{}".format(*py_max),
                "status": py_status,
            },
            "django": {
                "current": django_version,
                "required": target_django,
                "status": django_status,
            },
            "database": {
                "engine": engine_label,
                "current": db_version_str,
                "required_min": (
                    ".".join(str(p) for p in db_required) if db_required else None
                ),
                "status": db_status,
            },
        }

    # ==================================================================
    # SECTION K — DEPRECATED API URL SCAN
    # ==================================================================
    # External callers that still hit the pre-2.0 REST endpoints will
    # break silently. We can't see every external caller from inside
    # Nautobot, but we can catch the places where a customer is most
    # likely to have embedded those URLs:
    #   * Webhook ``payload_url`` (outbound notifications)
    #   * ConfigContext JSON (often references URL paths for automation)
    #   * ExportTemplate text (templated output commonly embeds URLs)
    #   * Job source (hard-coded URLs used for self-calls)
    # ==================================================================

    def _get_deprecated_api_urls(self):
        """Find references to REST API paths that Nautobot 2.0 removed.

        The four scan targets above cover the lion's share of customer
        integrations. Each finding names the source, the old URL, and the
        replacement path so the customer can ack/fix each occurrence.
        """
        # Typed as plain ``dict`` so error entries (strings) can sit
        # alongside the per-category finding lists.
        findings: dict = {
            "webhooks": [],
            "config_contexts": [],
            "export_templates": [],
            "jobs": [],
        }

        # --- Webhooks --------------------------------------------------
        wh_model = _safe_get_model("extras", "Webhook")
        if wh_model is not None:
            try:
                for wh in wh_model.objects.all():
                    # ``getattr`` keeps us version-proof — attribute names
                    # have shifted slightly across releases.
                    payload_url = getattr(wh, "payload_url", "") or ""
                    hits = [
                        {"url": old, "replacement": new}
                        for old, new in DEPRECATED_API_URLS.items()
                        if old in payload_url
                    ]
                    if hits:
                        findings["webhooks"].append(
                            {
                                "name": getattr(wh, "name", ""),
                                "payload_url": self._url(payload_url),
                                "hits": hits,
                            }
                        )
            except Exception as exc:
                findings["webhooks_error"] = str(exc)

        # --- ConfigContext ---------------------------------------------
        cc_model = _safe_get_model("extras", "ConfigContext")
        if cc_model is not None:
            try:
                for cc in cc_model.objects.all():
                    # ConfigContext.data is a JSONField; serializing it
                    # lets the scanner look for URL literals regardless of
                    # their position in the tree.
                    data_blob = json.dumps(getattr(cc, "data", None) or {})
                    hits = [
                        {"url": old, "replacement": new}
                        for old, new in DEPRECATED_API_URLS.items()
                        if old in data_blob
                    ]
                    if hits:
                        findings["config_contexts"].append(
                            {"name": getattr(cc, "name", ""), "hits": hits}
                        )
            except Exception as exc:
                findings["config_contexts_error"] = str(exc)

        # --- ExportTemplate --------------------------------------------
        et_model = _safe_get_model("extras", "ExportTemplate")
        if et_model is not None:
            try:
                for et in et_model.objects.all():
                    # ``template_code`` is the classic attribute name on
                    # 1.x/2.x. ``template`` appears on some versions.
                    body = (
                        getattr(et, "template_code", "")
                        or getattr(et, "template", "")
                        or ""
                    )
                    hits = [
                        {"url": old, "replacement": new}
                        for old, new in DEPRECATED_API_URLS.items()
                        if old in body
                    ]
                    if hits:
                        findings["export_templates"].append(
                            {"name": getattr(et, "name", ""), "hits": hits}
                        )
            except Exception as exc:
                findings["export_templates_error"] = str(exc)

        # --- Jobs source -----------------------------------------------
        # Re-read each registered Job's source file (cheaply; they're
        # small) and grep for deprecated URL literals. Self is skipped.
        job_model = _safe_get_model("extras", "Job")
        if job_model is not None:
            self_module = type(self).__module__
            self_class = type(self).__name__
            try:
                for job in job_model.objects.all():
                    job_module = getattr(job, "module_name", "") or ""
                    job_class = getattr(job, "job_class_name", "") or ""
                    if job_module == self_module and job_class == self_class:
                        continue
                    try:
                        module = importlib.import_module(job_module)
                        source_file = getattr(module, "__file__", None)
                        if not source_file:
                            continue
                        if pathlib.Path(source_file).resolve() == _SELF_SOURCE_FILE:
                            continue
                        text = pathlib.Path(source_file).read_text(errors="replace")
                    except Exception:
                        continue
                    hits = [
                        {"url": old, "replacement": new}
                        for old, new in DEPRECATED_API_URLS.items()
                        if old in text
                    ]
                    if hits:
                        findings["jobs"].append(
                            {
                                "name": getattr(job, "name", ""),
                                "module_name": job_module,
                                "hits": hits,
                            }
                        )
            except Exception as exc:
                findings["jobs_error"] = str(exc)

        return findings

    # ==================================================================
    # SECTION L — PRE-MIGRATE + MIGRATION AUDIT
    # ==================================================================
    # Nautobot ships three read-only management commands that validate
    # data before a major upgrade. We invoke them and capture their
    # output into the report, and we also summarize the Django
    # migrations table (pending migrations are a pre-upgrade hazard).
    # ==================================================================

    def _get_pre_migrate_report(self):
        """Run Nautobot's built-in pre-migration validators and capture output.

        Commands attempted (each is safe / read-only):
          * ``pre_migrate`` — ConfigContext / ConfigContextSchema /
            VirtualChassis uniqueness, permission-constraint audit.
          * ``audit_dynamic_groups`` — filter fields invalidated by
            renames/removed models.
          * ``audit_graphql_queries`` — saved queries that reference
            fields that changed.

        Output is unstructured text, so the report stores it verbatim.
        Any command missing on this Nautobot version is recorded as
        ``"not_available"`` rather than raised as an error.
        """
        from io import StringIO
        from django.core.management import call_command, CommandError

        report = {}
        for command in ("pre_migrate", "audit_dynamic_groups", "audit_graphql_queries"):
            stdout = StringIO()
            stderr = StringIO()
            try:
                call_command(command, stdout=stdout, stderr=stderr)
                report[command] = {
                    "stdout": stdout.getvalue(),
                    "stderr": stderr.getvalue(),
                }
            except CommandError as exc:
                # ``CommandError`` typically means the command doesn't exist
                # on this Nautobot version.
                report[command] = {"not_available": str(exc)}
            except Exception as exc:
                report[command] = {"error": str(exc)}
        return report

    def _get_migration_audit(self):
        """Summarize the Django migrations table.

        Reports applied migrations grouped by app and computes the list of
        pending migrations. Pending migrations before an upgrade are a
        classic source of surprise failures.
        """
        audit = {}

        # --- Applied migrations, grouped by app -----------------------
        try:
            from django.db.migrations.recorder import MigrationRecorder

            applied = MigrationRecorder.Migration.objects.values_list("app", flat=True)
            by_app: dict = {}
            for app in applied:
                by_app[app] = by_app.get(app, 0) + 1
            audit["applied_by_app"] = by_app
            audit["applied_total"] = sum(by_app.values())
        except Exception as exc:
            audit["applied_error"] = str(exc)

        # --- Pending migrations (on-disk but not yet in the DB) -------
        try:
            from django.db.migrations.executor import MigrationExecutor

            executor = MigrationExecutor(connection)
            targets = executor.loader.graph.leaf_nodes()
            plan = executor.migration_plan(targets)
            audit["pending_count"] = len(plan)
            audit["pending"] = [
                {"app": mig.app_label, "name": mig.name} for mig, _ in plan
            ]
        except Exception as exc:
            audit["pending_error"] = str(exc)

        return audit

    # ==================================================================
    # SECTION M — SCHEDULED JOB DETAIL
    # ==================================================================
    # Details of every scheduled job. Count alone (already in the data
    # inventory) doesn't tell the customer which automation is pinned to
    # this instance — the name, interval, and approval state do.
    # ==================================================================

    def _get_scheduled_jobs(self):
        """Enumerate scheduled jobs with interval and approval state."""
        model = _safe_get_model("extras", "ScheduledJob")
        if model is None:
            return {"skipped": "ScheduledJob model not present"}
        try:
            items = []
            for sj in model.objects.all():
                items.append(
                    {
                        "name": getattr(sj, "name", ""),
                        # ``task`` holds the dotted-path job identifier.
                        "task": getattr(sj, "task", None),
                        # ``interval`` varies across versions — str() is safe.
                        "interval": str(getattr(sj, "interval", "")) or None,
                        # "Is this schedule actively running?"
                        "enabled": getattr(sj, "enabled", None),
                        # Approval only meaningful on 2.x; missing on 1.x.
                        "approval_required": getattr(sj, "approval_required", None),
                        # Last-run timestamp helps identify stale schedules.
                        "last_run_at": str(getattr(sj, "last_run_at", "")) or None,
                    }
                )
            return {"count": len(items), "scheduled_jobs": items}
        except Exception as exc:
            return {"error": str(exc)}

    # ==================================================================
    # SECTION N — APPROVAL-WORKFLOW MIGRATION READINESS
    # ==================================================================
    # Nautobot 3.0 removed ``Job.approval_required`` — approvals are now
    # modeled as first-class ``ApprovalWorkflow`` / ``ApprovalWorkflowStage``
    # rows. Nautobot 3.1 followed up by removing ``ScheduledJob.approval_required``
    # in favor of a computed ``state`` property.
    #
    # Any Job / ScheduledJob still relying on the old boolean needs the
    # customer to either (a) remove the flag before upgrade and accept that
    # runs execute without approval, or (b) model an Approval Workflow that
    # preserves the gating behavior. This audit lists what needs attention.
    # ==================================================================

    def _get_job_approval_readiness(self):
        """List every Job/ScheduledJob that still uses the legacy approval flag."""
        result: dict = {"jobs": [], "scheduled_jobs": []}

        job_model = _safe_get_model("extras", "Job")
        if job_model is not None:
            try:
                fields = {f.name for f in job_model._meta.get_fields()}
                if "approval_required" in fields:
                    # Flag every Job row where approval_required=True; these
                    # are the jobs that will lose their gating on 3.0+.
                    for j in job_model.objects.filter(approval_required=True):
                        result["jobs"].append(
                            {
                                "name": getattr(j, "name", ""),
                                "module_name": getattr(j, "module_name", ""),
                                "job_class_name": getattr(j, "job_class_name", ""),
                                "enabled": getattr(j, "enabled", None),
                            }
                        )
            except Exception as exc:
                result["jobs_error"] = str(exc)

        sj_model = _safe_get_model("extras", "ScheduledJob")
        if sj_model is not None:
            try:
                fields = {f.name for f in sj_model._meta.get_fields()}
                if "approval_required" in fields:
                    for sj in sj_model.objects.filter(approval_required=True):
                        result["scheduled_jobs"].append(
                            {
                                "name": getattr(sj, "name", ""),
                                "task": getattr(sj, "task", None),
                                "interval": str(getattr(sj, "interval", "")) or None,
                            }
                        )
            except Exception as exc:
                result["scheduled_jobs_error"] = str(exc)

        result["jobs_count"] = len(result["jobs"])
        result["scheduled_jobs_count"] = len(result["scheduled_jobs"])
        return result

    # ==================================================================
    # SECTION O — TASK-QUEUE MIGRATION (2.4)
    # ==================================================================
    # Nautobot 2.4 introduced the ``JobQueue`` model. Jobs that still
    # declare ``task_queues`` (list of strings) and ScheduledJobs that
    # still populate the legacy ``queue`` CharField need to be migrated to
    # the new ``job_queues`` / ``job_queue`` FK relationships before
    # deprecation is enforced in a future major release.
    # ==================================================================

    def _get_task_queue_migration(self):
        """Counts of rows still using legacy task_queue plumbing."""
        result: dict = {}

        sj_model = _safe_get_model("extras", "ScheduledJob")
        if sj_model is not None:
            try:
                fields = {f.name for f in sj_model._meta.get_fields()}
                # Legacy ``queue`` CharField — present on 1.x through 2.3.
                if "queue" in fields:
                    result["scheduled_jobs_with_legacy_queue"] = (
                        sj_model.objects.exclude(queue__isnull=True)
                        .exclude(queue__exact="")
                        .count()
                    )
                # New ``job_queue`` FK — present on 2.4+.
                if "job_queue" in fields:
                    result["scheduled_jobs_with_job_queue"] = sj_model.objects.exclude(
                        job_queue__isnull=True
                    ).count()
            except Exception as exc:
                result["scheduled_jobs_error"] = str(exc)

        # Count Jobs that still declare ``task_queues`` via the Job model row.
        # 2.4+ stores this on the Job DB record (mirrored from the Job class).
        job_model = _safe_get_model("extras", "Job")
        if job_model is not None:
            try:
                fields = {f.name for f in job_model._meta.get_fields()}
                if "task_queues" in fields:
                    # ``task_queues`` is a JSONField on the Job model; non-empty
                    # list means the class-level attribute is populated.
                    total = 0
                    for j in job_model.objects.all():
                        tq = getattr(j, "task_queues", None)
                        if tq:
                            total += 1
                    result["jobs_with_task_queues"] = total
            except Exception as exc:
                result["jobs_error"] = str(exc)

        # JobQueue presence is a direct "is this deployment already on 2.4+"
        # signal — 0 here on 2.4+ means no one has created a JobQueue yet.
        result["job_queue_count"] = _safe_count("extras", "JobQueue")
        return result

    # ==================================================================
    # SECTION P — FIELD-STATE DELTAS
    # ==================================================================
    # Fields that changed from single-FK to M2M across major versions.
    # The legacy single-FK *attribute* often remains on the model as a
    # backward-compat property, but the underlying column is gone — so
    # rows that still have data in the old field need to be migrated.
    # This check emits "how many rows have the old field populated" so
    # the NTC team can size the migration precisely.
    # ==================================================================

    def _get_field_state_deltas(self):
        """Counts of rows with the pre-M2M single-FK field still set."""
        result: dict = {}

        # --- 2.2: Prefix.location → Prefix.locations -----------------
        prefix_model = _safe_get_model("ipam", "Prefix")
        if prefix_model is not None:
            pfx_fields = {f.name for f in prefix_model._meta.get_fields()}
            if "location" in pfx_fields:
                try:
                    result["prefixes_with_legacy_location_fk"] = (
                        prefix_model.objects.exclude(location__isnull=True).count()
                    )
                except Exception as exc:
                    result["prefixes_legacy_location_error"] = str(exc)

        # --- 2.2: VLAN.location → VLAN.locations ---------------------
        vlan_model = _safe_get_model("ipam", "VLAN")
        if vlan_model is not None:
            vlan_fields = {f.name for f in vlan_model._meta.get_fields()}
            if "location" in vlan_fields:
                try:
                    result["vlans_with_legacy_location_fk"] = (
                        vlan_model.objects.exclude(location__isnull=True).count()
                    )
                except Exception as exc:
                    result["vlans_legacy_location_error"] = str(exc)

        # --- 3.0: Device.cluster → Device.clusters -------------------
        device_model = _safe_get_model("dcim", "Device")
        if device_model is not None:
            dev_fields = {f.name for f in device_model._meta.get_fields()}
            if "cluster" in dev_fields:
                try:
                    result["devices_with_legacy_cluster_fk"] = (
                        device_model.objects.exclude(cluster__isnull=True).count()
                    )
                except Exception as exc:
                    result["devices_legacy_cluster_error"] = str(exc)

        return result

    # ==================================================================
    # SECTION Q — UI COMPONENT FRAMEWORK IMPACT
    # ==================================================================
    # Nautobot 2.4 migrated a long list of detail views to the UI
    # Component Framework. App ``TemplateExtension`` subclasses that
    # target any of those models need refactoring — the old
    # ``left_page()`` / ``right_page()`` / ``detail_tabs()`` hooks still
    # render but the Framework encourages the Panel/Tab APIs instead.
    # ==================================================================

    # Models whose detail view was migrated to the UI Component Framework
    # in Nautobot 2.4. Used to tag template extensions that target them.
    UI_COMPONENT_FRAMEWORK_MIGRATED = {
        "dcim.location": "LocationType-scoped detail",
        "dcim.device": "Add Components buttons",
        "dcim.locationtype": "",
        "circuits.circuit": "",
        "circuits.provider": "",
        "ipam.routetarget": "",
        "ipam.vrf": "",
        "tenancy.tenant": "",
        "virtualization.clustertype": "",
        "extras.externalintegration": "",
        "extras.secret": "",
    }

    def _get_ui_component_framework_impact(self):
        """Identify template extensions whose target model migrated to UICF."""
        hits = []
        for app_name in getattr(settings, "PLUGINS", []):
            try:
                mod = importlib.import_module(f"{app_name}.template_content")
            except (ImportError, ModuleNotFoundError):
                continue
            import inspect as _inspect

            for cls_name, obj in _inspect.getmembers(mod, _inspect.isclass):
                if not obj.__module__.startswith(app_name):
                    continue
                target = getattr(obj, "model", None)
                if target and target in self.UI_COMPONENT_FRAMEWORK_MIGRATED:
                    hits.append(
                        {
                            "app": app_name,
                            "class": cls_name,
                            "target_model": target,
                            "note": self.UI_COMPONENT_FRAMEWORK_MIGRATED[target]
                            or "migrated to UI Component Framework in 2.4",
                        }
                    )
        return {"count": len(hits), "extensions_on_migrated_models": hits}

    # ==================================================================
    # SECTION R — CONTENT-TYPE FEATURE USAGE
    # ==================================================================
    # Nautobot features like CustomField / Relationship / Status / Tag /
    # Webhook / CustomLink / ExportTemplate / ComputedField / JobHook /
    # JobButton / Note all associate themselves with one or more
    # ContentTypes. When a model is removed (Site, Region, DeviceRole,
    # RackRole, Aggregate, ipam.Role), the M2M/FK rows pointing at its
    # ContentType become orphans — the feature stops firing / filtering
    # / rendering without raising an error.
    #
    # For each feature model we enumerate its content-type references and
    # flag any that target ``REMOVED_CONTENT_TYPES``. The output groups
    # findings per feature so reviewers see exactly which Webhooks / CFs
    # / etc. need to be re-pointed before the upgrade.
    # ==================================================================

    # Feature-model → (attribute-name, is_m2m) tuples. Some features have a
    # single ``content_type`` FK (CustomLink, ExportTemplate,
    # ComputedField, Note); others have an M2M ``content_types`` manager
    # (CustomField, Status, Tag, Webhook, JobHook, JobButton). Relationship
    # uses two FKs: ``source_type`` and ``destination_type``.
    _CONTENT_TYPE_FEATURES = [
        # (app_label, model_name, field_name, kind)
        ("extras", "CustomField", "content_types", "m2m"),
        ("extras", "Status", "content_types", "m2m"),
        ("extras", "Tag", "content_types", "m2m"),
        ("extras", "Webhook", "content_types", "m2m"),
        ("extras", "JobHook", "content_types", "m2m"),
        ("extras", "JobButton", "content_types", "m2m"),
        ("extras", "CustomLink", "content_type", "fk"),
        ("extras", "ExportTemplate", "content_type", "fk"),
        ("extras", "ComputedField", "content_type", "fk"),
        ("extras", "Note", "assigned_object_type", "fk"),
        # Relationship uses two content-type FKs (one per direction).
        ("extras", "Relationship", "source_type", "fk"),
        ("extras", "Relationship", "destination_type", "fk"),
    ]

    def _get_content_type_feature_usage(self):
        """Flag feature rows whose content type(s) point at removed models."""
        findings: dict = {"flagged": [], "flagged_count": 0}

        for app_label, model_name, field_name, kind in self._CONTENT_TYPE_FEATURES:
            model = _safe_get_model(app_label, model_name)
            if model is None:
                continue
            try:
                for obj in model.objects.all():
                    legacy_targets = self._legacy_content_types_on(
                        obj, field_name, kind
                    )
                    if not legacy_targets:
                        continue
                    findings["flagged"].append(
                        {
                            "feature": f"{app_label}.{model_name}",
                            "field": field_name,
                            "name": getattr(obj, "name", str(obj)),
                            "legacy_targets": [
                                {
                                    "content_type": ct,
                                    "replacement": REMOVED_CONTENT_TYPES[ct],
                                }
                                for ct in legacy_targets
                            ],
                        }
                    )
            except Exception as exc:
                findings.setdefault("errors", {})[f"{app_label}.{model_name}"] = str(
                    exc
                )

        findings["flagged_count"] = len(findings["flagged"])
        return findings

    @staticmethod
    def _legacy_content_types_on(obj, field_name, kind):
        """Return the subset of an object's content types that are removed models.

        ``kind`` is ``"m2m"`` for ``content_types`` managers and ``"fk"``
        for single ``content_type`` foreign keys.
        """

        def _key(ct):
            # ``ct`` is a ContentType row; build "app_label.model" lowercase.
            if ct is None:
                return None
            try:
                return f"{ct.app_label}.{ct.model}".lower()
            except Exception:
                return None

        targets: list = []
        if kind == "m2m":
            mgr = getattr(obj, field_name, None)
            if mgr is None:
                return []
            try:
                for ct in mgr.all():
                    key = _key(ct)
                    if key and key in REMOVED_CONTENT_TYPES:
                        targets.append(key)
            except Exception:
                return []
        else:  # fk
            ct = getattr(obj, field_name, None)
            key = _key(ct)
            if key and key in REMOVED_CONTENT_TYPES:
                targets.append(key)
        return targets

    # ==================================================================
    # SECTION S — READ-TRAFFIC DETECTION (OPPORTUNISTIC)
    # ==================================================================
    # Nautobot itself doesn't log REST reads. The one signal we can read
    # without bringing in external dependencies is django-prometheus's
    # per-view request counters — the same data ``/metrics`` exposes.
    # We read those counters directly from the in-process
    # ``prometheus_client`` registry so no HTTP call or auth is needed.
    #
    # Coverage scope:
    #   * Multi-process mode (``PROMETHEUS_MULTIPROC_DIR`` set) — we see
    #     aggregated counts across every uWSGI + Celery process.
    #   * Single-process mode — we see only this Celery worker's counts,
    #     which is typically zero for HTTP views. The output says so.
    #
    # When the metrics aren't reachable we emit a ready-to-install
    # middleware snippet so operators can deploy it for ~1 week and
    # re-run the assessment for caller attribution.
    # ==================================================================

    def _get_read_traffic_signals(self):
        """Best-effort detection of reads against deprecated endpoints."""
        return {
            "prometheus_counters": self._probe_prometheus_counters(),
            "middleware_snippet": self._emit_middleware_snippet(),
        }

    def _probe_prometheus_counters(self):
        """Read django-prometheus counters for legacy URL views.

        If ``PROMETHEUS_MULTIPROC_DIR`` is configured we use
        :class:`prometheus_client.multiprocess.MultiProcessCollector` to
        aggregate across all Nautobot workers. Otherwise we read the
        Celery-worker-local registry, which is only useful if the
        customer has already been hitting legacy endpoints from within
        the worker's own Python code.
        """
        import os as _os

        try:
            from prometheus_client import REGISTRY, CollectorRegistry
        except ImportError:
            return {
                "skipped": "prometheus_client not installed",
                "recommendation": (
                    "Enable /metrics by installing django-prometheus or "
                    "the nautobot_capacity_metrics app."
                ),
            }

        # Multi-process registry aggregates across every Python process
        # writing to the shared dir (uWSGI workers + Celery workers).
        # Both env-var and settings lookups are supported.
        multiproc_dir = (
            _os.environ.get("PROMETHEUS_MULTIPROC_DIR")
            or _os.environ.get("prometheus_multiproc_dir")
            or getattr(settings, "PROMETHEUS_MULTIPROC_DIR", None)
        )
        registry = REGISTRY
        multiproc_used = False
        if multiproc_dir:
            try:
                from prometheus_client.multiprocess import MultiProcessCollector

                registry = CollectorRegistry()
                MultiProcessCollector(registry)
                multiproc_used = True
            except Exception:
                # Fall back silently to the in-process registry.
                registry = REGISTRY

        # django-prometheus names the per-view metric family
        # ``django_http_requests_total_by_view_transport_method`` and
        # labels each sample with ``view``. Look for label values that
        # reference any removed URL namespace.
        legacy_view_tokens = [
            "dcim:site",
            "dcim:region",
            "dcim:devicerole",
            "dcim:rackrole",
            "ipam:aggregate",
            "ipam:role",
        ]
        hits = []
        try:
            families = list(registry.collect())
        except Exception as exc:
            return {"error": f"unable to collect registry: {exc}"}

        for family in families:
            if "django_http_requests_total" not in family.name:
                continue
            for sample in family.samples:
                view_label = (
                    sample.labels.get("view") or sample.labels.get("view_name") or ""
                )
                if any(tok in view_label for tok in legacy_view_tokens):
                    hits.append(
                        {
                            "view": view_label,
                            "method": sample.labels.get("method"),
                            "status": sample.labels.get("status"),
                            "count": int(sample.value),
                        }
                    )

        return {
            "multiproc_enabled": multiproc_used,
            "legacy_view_hits": hits,
            "note": (
                "Aggregated across all Nautobot processes."
                if multiproc_used
                else (
                    "Single-process registry — likely empty for HTTP "
                    "counters. For full read attribution, set "
                    "PROMETHEUS_MULTIPROC_DIR and share it between "
                    "uWSGI and Celery workers, or install the middleware "
                    "snippet below."
                )
            ),
        }

    @staticmethod
    def _emit_middleware_snippet():
        """Return a ready-to-install middleware that logs deprecated-URL hits.

        The snippet is intentionally tiny — operators drop it into a
        temporary ``MIDDLEWARE`` position for a week, then re-run the
        assessment. Nothing in this Job runs the snippet; it's purely
        documentation.
        """
        return {
            "purpose": (
                "Temporary middleware to log reads of deprecated REST "
                "endpoints. Install for ~1 week, then re-run this Job to "
                "correlate the log with callers."
            ),
            "python": (
                "import logging\n"
                "logger = logging.getLogger('nautobot.deprecated_urls')\n"
                "\n"
                "DEPRECATED_PREFIXES = (\n"
                "    '/api/dcim/sites/', '/api/dcim/regions/',\n"
                "    '/api/dcim/device-roles/', '/api/dcim/rack-roles/',\n"
                "    '/api/ipam/aggregates/', '/api/ipam/roles/',\n"
                ")\n"
                "\n"
                "class DeprecatedURLLogger:\n"
                "    def __init__(self, get_response):\n"
                "        self.get_response = get_response\n"
                "    def __call__(self, request):\n"
                "        if request.path.startswith(DEPRECATED_PREFIXES):\n"
                "            logger.warning(\n"
                "                'DEPRECATED %s %s by %s from %s',\n"
                "                request.method, request.path,\n"
                "                getattr(request.user, 'username', 'anon'),\n"
                "                request.META.get('REMOTE_ADDR'),\n"
                "            )\n"
                "        return self.get_response(request)\n"
            ),
            "install": (
                "Add the class path (e.g. 'nautobot_config.DeprecatedURLLogger') "
                "to MIDDLEWARE in nautobot_config.py, restart Nautobot, "
                "and configure LOGGING['loggers']['nautobot.deprecated_urls'] "
                "to write to its own file."
            ),
        }

    # ==================================================================
    # SECTION T — CRYPTO POSTURE (TLS / SSH, PQC READINESS)
    # ==================================================================
    # Thin wrapper around ``_crypto_build_posture`` (module level, pure and
    # unit-testable). Discovery + local posture always run and open no
    # network connections; probes run only when ``crypto_probe_enabled`` is
    # ticked, and only against allowlisted hosts discovered from config.
    # ==================================================================

    def _get_crypto_posture(self, probe_enabled=False, probe_hosts=""):
        """Inventory TLS/SSH endpoints and flag weak / non-PQ configurations."""
        import os as _os

        try:
            report = _crypto_build_posture(
                settings,
                _safe_get_model,
                include_full_urls=getattr(self, "_include_full_urls", False),
                probe_enabled=probe_enabled,
                probe_allowlist=probe_hosts,
                environ=_os.environ,
                log=self._emit_log,
            )
        except Exception as exc:
            self._emit_log("warning", "Crypto posture section failed: %s", exc)
            return {"error": str(exc)}

        summary = report.get("summary", {})
        self._emit_log(
            "info",
            "Crypto posture: %s endpoint(s), flags by severity %s (probes %s).",
            summary.get("endpoint_count"),
            summary.get("flags_by_severity"),
            "enabled" if probe_enabled else "disabled",
        )
        for flag in report.get("local_flags", []):
            if flag["severity"] in ("critical", "high", "medium"):
                self._emit_log(
                    "warning",
                    "[%s] local worker: %s — %s",
                    flag["severity"],
                    flag["rule"],
                    flag["message"],
                )
        for rec in report.get("endpoints", []):
            for flag in rec.get("flags", []):
                if flag["severity"] in ("critical", "high"):
                    self._emit_log(
                        "warning",
                        "[%s] %s (%s): %s — %s",
                        flag["severity"],
                        rec.get("url") or rec.get("category"),
                        ", ".join(rec.get("sources", [])),
                        flag["rule"],
                        flag["message"],
                    )
        return report


jobs = [UpgradeReadinessAssessment]

# On Nautobot 2.0+ the registry only discovers jobs that call ``register_jobs``;
# on 1.x the symbol doesn't exist (``register_jobs is None``) and defining the
# class above is sufficient. We deliberately don't swallow exceptions from the
# call itself — if registration fails on a version that needs it, the job would
# silently never appear, so let that error surface in the Nautobot logs.
if register_jobs is not None:
    register_jobs(*jobs)
