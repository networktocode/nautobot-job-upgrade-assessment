"""Tests for ``_redact_url`` and the ``include_full_urls`` job input.

python -m unittest discover -s tests -v
"""

import types
import unittest

from job_loader import load_job_module

M = load_job_module()


class RedactUrlTests(unittest.TestCase):
    # (input, host_only, full)
    CASES = (
        (
            "https://user:S3cr3t@hooks.example.com:8443/services/T0/B0/XYZ?token=abc#frag",
            "https://hooks.example.com:8443",
            "https://hooks.example.com:8443/services/T0/B0/XYZ?token=abc#frag",
        ),
        # "@" inside the password: split on the LAST "@".
        (
            "https://user:p@ss@git.example.com/org/repo.git",
            "https://git.example.com",
            "https://git.example.com/org/repo.git",
        ),
        # Token-only userinfo.
        (
            "https://ghp_TOKEN@github.com/org/repo.git",
            "https://github.com",
            "https://github.com/org/repo.git",
        ),
        (
            "https://oauth2:ghp_TOKEN@gitlab.example.com",
            "https://gitlab.example.com",
            "https://gitlab.example.com",
        ),
        # IPv6, with and without port and userinfo.
        (
            "https://[2001:db8::1]:8443/hook",
            "https://[2001:db8::1]:8443",
            "https://[2001:db8::1]:8443/hook",
        ),
        ("http://u:pass@[::1]/x", "http://[::1]", "http://[::1]/x"),
        # ssh:// and scp-style remotes.
        (
            "ssh://git@git.example.com:2222/org/repo.git",
            "ssh://git.example.com:2222",
            "ssh://git.example.com:2222/org/repo.git",
        ),
        ("git@github.com:org/repo.git", "ssh://github.com", "github.com:org/repo.git"),
        ("github.com:org/repo.git", "ssh://github.com", "github.com:org/repo.git"),
        # Scheme is lower-cased; host case preserved.
        ("HTTPS://Example.COM/A", "https://Example.COM", "https://Example.COM/A"),
        # No scheme.
        (
            "user:pass@hooks.example.com/path?x=1",
            "hooks.example.com",
            "hooks.example.com/path?x=1",
        ),
        ("example.com", "example.com", "example.com"),
        ("redis.example.com:6379", "redis.example.com:6379", "redis.example.com:6379"),
        ("[2001:db8::1]:6379", "[2001:db8::1]:6379", "[2001:db8::1]:6379"),
        (
            "u:p@ss@redis.example.com:6380/0",
            "redis.example.com:6380",
            "redis.example.com:6380/0",
        ),
        ("user:p@ss@hooks.example.com/x", "hooks.example.com", "hooks.example.com/x"),
        # "@" later in an scp path is NOT userinfo.
        (
            "git@github.com:org/repo@v1.git",
            "ssh://github.com",
            "github.com:org/repo@v1.git",
        ),
        ("/srv/git/repo.git", "<local-path>", "/srv/git/repo.git"),
        ("file:///srv/git/repo.git", "file://", "file:///srv/git/repo.git"),
        # Ambiguous authority (unencoded "/" in password): redact wholesale.
        (
            "https://user:pa/ss@host.example.com/x",
            "https://<redacted>",
            "https://<redacted>",
        ),
        # Unencoded "/", "?" or "#" in an all-digit password: the cut-short
        # authority looks like host:port, so it must still be redacted.
        (
            "https://user:1234/ss@host.example.com/x",
            "https://<redacted>",
            "https://<redacted>",
        ),
        (
            "https://user:1234?x@host.example.com/x",
            "https://<redacted>",
            "https://<redacted>",
        ),
        (
            "https://u:123#a@host.example.com/",
            "https://<redacted>",
            "https://<redacted>",
        ),
        # "@" later in a path is not userinfo.
        (
            "https://h.example.com/x/a@b",
            "https://h.example.com",
            "https://h.example.com/x/a@b",
        ),
        # Malformed: protocol-relative and single-slash scheme.
        ("//user:pw@host.example.com/x", "<redacted>", "<redacted>"),
        ("http:/user:pw@host.example.com/x", "<redacted>", "<redacted>"),
        ("not a url at all", "<redacted>", "<redacted>"),
        # Empty-ish.
        ("", "", ""),
        ("   ", "", ""),
        (None, None, None),
    )

    def test_host_only_and_full(self):
        for raw, host_only, full in self.CASES:
            with self.subTest(raw=raw):
                self.assertEqual(M._redact_url(raw), host_only)
                self.assertEqual(M._redact_url(raw, include_full=False), host_only)
                self.assertEqual(M._redact_url(raw, include_full=True), full)

    # (input, secret that must not appear in either mode)
    LEAK_CASES = (
        ("https://user:S3cr3t@hooks.example.com/x", "S3cr3t"),
        ("https://user:p@ss@git.example.com/org/repo.git", "p@ss"),
        ("https://ghp_TOKEN@github.com/org/repo.git", "ghp_TOKEN"),
        ("http://u:pass@[::1]/x", "pass"),
        ("user:pass@hooks.example.com/path", "pass"),
        ("u:p@ss@redis.example.com:6380/0", "p@ss"),
        ("https://user:pa/ss@host.example.com/x", "pa/ss"),
        ("https://user:1234/ss@host.example.com/x", "1234"),
        ("https://user:1234?x@host.example.com/x", "1234"),
        ("https://u:123#a@host.example.com/", "123"),
        ("//user:pw@host.example.com/x", "pw"),
        ("http:/user:pw@host.example.com/x", "pw"),
        ("redis://:R3d1sPw@redis.example.com:6379/0", "R3d1sPw"),
    )

    def test_userinfo_never_survives_either_mode(self):
        for raw, secret in self.LEAK_CASES:
            for mode in (False, True):
                with self.subTest(raw=raw, mode=mode):
                    self.assertNotIn(secret, M._redact_url(raw, include_full=mode))

    def test_non_string_input(self):
        self.assertEqual(M._redact_url(12345), "12345")


class _Objects:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return list(self._rows)


class JobSectionTests(unittest.TestCase):
    """Existing sections honour the per-run ``include_full_urls`` choice."""

    def _run_integrations(self, include_full):
        from unittest import mock

        webhook = types.SimpleNamespace(
            name="slack",
            payload_url="https://bot:S3cr3t@hooks.example.com/services/T0/B0/XYZ",
            type_create=True,
            type_update=False,
            type_delete=False,
            enabled=True,
        )
        repo = types.SimpleNamespace(
            name="cfg",
            remote_url="https://oauth2:ghp_TOKEN@gitlab.example.com/net/cfg.git",
            provided_contents=["jobs"],
            secrets_group=None,
        )
        models = types.ModuleType("nautobot.extras.models")
        models.Webhook = types.SimpleNamespace(objects=_Objects([webhook]))
        models.GitRepository = types.SimpleNamespace(objects=_Objects([repo]))
        models.SecretsGroup = types.SimpleNamespace(objects=_Objects([]))
        job = M.UpgradeReadinessAssessment()
        job._include_full_urls = include_full
        with mock.patch.dict(
            "sys.modules",
            {
                "nautobot.extras": types.ModuleType("nautobot.extras"),
                "nautobot.extras.models": models,
            },
        ):
            return job._get_integrations()

    def test_integrations_host_only_by_default(self):
        out = self._run_integrations(False)
        self.assertEqual(out["webhooks"][0]["payload_url"], "https://hooks.example.com")
        self.assertEqual(
            out["git_repositories"][0]["remote_url"], "https://gitlab.example.com"
        )

    def test_integrations_full_mode_strips_userinfo(self):
        out = self._run_integrations(True)
        self.assertEqual(
            out["webhooks"][0]["payload_url"],
            "https://hooks.example.com/services/T0/B0/XYZ",
        )
        self.assertEqual(
            out["git_repositories"][0]["remote_url"],
            "https://gitlab.example.com/net/cfg.git",
        )
        self.assertNotIn("ghp_TOKEN", repr(out))
        self.assertNotIn("S3cr3t", repr(out))

    def test_deprecated_api_url_webhook_redacted(self):
        from unittest import mock

        hook = types.SimpleNamespace(
            name="legacy",
            payload_url="https://u:S3cr3t@nb.example.com/api/dcim/sites/?x=1",
        )
        fake_models = {
            "Webhook": types.SimpleNamespace(objects=_Objects([hook])),
        }
        job = M.UpgradeReadinessAssessment()
        job._include_full_urls = False
        with mock.patch.object(
            M, "_safe_get_model", lambda app, name: fake_models.get(name)
        ):
            out = job._get_deprecated_api_urls()
        finding = out["webhooks"][0]
        # Matching still happens on the raw URL; only the emitted value is reduced.
        self.assertEqual(finding["hits"][0]["url"], "/api/dcim/sites/")
        self.assertEqual(finding["payload_url"], "https://nb.example.com")

    def test_url_defaults_to_host_only_when_input_unset(self):
        job = M.UpgradeReadinessAssessment()
        self.assertEqual(
            job._url("https://a:b@h.example.com/p"), "https://h.example.com"
        )


class JobInputTests(unittest.TestCase):
    def test_reads_2x_kwargs_and_1x_form_data(self):
        cases = (
            ((), {"include_full_urls": True}, True),
            (({"include_full_urls": True}, False), {}, True),
            ((), {}, None),
            (({}, False), {}, None),
            # 2.x kwargs win over any positional value.
            (({"include_full_urls": True},), {"include_full_urls": False}, False),
        )
        for args, kwargs, expected in cases:
            with self.subTest(args=args, kwargs=kwargs):
                self.assertIs(M._job_input(args, kwargs, "include_full_urls"), expected)


if __name__ == "__main__":
    unittest.main()
