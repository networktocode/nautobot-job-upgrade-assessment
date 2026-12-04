"""Tests for the opt-in crypto-posture probes (openssl s_client / ssh-keyscan).

    python -m unittest discover -s tests -v

Nothing is executed: every command goes through ``crypto_fixtures.FakeRunner``
and the assertions check the exact argv the Job would have run.
"""

import json
import subprocess
import types
import unittest

from crypto_fixtures import (
    NOW,
    FakeRunner,
    get_model_factory,
    has,
    local_runner,
    make_cert,
    read_file_factory,
    requires_cryptography,
    rules_of,
)
from job_loader import load_job_module

M = load_job_module()

# ``openssl s_client -brief`` output shapes.
OPENSSL_30_BRIEF_OK = """depth=0 CN = test
verify error:num=18:self-signed certificate
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN = test
Hash used: SHA256
Signature type: RSA-PSS
Verification error: self-signed certificate
Server Temp Key: X25519, 253 bits
DONE
"""
# OpenSSL 3.5+ prints the negotiated TLS 1.3 group with -brief.
OPENSSL_35_BRIEF_PQ = """CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN = test
Hash used: SHA256
Signature type: rsa_pss_rsae_sha256
Verification: OK
Negotiated TLS1.3 group: X25519MLKEM768
DONE
"""
OPENSSL_TLS12_ECDHE = """CONNECTION ESTABLISHED
Protocol version: TLSv1.2
Ciphersuite: ECDHE-RSA-AES256-GCM-SHA384
Peer certificate: CN = test
Server Temp Key: ECDH, prime256v1, 256 bits
DONE
"""
OPENSSL_TLS10_OK = """CONNECTION ESTABLISHED
Protocol version: TLSv1
Ciphersuite: ECDHE-RSA-AES256-SHA
DONE
"""
OPENSSL_KRSA_OK = """CONNECTION ESTABLISHED
Protocol version: TLSv1.2
Ciphersuite: AES256-GCM-SHA384
DONE
"""
OPENSSL_PROTOCOL_ALERT = (
    "40C7BA22317F0000:error:0A00042E:SSL routines:ssl3_read_bytes:"
    "tlsv1 alert protocol version:../ssl/record/rec_layer_s3.c:1599:SSL alert number 70\n"
)
OPENSSL_HANDSHAKE_FAILURE = (
    "error:0A000410:SSL routines::sslv3 alert handshake failure\n"
)
OPENSSL_BAD_GROUP = (
    "Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed\n"
    "error:0A080106:SSL routines:gid_cb:passed invalid argument:"
    "group 'X25519MLKEM768' cannot be set\n"
)
OPENSSL_REFUSED = (
    "error:8000006F:system library:BIO_connect:Connection refused\nconnect:errno=111\n"
)


def _cfg():
    return types.SimpleNamespace(
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.mysql",
                "HOST": "mysql-vip.corp",
                "OPTIONS": {"ssl_mode": "REQUIRED"},
            }
        },
        CACHES={
            "default": {
                "BACKEND": "django_redis.cache.RedisCache",
                "LOCATION": "rediss://:redispw@redis.corp:6380/0",
            }
        },
    )


def _build(cfg, runner, allowlist="all", models=None, enabled=True, full=False, **kw):
    return M._crypto_build_posture(
        cfg,
        get_model_factory(models or {}),
        include_full_urls=full,
        probe_enabled=enabled,
        probe_allowlist=allowlist,
        runner=runner,
        environ={},
        now=NOW,
        read_file=read_file_factory(),
        **kw,
    )


def _ssh_rsa_pub(bits):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(65537, bits)
    line = key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    return line.decode().split()[1]


class SafeHostTests(unittest.TestCase):
    def test_unsafe_hosts_rejected(self):
        self.assertFalse(M._crypto_safe_host("-oProxyCommand=touch /tmp/x"))
        self.assertFalse(M._crypto_safe_host("a b"))
        self.assertFalse(M._crypto_safe_host("host;rm"))
        self.assertFalse(M._crypto_safe_host("host\n"))
        self.assertFalse(M._crypto_safe_host("[2001:db8::1"))
        self.assertTrue(M._crypto_safe_host("mysql-vip.corp.example.com"))
        self.assertTrue(M._crypto_safe_host("10.1.2.3"))
        self.assertTrue(M._crypto_safe_host("2001:db8::1"))


class SClientParsingTests(unittest.TestCase):
    def test_openssl30_brief(self):
        facts = M._crypto_parse_s_client(OPENSSL_30_BRIEF_OK)
        self.assertEqual(facts["outcome"], "accepted")
        self.assertEqual(facts["protocol"], "TLSv1.3")
        self.assertEqual(facts["group"], "X25519")
        self.assertFalse(facts["group_is_pq"])

    def test_openssl35_pq_group(self):
        facts = M._crypto_parse_s_client(OPENSSL_35_BRIEF_PQ)
        self.assertEqual(facts["group"], "X25519MLKEM768")
        self.assertTrue(facts["group_is_pq"])

    def test_ecdh_temp_key(self):
        self.assertEqual(
            M._crypto_parse_s_client(OPENSSL_TLS12_ECDHE)["group"], "prime256v1"
        )

    def test_failure_classification(self):
        self.assertEqual(
            M._crypto_parse_s_client(OPENSSL_PROTOCOL_ALERT)["outcome"], "rejected"
        )
        self.assertEqual(
            M._crypto_parse_s_client(OPENSSL_BAD_GROUP)["outcome"], "untested_client"
        )
        self.assertEqual(
            M._crypto_parse_s_client(OPENSSL_REFUSED)["outcome"], "unreachable"
        )


class ProbeSelectionTests(unittest.TestCase):
    def test_probes_disabled_makes_no_network_calls(self):
        runner = local_runner()
        report = _build(_cfg(), runner, enabled=False)
        self.assertFalse(
            any("s_client" in c or "ssh-keyscan" in c for c in runner.calls)
        )
        self.assertTrue(all(r["mode"] == "discovery_only" for r in report["endpoints"]))
        self.assertFalse(report["probes"]["enabled"])

    def test_allowlist_and_undiscovered_hosts(self):
        runner = local_runner(extra=[(has("s_client"), (OPENSSL_30_BRIEF_OK, 0))])
        report = _build(_cfg(), runner, allowlist="redis.corp, evil.example.com")
        probed = {c[c.index("-connect") + 1] for c in runner.calls if "s_client" in c}
        self.assertEqual(probed, {"redis.corp:6380"})
        modes = {r["host"]: r["mode"] for r in report["endpoints"]}
        self.assertEqual(
            modes, {"mysql-vip.corp": "probe_skipped", "redis.corp": "probed"}
        )

    def test_empty_allowlist_probes_nothing(self):
        runner = local_runner()
        _build(_cfg(), runner, allowlist="")
        self.assertFalse(any("s_client" in c for c in runner.calls))

    def test_unsafe_host_from_config_never_reaches_argv(self):
        runner = local_runner(extra=[(has("ssh-keyscan"), ("", 1))])
        models = {
            "GitRepository": [
                types.SimpleNamespace(
                    name="evil", remote_url="ssh://-oProxyCommand=id/x.git"
                )
            ]
        }
        _build(types.SimpleNamespace(), runner, models=models)
        self.assertFalse(any(any("ProxyCommand" in a for a in c) for c in runner.calls))

    def test_unmatched_allowlist_entries_logged(self):
        logged = []
        runner = local_runner(extra=[(has("s_client"), (OPENSSL_30_BRIEF_OK, 0))])
        _build(
            _cfg(),
            runner,
            allowlist="redis.corp, redis.corp:6380",
            log=lambda level, msg, *args: logged.append((level, msg % args)),
        )
        warnings = [m for level, m in logged if level == "warning"]
        self.assertEqual(len(warnings), 1)
        self.assertIn("redis.corp:6380", warnings[0])

    def test_endpoint_cap_skips_the_rest(self):
        models = {
            "Webhook": [
                types.SimpleNamespace(name=f"w{i}", payload_url=f"https://h{i}.corp/")
                for i in range(M.CRYPTO_MAX_PROBED_ENDPOINTS + 3)
            ]
        }
        runner = local_runner(extra=[(has("s_client"), (OPENSSL_30_BRIEF_OK, 0))])
        report = _build(types.SimpleNamespace(), runner, models=models)
        modes = [r["mode"] for r in report["endpoints"]]
        self.assertTrue(report["probes"]["truncated"])
        self.assertEqual(report["probes"]["probed"], M.CRYPTO_MAX_PROBED_ENDPOINTS)
        self.assertEqual(modes.count("probe_skipped"), 3)

    def test_budget_exhausted_skips_remaining_endpoints(self):
        ticks = iter([0, 0, M.CRYPTO_PROBE_BUDGET])
        runner = local_runner(extra=[(has("s_client"), (OPENSSL_30_BRIEF_OK, 0))])
        report = _build(_cfg(), runner, clock=lambda: next(ticks))
        self.assertTrue(report["probes"]["budget_exhausted"])
        self.assertEqual(report["probes"]["probed"], 1)
        self.assertEqual(
            sorted(r["mode"] for r in report["endpoints"]),
            ["probe_skipped", "probed"],
        )

    def test_probe_argv_uses_host_not_url(self):
        runner = local_runner(extra=[(has("s_client"), (OPENSSL_30_BRIEF_OK, 0))])
        report = _build(_cfg(), runner, allowlist="redis.corp", full=True)
        for call in runner.calls:
            self.assertFalse(any("redispw" in a or "://" in a for a in call), call)
        self.assertNotIn("redispw", json.dumps(report))


class TlsProbeTests(unittest.TestCase):
    @requires_cryptography
    def test_pq_downgrade_legacy_and_krsa_flags(self):
        pem, _ = make_cert(key_size=2048, days_valid=-5)
        extra = [
            (has("s_client", "-groups"), (OPENSSL_35_BRIEF_PQ, 0)),
            (has("s_client", "-tls1"), (OPENSSL_TLS10_OK, 0)),
            (has("s_client", "-tls1_1"), (OPENSSL_PROTOCOL_ALERT, 1)),
            (has("s_client", "-tls1_2"), (OPENSSL_KRSA_OK, 0)),
            (has("s_client", "-brief"), (OPENSSL_30_BRIEF_OK, 0)),
            (
                has("s_client"),
                (
                    "CONNECTED(00000003)\n"
                    + pem
                    + "\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n",
                    0,
                ),
            ),
        ]
        runner = local_runner(extra=extra)
        report = _build(_cfg(), runner)
        db = next(r for r in report["endpoints"] if r["category"] == "database")
        self.assertTrue(any("-starttls" in c and "mysql" in c for c in runner.calls))
        self.assertEqual(db["probe"]["negotiated_group"], "X25519")
        self.assertEqual(db["probe"]["hybrid_pq"], "accepted")
        self.assertEqual(db["probe"]["tls1_0"], "accepted")
        self.assertEqual(db["probe"]["tls1_1"], "rejected")
        for expected in (
            "pq_downgrade_by_policy",
            "legacy_tls_accepted",
            "rsa_key_exchange_accepted",
            "cert_expired",
            "classical_public_key",
            "tls_verification_disabled",
        ):
            self.assertIn(expected, rules_of(db))
        self.assertEqual(report["summary"]["endpoints_hybrid_pq_confirmed"], 2)

    def test_old_client_cannot_test_pq(self):
        extra = [
            (has("s_client", "-brief"), (OPENSSL_30_BRIEF_OK, 0)),
            (has("s_client"), (OPENSSL_PROTOCOL_ALERT, 1)),
        ]
        runner = local_runner(
            openssl_version="OpenSSL 3.0.13 30 Jan 2024", kem=False, extra=extra
        )
        report = _build(_cfg(), runner)
        self.assertFalse(any("-groups" in c for c in runner.calls))
        for rec in report["endpoints"]:
            self.assertEqual(rec["probe"]["hybrid_pq"], "client_cannot_test_pq")
            self.assertIn("pq_untestable_client", rules_of(rec))

    def test_endpoint_refuses_pq(self):
        extra = [
            (has("s_client", "-groups"), (OPENSSL_HANDSHAKE_FAILURE, 1)),
            (has("s_client", "-brief"), (OPENSSL_TLS12_ECDHE, 0)),
            (has("s_client"), ("", 1)),
        ]
        report = _build(_cfg(), local_runner(extra=extra), allowlist="redis.corp")
        redis = next(r for r in report["endpoints"] if r["host"] == "redis.corp")
        self.assertIn("endpoint_no_hybrid_pq", rules_of(redis))
        self.assertEqual(report["summary"]["endpoints_hybrid_pq_refused"], 1)

    def test_missing_openssl_and_timeouts_tolerated(self):
        for exc, label in (
            (FileNotFoundError("openssl"), "missing"),
            (subprocess.TimeoutExpired("openssl", 10), "timeout"),
        ):
            runner = FakeRunner([(lambda c: True, (exc, None))])
            report = _build(_cfg(), runner)
            self.assertTrue(
                all(r["probe"]["error"] == label for r in report["endpoints"])
            )
            self.assertTrue(
                all(r["mode"] == "probe_error" for r in report["endpoints"])
            )
            self.assertEqual(report["probes"]["probed"], 0)
            self.assertEqual(report["probes"]["failed"], 2)

    def test_timeout_skips_remaining_handshakes(self):
        runner = FakeRunner(
            [
                (has("s_client", "-brief", "-tls1"), (OPENSSL_30_BRIEF_OK, 0)),
                (
                    has("s_client", "-brief", "-groups"),
                    (subprocess.TimeoutExpired("openssl", 10), None),
                ),
                (has("s_client", "-brief"), (OPENSSL_30_BRIEF_OK, 0)),
            ]
            + local_runner().routes
        )
        result, _ = M._crypto_probe_tls(
            "redis.corp", 6380, "tls", {"openssl_cli_supports_mlkem": True}, runner
        )
        self.assertEqual(result["hybrid_pq"], "timeout")
        for label in ("tls1_0", "tls1_1", "rsa_kex_tls1_2"):
            self.assertEqual(result[label], "not_run")
        self.assertFalse(any("-tls1" in c for c in runner.calls))

    def test_no_sni_for_ip_literals(self):
        for host, sni in (
            ("10.1.2.3", False),
            ("2001:db8::abcd", False),
            ("db.corp", True),
        ):
            with self.subTest(host=host):
                runner = FakeRunner([(has("s_client"), (OPENSSL_PROTOCOL_ALERT, 1))])
                M._crypto_probe_tls(host, 443, "tls", {}, runner)
                self.assertEqual("-servername" in runner.calls[0], sni)

    def test_probe_timeout_is_passed(self):
        seen = []

        class Recorder(FakeRunner):
            def __call__(self, cmd, **kwargs):
                if "s_client" in cmd:
                    seen.append(kwargs.get("timeout"))
                return super().__call__(cmd, **kwargs)

        runner = Recorder(
            [(has("s_client"), (OPENSSL_30_BRIEF_OK, 0))] + local_runner().routes
        )
        _build(_cfg(), runner, allowlist="redis.corp")
        self.assertTrue(seen)
        self.assertEqual(set(seen), {M.CRYPTO_PROBE_TIMEOUT})


class SshProbeTests(unittest.TestCase):
    def _probe(self, banner, keys):
        keyscan = f"# gitlab.corp:22 {banner}\n" + "".join(
            f"gitlab.corp {t} {b}\n" for t, b in keys
        )
        runner = local_runner(extra=[(has("ssh-keyscan"), (keyscan, 0))])
        models = {
            "GitRepository": [
                types.SimpleNamespace(
                    name="r", remote_url="ssh://git@gitlab.corp/x.git"
                )
            ]
        }
        report = _build(
            types.SimpleNamespace(), runner, allowlist="gitlab.corp", models=models
        )
        return report["endpoints"][0], runner

    @requires_cryptography
    def test_weak_rsa_host_key(self):
        rec, runner = self._probe(
            "SSH-2.0-OpenSSH_8.7", [("ssh-rsa", _ssh_rsa_pub(1024))]
        )
        self.assertEqual(rec["ssh"]["host_keys"][0], {"type": "ssh-rsa", "bits": 1024})
        self.assertTrue(rec["ssh"]["server_pq_kex"].startswith("unlikely"))
        self.assertIn("heuristic", rec["ssh"]["server_pq_kex_basis"])
        self.assertIn("mlkem768x25519-sha256", rec["ssh"]["local_client_pq_kex"])
        self.assertIn("ssh_host_key_weak", rules_of(rec))
        self.assertIn("classical_public_key", rules_of(rec))
        keyscan_call = next(c for c in runner.calls if c[0] == "ssh-keyscan")
        self.assertEqual(
            keyscan_call, ["ssh-keyscan", "-T", "5", "-p", "22", "--", "gitlab.corp"]
        )

    def test_banner_heuristic(self):
        ed = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        for banner, prefix in (
            ("SSH-2.0-OpenSSH_10.0", "likely: mlkem768x25519"),
            ("SSH-2.0-OpenSSH_9.9", "possible: mlkem768x25519"),
            ("SSH-2.0-OpenSSH_9.6p1", "likely: sntrup761x25519"),
            ("SSH-2.0-OpenSSH_8.7", "unlikely"),
            ("SSH-2.0-babeld-1234", "unknown"),
        ):
            rec, _ = self._probe(banner, [("ssh-ed25519", ed)])
            self.assertTrue(
                rec["ssh"]["server_pq_kex"].startswith(prefix), (banner, rec["ssh"])
            )
            self.assertNotIn("ssh_host_key_weak", rules_of(rec))


class RuleTableTests(unittest.TestCase):
    def test_every_rule_has_predicate(self):
        self.assertEqual(set(M.CRYPTO_FLAG_RULES), set(M._CRYPTO_RULE_PREDICATES))

    def test_ssh_key_without_bit_size_has_no_suffix(self):
        rec = {
            "ssh": {"host_keys": [{"type": "sk-ssh-ed25519@openssh.com", "bits": None}]}
        }
        self.assertEqual(
            M._rule_classical_public_key(rec, {}, {}),
            "SSH host key: sk-ssh-ed25519@openssh.com",
        )


class JobWrapperTests(unittest.TestCase):
    def test_wrapper_passes_probe_inputs(self):
        from unittest import mock

        job = M.UpgradeReadinessAssessment()
        job._emit_log = lambda *a: None
        job._include_full_urls = False
        cfg = types.SimpleNamespace(CELERY_BROKER_URL="rediss://redis.corp:6380/0")
        runner = local_runner(extra=[(has("s_client"), (OPENSSL_30_BRIEF_OK, 0))])
        with mock.patch.object(M, "settings", cfg), mock.patch.object(
            M, "_safe_get_model", lambda a, b: None
        ), mock.patch("subprocess.run", runner):
            off = job._get_crypto_posture()
            on = job._get_crypto_posture(True, "redis.corp")
        self.assertEqual(off["endpoints"][0]["mode"], "discovery_only")
        self.assertEqual(on["endpoints"][0]["mode"], "probed")


if __name__ == "__main__":
    unittest.main()
