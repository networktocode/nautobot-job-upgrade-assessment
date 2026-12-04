"""Tests for crypto-posture discovery, local posture and flag rules.

    python -m unittest discover -s tests -v

No Nautobot, Django, network or real subprocess calls: every command goes
through ``crypto_fixtures.FakeRunner``.
"""

import json
import types
import unittest
from unittest import mock

from crypto_fixtures import (
    NOW,
    WEAK_SHA1_RSA1024_DER_B64,
    FakeRunner,
    get_model_factory,
    local_runner,
    make_cert,
    read_file_factory,
    requires_cryptography,
    rules_of,
)
from job_loader import load_job_module

M = load_job_module()


def _build(cfg, models=None, include_full_urls=False, runner=None, read_file=None):
    return M._crypto_build_posture(
        cfg,
        get_model_factory(models or {}),
        include_full_urls=include_full_urls,
        runner=runner or local_runner(),
        environ={},
        now=NOW,
        read_file=read_file or read_file_factory(),
    )


class UrlHandlingTests(unittest.TestCase):
    def test_scp_style_git_remote_is_ssh(self):
        self.assertEqual(
            M._crypto_parse_url("git@github.com:org/repo.git"),
            ("ssh", "github.com", 22),
        )

    def test_default_ports(self):
        self.assertEqual(
            M._crypto_parse_url("ldaps://dc1.corp"), ("ldaps", "dc1.corp", 636)
        )

    def test_endpoint_urls_host_only_by_default(self):
        models = {
            "Webhook": [
                types.SimpleNamespace(
                    name="w1",
                    payload_url="https://bot:S3cr3t@hooks.example.com:8443/services/T0/B0/XYZ?token=abc",
                ),
                types.SimpleNamespace(
                    name="w2", payload_url="https://hooks.example.com:8443/other"
                ),
            ]
        }
        report = _build(types.SimpleNamespace(), models)
        self.assertEqual(report["url_detail"], "host_only")
        (rec,) = report["endpoints"]
        self.assertEqual(rec["url"], "https://hooks.example.com:8443")
        self.assertNotIn("other_urls", rec)
        self.assertEqual(rec["sources"], ["Webhook:w1", "Webhook:w2"])
        blob = json.dumps(report)
        for secret in ("S3cr3t", "bot:", "XYZ", "token=abc", "_raw_urls"):
            self.assertNotIn(secret, blob)

    def test_endpoint_urls_full_mode_keeps_paths_not_userinfo(self):
        models = {
            "Webhook": [
                types.SimpleNamespace(
                    name="w1", payload_url="https://bot:S3cr3t@hooks.example.com/a?x=1"
                ),
                types.SimpleNamespace(
                    name="w2", payload_url="https://hooks.example.com/b"
                ),
            ]
        }
        report = _build(types.SimpleNamespace(), models, include_full_urls=True)
        self.assertEqual(report["url_detail"], "full")
        (rec,) = report["endpoints"]
        self.assertEqual(rec["url"], "https://hooks.example.com/a?x=1")
        self.assertEqual(rec["other_urls"], ["https://hooks.example.com/b"])
        self.assertNotIn("S3cr3t", json.dumps(report))

    def test_settings_urls_redacted_in_both_modes(self):
        cfg = types.SimpleNamespace(
            CELERY_BROKER_URL="rediss://:redispw@redis.corp:6380/0",
            PLUGINS_CONFIG={
                "nautobot_secrets_providers": {
                    "hashicorp_vault": {
                        "url": "https://vault.corp:8200/v1?role=x",
                        "token": "hvs.SECRET",
                    }
                }
            },
        )
        for full in (False, True):
            blob = json.dumps(_build(cfg, include_full_urls=full))
            self.assertNotIn("redispw", blob)
            self.assertNotIn("hvs.SECRET", blob)
        self.assertIn(
            "https://vault.corp:8200/v1?role=x",
            json.dumps(_build(cfg, include_full_urls=True)),
        )
        self.assertNotIn("role=x", json.dumps(_build(cfg)))


class DiscoveryTests(unittest.TestCase):
    def test_missing_settings_do_not_crash(self):
        report = M._crypto_build_posture(
            types.SimpleNamespace(),
            get_model_factory({}),
            runner=FakeRunner([]),
            environ={},
            now=NOW,
            read_file=lambda p: None,
        )
        self.assertEqual(report["endpoints"], [])
        self.assertIn("limitations", report)

    def test_databases(self):
        cfg = types.SimpleNamespace(
            DATABASES={
                "default": {
                    "ENGINE": "django.db.backends.mysql",
                    "HOST": "mysql-vip.corp",
                    "PORT": "3306",
                    "PASSWORD": "dbpw",
                    "OPTIONS": {"ssl_mode": "VERIFY_IDENTITY", "ssl": {"ca": "/x"}},
                },
                "plain": {"ENGINE": "django.db.backends.mysql", "HOST": "mysql2.corp"},
                "pref": {
                    "ENGINE": "django.db.backends.postgresql",
                    "HOST": "pg.corp",
                    "OPTIONS": {"sslmode": "prefer"},
                },
                "req": {
                    "ENGINE": "django.db.backends.postgresql",
                    "HOST": "pg2.corp",
                    "OPTIONS": {"sslmode": "require"},
                },
                "sock": {"ENGINE": "django.db.backends.postgresql", "HOST": ""},
            }
        )
        recs = {
            r["sources"][0].split(".")[-1]: r for r in M._crypto_discover_databases(cfg)
        }
        self.assertEqual(recs["default"]["transport"], "starttls")
        self.assertTrue(recs["default"]["tls_verify"])
        self.assertEqual(recs["default"]["probe_kind"], "starttls:mysql")
        self.assertEqual(recs["plain"]["transport"], "plaintext")
        self.assertEqual(recs["pref"]["transport"], "tls_opportunistic")
        self.assertIs(recs["req"]["tls_verify"], False)
        self.assertEqual(recs["sock"]["transport"], "local_socket")
        self.assertNotIn("dbpw", json.dumps(list(recs.values())))
        flags = {
            r["sources"][0]: rules_of({"flags": M._crypto_evaluate(r, "endpoint", {})})
            for r in recs.values()
        }
        self.assertIn("plaintext_transport", flags["settings.DATABASES.plain"])
        self.assertIn("tls_opportunistic", flags["settings.DATABASES.pref"])
        self.assertIn("tls_verification_disabled", flags["settings.DATABASES.req"])

    def test_redis_cache_broker_and_sentinel(self):
        cfg = types.SimpleNamespace(
            CACHES={
                "default": {
                    "BACKEND": "django_redis.cache.RedisCache",
                    "LOCATION": "rediss://:redispw@redis.corp:6380/1",
                    "OPTIONS": {"CONNECTION_POOL_KWARGS": {"ssl_cert_reqs": None}},
                }
            },
            CELERY_BROKER_URL="sentinel://:pw@s1.corp:26379;sentinel://:pw@s2.corp:26379",
            CELERY_BROKER_TRANSPORT_OPTIONS={"master_name": "nautobot"},
            CELERY_RESULT_BACKEND="redis://redis.corp:6379/0",
        )
        by_host = {(r["host"], r["port"]): r for r in M._crypto_discover_redis(cfg)}
        self.assertEqual(by_host[("redis.corp", 6380)]["transport"], "tls")
        self.assertIs(by_host[("redis.corp", 6380)]["tls_verify"], False)
        self.assertEqual(by_host[("redis.corp", 6379)]["transport"], "plaintext")
        self.assertEqual(by_host[("s1.corp", 26379)]["category"], "redis_sentinel")
        self.assertEqual(by_host[("s2.corp", 26379)]["transport"], "plaintext")

    def test_django_redis_sentinel_location_is_not_an_endpoint(self):
        cfg = types.SimpleNamespace(
            CACHES={
                "default": {
                    "BACKEND": "django_redis.cache.RedisCache",
                    "LOCATION": "redis://mymaster/0",
                    "OPTIONS": {
                        "CLIENT_CLASS": "django_redis.client.SentinelClient",
                        "SENTINELS": [("s1.corp", 26379)],
                    },
                }
            }
        )
        hosts = {r["host"] for r in M._crypto_discover_redis(cfg)}
        self.assertEqual(hosts, {"s1.corp"})

    def test_cacheops_string_dict_and_bad_port(self):
        for cacheops, expected in (
            ("rediss://cache.corp:6380/0", ("cache.corp", 6380, "tls")),
            ({"host": "cache.corp", "ssl": True}, ("cache.corp", 6379, "tls")),
            ({"host": "cache.corp", "port": "x"}, ("cache.corp", None, "plaintext")),
        ):
            with self.subTest(cacheops=cacheops):
                cfg = types.SimpleNamespace(CACHEOPS_REDIS=cacheops)
                (rec,) = M._crypto_discover_redis(cfg)
                self.assertEqual((rec["host"], rec["port"], rec["transport"]), expected)

    def test_redis_url_list_merge(self):
        cfg = types.SimpleNamespace(
            CACHES={
                "default": {
                    "BACKEND": "django_redis.cache.RedisCache",
                    "LOCATION": "redis://r.corp:6379/1",
                }
            },
            CELERY_BROKER_URL="redis://r.corp:6379/0",
            CELERY_RESULT_BACKEND="django-db",
        )
        merged = M._crypto_merge_endpoints(M._crypto_discover_redis(cfg))
        self.assertEqual(len(merged), 1)
        self.assertEqual(
            merged[0]["sources"],
            ["settings.CACHES.default.LOCATION", "settings.CELERY_BROKER_URL"],
        )

    def test_ldap(self):
        cfg = types.SimpleNamespace(
            AUTH_LDAP_SERVER_URI="ldap://dc1.corp ldaps://dc2.corp",
            AUTH_LDAP_START_TLS=True,
        )
        recs = M._crypto_discover_ldap(cfg)
        self.assertEqual([r["transport"] for r in recs], ["starttls", "tls"])
        cfg = types.SimpleNamespace(AUTH_LDAP_SERVER_URI="ldap://dc1.corp")
        self.assertEqual(M._crypto_discover_ldap(cfg)[0]["transport"], "plaintext")

    def test_ldap_require_cert_never_and_allow_disable_verify(self):
        for value, verify in ((0, False), (3, False), (2, True), (4, True)):
            with self.subTest(value=value):
                cfg = types.SimpleNamespace(
                    AUTH_LDAP_SERVER_URI="ldaps://dc1.corp",
                    AUTH_LDAP_GLOBAL_OPTIONS={0x6006: value},
                )
                self.assertIs(M._crypto_discover_ldap(cfg)[0]["tls_verify"], verify)

    @requires_cryptography
    def test_saml_idp_cert_flags(self):
        _, ok_der = make_cert(key_size=3072, days_valid=10)
        wrapped = "\n".join(ok_der[i : i + 64] for i in range(0, len(ok_der), 64))
        cfg = types.SimpleNamespace(
            SOCIAL_AUTH_SAML_ENABLED_IDPS={
                "ping": {
                    "entity_id": "x",
                    "url": "https://sso.corp/idp/SSO.saml2",
                    "x509cert": WEAK_SHA1_RSA1024_DER_B64,
                },
                "ping2": {"url": "https://sso2.corp/", "x509cert": wrapped},
            },
            SOCIAL_AUTH_SAML_SECURITY_CONFIG={
                "signatureAlgorithm": "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
            },
        )
        recs = M._crypto_discover_saml(cfg, now=NOW)
        self.assertEqual(recs[0]["configured_certificate"]["key_size"], 1024)
        flags0 = {
            f["rule"]: f["severity"]
            for f in M._crypto_evaluate(recs[0], "endpoint", {})
        }
        self.assertEqual(flags0["cert_rsa_key_too_small"], "critical")
        self.assertEqual(flags0["cert_sha1_signature"], "high")
        self.assertIn("classical_public_key", flags0)
        flags1 = {f["rule"] for f in M._crypto_evaluate(recs[1], "endpoint", {})}
        self.assertIn("cert_expiring_soon", flags1)
        self.assertNotIn("cert_rsa_key_too_small", flags1)
        flags2 = {f["rule"] for f in M._crypto_evaluate(recs[2], "endpoint", {})}
        self.assertIn("saml_sha1_algorithm", flags2)

    def test_plugins_config_vault(self):
        cfg = types.SimpleNamespace(
            PLUGINS_CONFIG={
                "nautobot_secrets_providers": {
                    "hashicorp_vault": {
                        "url": "https://vault.corp:8200",
                        "token": "hvs.SECRET",
                        "verify": False,
                    }
                },
                "nautobot_ssot": {
                    "servicenow_instance": "dev123",
                    "infoblox_url": "http://ib.corp",
                },
            }
        )
        recs = M._crypto_discover_plugins(cfg, environ={})
        vault = next(r for r in recs if r["category"] == "secrets_provider")
        self.assertEqual(
            (vault["host"], vault["port"], vault["tls_verify"]),
            ("vault.corp", 8200, False),
        )
        ib = next(r for r in recs if r["host"] == "ib.corp")
        self.assertEqual(ib["transport"], "plaintext")

    def test_models(self):
        get_model = get_model_factory(
            {
                "GitRepository": [
                    types.SimpleNamespace(
                        name="cfg", remote_url="git@gitlab.corp:net/cfg.git"
                    ),
                    types.SimpleNamespace(
                        name="jobs",
                        remote_url="https://oauth2:TOKEN@gitlab.corp/net/jobs.git",
                    ),
                ],
                "Webhook": [
                    types.SimpleNamespace(
                        name="w",
                        payload_url="https://hook.corp/x",
                        ssl_verification=False,
                    )
                ],
                # ExternalIntegration deliberately absent (pre-2.1 behaviour).
            }
        )
        recs = M._crypto_discover_models(get_model)
        self.assertEqual([r["transport"] for r in recs], ["ssh", "tls", "tls"])
        flags = {f["rule"] for f in M._crypto_evaluate(recs[2], "endpoint", {})}
        self.assertIn("tls_verification_disabled", flags)

    def test_logging_syslog(self):
        cfg = types.SimpleNamespace(
            LOGGING={
                "handlers": {
                    "remote": {
                        "class": "logging.handlers.SysLogHandler",
                        "address": ["splunk-hf.corp", 514],
                    },
                    "local": {
                        "class": "logging.handlers.SysLogHandler",
                        "address": "/dev/log",
                    },
                }
            }
        )
        recs = M._crypto_finalize_urls(M._crypto_discover_email_and_logging(cfg))
        self.assertEqual([r["transport"] for r in recs], ["plaintext", "local_socket"])
        self.assertEqual(recs[0]["url"], "syslog://splunk-hf.corp:514")
        self.assertIsNone(recs[1]["url"])

    def test_discovery_runs_no_network_commands(self):
        runner = local_runner()
        _build(
            types.SimpleNamespace(CELERY_BROKER_URL="rediss://redis.corp:6380/0"),
            {
                "GitRepository": [
                    types.SimpleNamespace(name="r", remote_url="git@g.corp:x.git")
                ]
            },
            runner=runner,
        )
        allowed = {
            ("openssl", "version"),
            ("openssl", "list"),
            ("update-crypto-policies", "--show"),
            ("ssh", "-V"),
            ("ssh", "-Q"),
        }
        for call in runner.calls:
            self.assertIn(tuple(call[:2]), allowed, call)


class LocalPostureTests(unittest.TestCase):
    def test_rhel98_default_policy_flagged(self):
        local = M._crypto_local_posture(
            runner=local_runner(policy="DEFAULT"), read_file=read_file_factory()
        )
        self.assertEqual(local["crypto_policy"], "DEFAULT")
        self.assertFalse(local["fips_enabled"])
        self.assertTrue(local["openssl_cli_supports_mlkem"])
        self.assertIn("mlkem768x25519-sha256", local["ssh_client_pq_kex"])
        flags = {
            f["rule"]: f["message"] for f in M._crypto_evaluate(local, "local", local)
        }
        self.assertIn("local_policy_lacks_pq_subpolicy", flags)
        self.assertIn("DEFAULT:PQ", flags["local_policy_lacks_pq_subpolicy"])

    def test_pq_subpolicy_and_tolerated_alias_not_flagged(self):
        for policy in ("DEFAULT:PQ", "FIPS:PQ", "DEFAULT:TEST-PQ"):
            local = M._crypto_local_posture(
                runner=local_runner(policy=policy), read_file=read_file_factory()
            )
            flags = {f["rule"] for f in M._crypto_evaluate(local, "local", local)}
            self.assertNotIn("local_policy_lacks_pq_subpolicy", flags, policy)

    def test_rhel_window(self):
        for version, flagged in (
            ("9.6", False),
            ("9.7", True),
            ("10.0", True),
            ("10.1", False),
        ):
            local = M._crypto_local_posture(
                runner=local_runner(policy="DEFAULT"),
                read_file=read_file_factory(
                    os_release=f'ID="rhel"\nVERSION_ID="{version}"'
                ),
            )
            flags = {f["rule"] for f in M._crypto_evaluate(local, "local", local)}
            self.assertEqual(
                "local_policy_lacks_pq_subpolicy" in flags, flagged, version
            )

    def test_non_rhel_not_flagged_and_old_openssl(self):
        local = {
            "os_release": {"id": "ubuntu", "version_id": "24.04"},
            "crypto_policy": None,
            "python_ssl_openssl_version_info": [3, 0, 13],
            "python_ssl_openssl_version": "OpenSSL 3.0.13",
            "python_ssl_socket_group_api": False,
            "python_version": "3.12.3",
        }
        flags = {f["rule"] for f in M._crypto_evaluate(local, "local", local)}
        self.assertNotIn("local_policy_lacks_pq_subpolicy", flags)
        self.assertIn("local_openssl_lacks_pq", flags)
        self.assertIn("local_cannot_observe_live_groups", flags)

    def test_missing_tools_tolerated(self):
        import subprocess

        for exc in (FileNotFoundError("x"), subprocess.TimeoutExpired("x", 5)):
            runner = FakeRunner([(lambda c: True, (exc, None))])
            local = M._crypto_local_posture(runner=runner, read_file=lambda p: None)
            self.assertIsNone(local["crypto_policy"])
            self.assertFalse(local["openssl_cli_supports_mlkem"])


class RuleTableTests(unittest.TestCase):
    def test_rules_are_tunable(self):
        rec = M._crypto_endpoint("x", "redis", "redis", "redis.corp", 6379, "plaintext")
        rules = {k: dict(v) for k, v in M.CRYPTO_FLAG_RULES.items()}
        rules["plaintext_transport"] = dict(
            rules["plaintext_transport"], severity="critical"
        )
        self.assertEqual(
            M._crypto_evaluate(rec, "endpoint", {}, rules)[0]["severity"], "critical"
        )
        rules["plaintext_transport"]["enabled"] = False
        self.assertEqual(M._crypto_evaluate(rec, "endpoint", {}, rules), [])

    def test_every_rule_has_predicate_and_valid_severity(self):
        self.assertEqual(set(M.CRYPTO_FLAG_RULES), set(M._CRYPTO_RULE_PREDICATES))
        for rule in M.CRYPTO_FLAG_RULES.values():
            self.assertIn(rule["severity"], M.CRYPTO_SEVERITIES)
            self.assertIn(rule["scope"], ("endpoint", "local"))

    def test_loopback_transport_flags_ignored(self):
        for transport, verify in (
            ("plaintext", None),
            ("tls_opportunistic", None),
            ("tls", False),
        ):
            with self.subTest(transport=transport):
                rec = M._crypto_endpoint(
                    "x", "db", "postgresql", "127.0.0.1", 5432, transport
                )
                rec["tls_verify"] = verify
                self.assertEqual(M._crypto_evaluate(rec, "endpoint", {}), [])


class CertFactsTests(unittest.TestCase):
    @requires_cryptography
    def test_ec_cert(self):
        pem, _ = make_cert(ec=True)
        facts = M._crypto_cert_facts(pem, now=NOW)
        self.assertEqual((facts["key_type"], facts["curve"]), ("EC", "secp256r1"))
        self.assertTrue(facts["quantum_vulnerable_key"])

    @requires_cryptography
    def test_expired_cert_flagged(self):
        pem, _ = make_cert(days_valid=-5)
        rec = M._crypto_endpoint("x", "saml_idp", "https", "sso.corp", 443, "tls")
        rec["configured_certificate"] = M._crypto_cert_facts(pem, now=NOW)
        rules = {f["rule"] for f in M._crypto_evaluate(rec, "endpoint", {})}
        self.assertIn("cert_expired", rules)

    def test_garbage_cert(self):
        self.assertIn("error", M._crypto_cert_facts("not-a-cert"))


class JobWrapperTests(unittest.TestCase):
    def test_get_crypto_posture_honours_url_mode_and_logs(self):
        logged = []
        job = M.UpgradeReadinessAssessment()
        job._emit_log = lambda level, msg, *args: logged.append(
            (level, msg % args if args else msg)
        )
        cfg = types.SimpleNamespace(CELERY_BROKER_URL="redis://:pw@redis.corp:6379/0")
        for full, expected in (
            (False, "redis://redis.corp:6379"),
            (True, "redis://redis.corp:6379/0"),
        ):
            job._include_full_urls = full
            with mock.patch.object(M, "settings", cfg), mock.patch.object(
                M, "_safe_get_model", lambda app_label, model_name: None
            ), mock.patch("subprocess.run", FakeRunner([])):
                report = job._get_crypto_posture()
            self.assertEqual(report["endpoints"][0]["url"], expected)
            self.assertNotIn(":pw@", json.dumps(report))
        self.assertTrue(
            any(
                level == "warning" and "plaintext_transport" in msg
                for level, msg in logged
            )
        )
        self.assertFalse(any(":pw@" in msg for _, msg in logged))


if __name__ == "__main__":
    unittest.main()
