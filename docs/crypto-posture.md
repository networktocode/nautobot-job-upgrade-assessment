# Crypto Posture Inventory (Section T)

**Scope:** Read-only addition to `jobs/nautobot_upgrade_readiness.py`. It adds one
top-level key, `crypto_posture`, to the Job output and changes nothing in the
existing sections.

---

## Motivation

Customers planning a Nautobot upgrade, for example 2.4 → 3.2 on RHEL 9 VMs, are
being asked by their security teams for an **RSA/ECC inventory**: which
connections depend on classical public-key cryptography, which could negotiate
hybrid post-quantum (PQ) key exchange, and which still run without TLS at all.

A Nautobot installation makes a lot of outbound TLS/SSH connections:
database, Redis/Sentinel, LDAP, SAML, a secrets backend (e.g. HashiCorp Vault
via `nautobot_secrets_providers`), Git, webhooks, `ExternalIntegration`s, SMTP
and syslog. Almost all of them are defined in `nautobot_config.py` or in the
database. The upgrade assessment already reads both, which makes it the
cheapest place to produce that inventory. It also fits the upgrade window, when
these settings are being touched anyway.

## Design at a glance

| Layer | Network? | What it does |
|-------|----------|--------------|
| 1. Discovery | no | Reads settings and models and builds one record per endpoint (scheme, host, port, transport, verify flag, sources, configured certificates) |
| 2. Local posture | no | Records OpenSSL (Python-linked *and* CLI), Python, OpenSSH, `update-crypto-policies --show`, FIPS mode and OS release for **this worker only** |

> Opt-in active handshake probes are added on top of this in a separate change.

The code follows the existing file's conventions:

- It stays in the **single self-contained Job file**, so README deploy options B
  and C still copy one file. All new module-level helpers use the `_crypto_`
  prefix and sit in their own banner section above the Job class. The Job
  method `_get_crypto_posture()` is "Section T", at the end of the class.
- Every lookup is guarded. A missing setting, a model that doesn't exist on this
  version (`ExternalIntegration` is 2.1+), or a missing binary is reported as
  absent and never raised.
- No new dependencies. It uses the stdlib plus `cryptography`, which Nautobot
  already depends on.
- Same Python floor as the rest of the file (3.8, checked with `vermin`).
- URLs go through the shared `_redact_url` helper and honour the Job's
  `include_full_urls` input, like every other section. Raw URLs only exist in
  memory, in a private field that is removed before the record leaves the
  module.

## What is discovered (configuration only)

| Source | Notes |
|--------|-------|
| `settings.DATABASES` | Engine, host, port. PostgreSQL `OPTIONS.sslmode` and MySQL `OPTIONS.ssl_mode` / `OPTIONS.ssl{}` map to `starttls` / `tls_opportunistic` / `plaintext` / `local_socket` plus a verify flag. Only option *names* are reported |
| `settings.CACHES`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`, `CACHEOPS_REDIS` (1.x) | Distinguishes `redis://` from `rediss://`, Kombu `sentinel://a;sentinel://b` lists, django-redis `OPTIONS.SENTINELS` / `SENTINEL_KWARGS.ssl`, `CONNECTION_POOL_KWARGS.ssl_cert_reqs`, `CELERY_BROKER_USE_SSL` |
| `AUTH_LDAP_SERVER_URI`, `AUTH_LDAP_START_TLS` | `ldap://` vs `ldaps://`, StartTLS, multiple URIs, `OPT_X_TLS_REQUIRE_CERT = NEVER` |
| `SOCIAL_AUTH_SAML_ENABLED_IDPS` | IdP SSO URL plus the **configured `x509cert`** (and `x509cert_multi`), parsed for key type and size, signature hash and expiry |
| `SOCIAL_AUTH_SAML_SP_PUBLIC_CERT`, `SOCIAL_AUTH_SAML_SECURITY_CONFIG` | SP certificate facts, plus SHA-1 `signatureAlgorithm` / `digestAlgorithm` |
| `PLUGINS_CONFIG` (all apps) | Every `scheme://` value is picked up, including Vault `url` and SSoT targets. Values that aren't URLs (tokens, passwords) are never read. A sibling `verify*: False` key marks verification disabled. `VAULT_ADDR` from the environment is used as the hvac fallback |
| `EMAIL_HOST` / `EMAIL_USE_TLS` / `EMAIL_USE_SSL` | SMTP, StartTLS, SMTPS |
| `LOGGING.handlers` | Remote `SysLogHandler` (no TLS) and URL-bearing handlers. Local `/dev/log` is recorded with a note that rsyslog forwarding happens outside Nautobot |
| `GitRepository.remote_url` | `https` vs `ssh` (including the scp-style `git@host:org/repo`) |
| `ExternalIntegration.remote_url` (2.1+) | Includes `verify_ssl` |
| `Webhook.payload_url` | Includes `ssl_verification` |

Records that share host, port, transport, `probe_kind` and category are merged,
so a Redis used by both `CACHES` and the Celery broker shows up once with two
`sources`. When merging, the weakest `tls_verify` wins.

## Local posture (this worker only)

`ssl.OPENSSL_VERSION` (the OpenSSL Nautobot's own Python clients use),
`openssl version` and `openssl list -kem-algorithms` (**these two can differ**),
`update-crypto-policies --show`, `/proc/sys/crypto/fips_enabled`,
`/etc/os-release`, `ssh -V`, `ssh -Q kex` (local PQ KEX support), and whether
`ssl.SSLSocket.group()` exists (Python 3.15+). Every command runs through
`subprocess.run` with an argv list (no shell), a 5 s timeout and `LC_ALL=C`. A
missing tool is recorded as unavailable. None of these commands touch the
network.

## Flag rules

Rules live in the `CRYPTO_FLAG_RULES` dict near the top of the section. Each
rule has `enabled`, `severity`, `scope` and `params`, so customers can tune a rule
by editing this one dict in the Job file rather than the predicate logic. Each rule maps to a small predicate in
`_CRYPTO_RULE_PREDICATES`.

| Rule | Default severity | Fires when |
|------|------------------|------------|
| `plaintext_transport` | high | `redis://`, `ldap://` without StartTLS, DB without TLS options, `http://`, plain SMTP or remote syslog. Loopback is ignored by default (`ignore_loopback`) |
| `tls_opportunistic` | medium | `sslmode=prefer`/`allow`/unset, `ssl_mode=PREFERRED`. Loopback is ignored by default |
| `tls_verification_disabled` | medium | `ssl_verification`/`verify_ssl`/`verify*` False, `sslmode=require`, `ssl_mode=REQUIRED`, `ssl_cert_reqs=none`, LDAP `TLS_REQUIRE_CERT` never/allow. Loopback is ignored by default |
| `cert_rsa_key_too_small` | **critical** | configured cert (e.g. SAML IdP) with RSA < `min_rsa_bits` (2048) |
| `cert_sha1_signature` | high | cert signed with SHA-1 or MD5 |
| `cert_expired` / `cert_expiring_soon` | critical / medium | `days_remaining` < 0 / < `days` (30) |
| `classical_public_key` | info | **RSA/ECC inventory line**: cert uses RSA, ECDSA, EdDSA or DSA |
| `saml_sha1_algorithm` | high | SAML security config requests SHA-1 |
| `local_openssl_lacks_pq` | medium | Python's linked OpenSSL < `min_version` (3.5), so Nautobot's own clients can't negotiate ML-KEM |
| `local_policy_lacks_pq_subpolicy` | medium | RHEL-family host with 9.7 ≤ version < 10.1 and no `PQ` subpolicy. RHEL 9.7 added the opt-in subpolicy (`update-crypto-policies --set DEFAULT:PQ`, also `FIPS:PQ` etc.); from RHEL 10.1 `DEFAULT` prefers hybrid ML-KEM on its own. `TEST-PQ` is accepted as a tolerated alias only (`params.tolerated_aliases`) |
| `local_cannot_observe_live_groups` | info | no `ssl.SSLSocket.group()` (Python < 3.15) |

The `rules` block (without descriptions) is echoed in the output, so a report
records the thresholds it was produced with.

## Output schema

`results["crypto_posture"]`:

```jsonc
{
  "schema_version": 1,
  "url_detail": "host_only",              // mirrors the report's top-level url_detail
  "summary": {
    "endpoint_count": 9,
    "endpoints_by_mode": {"discovery_only": 9},
    "flags_by_severity": {"critical": 0, "high": 2, "medium": 3, "info": 3}
  },
  "local_posture": {
    "scope_note": "Reflects ONLY the Nautobot worker that executed this Job.",
    "python_version": "3.12.9",
    "python_ssl_openssl_version": "OpenSSL 3.5.1 ...",
    "openssl_cli_version": "OpenSSL 3.5.1 ...",
    "openssl_cli_supports_mlkem": true,
    "crypto_policy": "DEFAULT",
    "fips_enabled": false,
    "os_release": {"id": "rhel", "version_id": "9.8", "...": "..."},
    "ssh_client_version": "OpenSSH_9.9p1 ...",
    "ssh_client_pq_kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"],
    "python_ssl_socket_group_api": false
  },
  "local_flags": [{"rule": "local_policy_lacks_pq_subpolicy", "severity": "medium", "message": "..."}],
  "endpoints": [
    {
      "sources": ["settings.DATABASES.default"],
      "category": "database",            // database|redis|redis_sentinel|ldap|saml_idp|saml_sp|
                                          // secrets_provider|app_integration|smtp|syslog|logging|
                                          // git|external_integration|webhook
      "scheme": "mysql", "host": "mysql-vip.example", "port": 3306,
      "url": "mysql://mysql-vip.example:3306",   // via _redact_url; never contains userinfo
      "other_urls": ["..."],             // only in full mode, when merged records had different paths
      "transport": "starttls",           // tls|starttls|tls_opportunistic|plaintext|local_socket|ssh|unknown|not_applicable
      "tls_verify": true,                // true|false|null (unknown)
      "probe_kind": "starttls:mysql",    // how the endpoint would be exercised: tls|starttls:<proto>|ssh|null
      "mode": "discovery_only",
      "configured_certificate": null,    // SAML x509cert facts: key_type, key_size, signature_hash, not_after, days_remaining, ...
      "notes": [],
      "flags": [{"rule": "tls_verification_disabled", "severity": "medium", "message": "..."}]
    }
  ],
  "rules": {"plaintext_transport": {"enabled": true, "severity": "high", "scope": "endpoint", "params": {}}},
  "limitations": ["..."]
}
```

The Job log also gets a one-line summary and one `warning` line per
critical/high endpoint flag and per medium-or-higher local flag. Logged URLs are
the already-redacted ones.

## What this section cannot see

The report includes these limitations verbatim, so "not flagged" is never read
as "verified":

- **What endpoints actually negotiate.** Discovery reads configuration only.
- **Inbound client TLS.** Browser and API traffic usually terminates at the
  F5/NGINX in front of Nautobot. Assess that listener separately.
- **Groups negotiated on live traffic.** These can't be observed in-process on
  Python < 3.15.
- **Server-side posture** of Redis, MySQL/PostgreSQL, Vault and LDAP.
- **Other VMs.** Local posture covers one worker only. Web nodes, other Celery
  workers and the scheduler may differ.
- **Host-level plumbing.** rsyslog → Splunk forwarding, OS repositories and
  proxies.

## Change-control notes

- **No network connections.** The only subprocesses are local version/policy
  queries.
- **No secret values are emitted.** Only URL-shaped values are reported, and
  they are rendered through `_redact_url`, which always strips userinfo.
- **Still read-only.** The Job remains `read_only = True` and
  `has_sensitive_variables = False`.

## Relationship to NSA's December 2026 PQC advisory

On 2 December 2026 NSA published **"Immediate Actions to Push Toward
Post-Quantum" (PP-26-4956)**. It is addressed to owners, operators and vendors
of **National Security Systems (NSS)**. It urges them to accelerate the move to
post-quantum cryptography now: inventory cryptographic dependencies, require
CNSA 2.0 algorithms in acquisitions, and build transition plans. It does **not**
report a demonstrated public break of RSA or ECC.

Most Nautobot customers (banks, for example) are not NSS operators, so the
advisory does not bind them. Its actions are still a reasonable model to
follow, and they are what customers' security teams are now asking about. This
section supports the first action directly:

| Advisory theme | How this section helps |
|----------------|------------------------|
| Inventory cryptographic dependencies | Discovery plus the `classical_public_key` rule give a per-endpoint RSA/ECC list with config sources, ready for a CBOM or the customer's PQC register |
| Transition planning | Local posture and the `local_openssl_lacks_pq` / `local_policy_lacks_pq_subpolicy` flags show what has to change on the hosts themselves (OpenSSL ≥ 3.5, RHEL `:PQ` subpolicy). That can go into the upgrade plan alongside the Nautobot upgrade |
| Retire weak crypto first | `plaintext_transport`, `tls_opportunistic`, `tls_verification_disabled`, `cert_rsa_key_too_small`, `cert_sha1_signature` and `saml_sha1_algorithm` are prerequisites: a connection with no TLS cannot be made post-quantum |
| CNSA 2.0 in acquisitions | Out of scope for a Job. The inventory does give procurement a list of the components (DB, Redis, Vault, IdP, Git) whose vendors need to answer CNSA 2.0 / ML-KEM questions |

## Testing

`tests/test_crypto_posture.py` uses stdlib `unittest`. It needs only
`cryptography` and no Nautobot, Django or network: `tests/job_loader.py` stubs
the framework, and every subprocess call goes through a fake runner.

```bash
python -m unittest discover -s tests -v
```

## Open questions for maintainers

1. **Companion server.** Is the companion report app happy to receive a new
   top-level key, or should `crypto_posture` be gated behind its own input until
   the server renders it?
2. **Files.** Should the section also emit `crypto_posture.json` / `.csv` with
   `Job.create_file()` (2.1+)? The repo doesn't produce files today.
3. **Default.** Discovery and local posture run on every execution. They are
   cheap and make no network connections. Would you prefer an explicit toggle?
