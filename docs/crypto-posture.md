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

| Layer | Default | Network? | What it does |
|-------|---------|----------|--------------|
| 1. Discovery | **on** | no | Reads settings and models and builds one record per endpoint (scheme, host, port, transport, verify flag, sources, configured certificates) |
| 2. Local posture | **on** | no | Records OpenSSL (Python-linked *and* CLI), Python, OpenSSH, `update-crypto-policies --show`, FIPS mode and OS release for **this worker only** |
| 3. Active probes | **off** | yes | Short `openssl s_client` / `ssh-keyscan` handshakes against endpoints that were discovered **and** are on the operator's allowlist |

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

## Job inputs

| Input | Type | Default | Meaning |
|-------|------|---------|---------|
| `include_full_urls` | BooleanVar | `False` | Shared with the rest of the report. Off: endpoint URLs are `scheme://host[:port]`. On: full URL. Userinfo is stripped in both modes |
| `crypto_probe_enabled` | BooleanVar | `False` | Run active TLS/SSH handshakes. Leave off unless change control approved outbound probes from the worker |
| `crypto_probe_hosts` | TextVar | `""` | Hostnames to probe (comma/space/newline separated), or `all` for every discovered endpoint. If this is empty while probes are enabled, nothing is probed and a warning is logged |

A host that was not discovered from configuration is **never** probed, even if
it is on the allowlist. Allowlist entries must be bare hostnames or IP
addresses; entries that match no discovered host are logged as a warning.

`all` probes every discovered endpoint, and discovery includes Webhook,
GitRepository and ExternalIntegration URLs. Anyone who can edit those objects
can therefore choose a host:port that a later `all` run will connect to, and
see whether it answered. Prefer an explicit list of hostnames where that
matters.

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

## Active probes (opt-in)

For each eligible TLS endpoint, the system `openssl s_client` runs up to six
short handshakes. Nothing authenticates and no credentials or queries are sent.
StartTLS endpoints see only the protocol's TLS upgrade request (SMTP `EHLO` /
`STARTTLS`, the PostgreSQL `SSLRequest` and so on):

| # | Command shape | Records |
|---|---------------|---------|
| 1 | `-brief [-servername] [-starttls mysql\|postgres\|ldap\|smtp]` | negotiated protocol, cipher, group (`Negotiated TLS1.3 group:` on OpenSSL 3.5+, otherwise `Server Temp Key`), peer signature type, verification result |
| 2 | same, without `-brief` | leaf certificate PEM, parsed with `cryptography` |
| 3 | `-tls1_3 -groups X25519MLKEM768` | hybrid PQ accepted when offered alone. Skipped with `client_cannot_test_pq` if the CLI is older than OpenSSL 3.5 |
| 4–5 | `-tls1` / `-tls1_1` with `@SECLEVEL=0` | legacy protocol accepted? |
| 6 | `-tls1_2 -cipher kRSA:@SECLEVEL=0` | static-RSA key exchange accepted? |

Results are `accepted`, `rejected`, `untested_client` (the client could not
offer it, e.g. because of FIPS or policy) or `unreachable`. Tests 4–6 lower the
**client's** security level so that a refusal reflects the server. Each
handshake has a 10 s timeout (`CRYPTO_PROBE_TIMEOUT`). After a timeout the
endpoint's remaining handshakes are recorded as `not_run` instead of attempted.

For SSH Git remotes, `ssh-keyscan -T 5 -p <port> -- <host>` collects host key types
and sizes (RSA sizes are decoded from the key blob) and the version banner.
Server PQ KEX support is a **heuristic**, inferred from the banner and labelled
as such in `server_pq_kex_basis`:

- **OpenSSH ≥ 10.0:** `mlkem768x25519-sha256` is the upstream default.
- **OpenSSH 9.9:** `mlkem768x25519-sha256` is available but not the default.
  RHEL 9.8 ships 9.9 with it enabled through crypto-policies.
- **OpenSSH 9.0–9.8:** `sntrup761x25519-sha512` is the upstream default.
- **Earlier versions:** unlikely.

Testing it for real would need an authentication attempt, which this Job will
not make.

Safety measures:

- Hosts are checked against a strict DNS/IP regex before they go into an argv
  list. A `remote_url` such as `ssh://-oProxyCommand=…` is refused and marked
  `probe_skipped`. URLs and credentials never appear in argv; only host and
  port do.
- At most `CRYPTO_MAX_PROBED_ENDPOINTS` (50) endpoints are probed per run, and
  all probes share a `CRYPTO_PROBE_BUDGET` (180 s) wall-clock budget so the Job
  stays inside Celery's task time limit. Endpoints not started within the
  budget are `probe_skipped`, and `probes.budget_exhausted` is set.
- Each probe logs one info line (`Crypto probe: starttls:mysql host:3306`), so a
  SOC can match the traffic to the Job run.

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
| `legacy_tls_accepted` | high | probe: TLS 1.0 or 1.1 accepted |
| `rsa_key_exchange_accepted` | high | probe: TLS 1.2 kRSA accepted (no forward secrecy) |
| `cert_rsa_key_too_small` | **critical** | probed **or configured** (e.g. SAML IdP) cert with RSA < `min_rsa_bits` (2048) |
| `cert_sha1_signature` | high | cert signed with SHA-1 or MD5 |
| `cert_expired` / `cert_expiring_soon` | critical / medium | `days_remaining` < 0 / < `days` (30) |
| `classical_public_key` | info | **RSA/ECC inventory line**: cert or SSH host key uses RSA, ECDSA, EdDSA or DSA |
| `saml_sha1_algorithm` | high | SAML security config requests SHA-1 |
| `endpoint_no_hybrid_pq` | medium | probe: endpoint refused `pq_group` (default `X25519MLKEM768`; set `SecP384r1MLKEM1024` for CNSA 2.0 / ML-KEM-1024) |
| `pq_downgrade_by_policy` | medium | probe: endpoint accepts hybrid PQ, but the default handshake negotiated a classical group. The cause is either the server's group preference or this worker's OpenSSL config and crypto policy |
| `pq_untestable_client` | info | local `openssl` CLI is older than 3.5 |
| `ssh_host_key_weak` | high | probe: `ssh-dss`, or `ssh-rsa` < `min_rsa_bits` |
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
    "endpoints_by_mode": {"probed": 6, "probe_skipped": 1, "discovery_only": 2},
    "flags_by_severity": {"critical": 0, "high": 2, "medium": 4, "info": 7},
    "endpoints_hybrid_pq_confirmed": 1,
    "endpoints_hybrid_pq_refused": 4
  },
  "probes": {"enabled": true, "allowlist": "all", "probed": 6, "failed": 0, "truncated": false, "budget_exhausted": false},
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
      "mode": "probed",                  // discovery_only|probed|probe_skipped|probe_error
      "probe": {
        "negotiated_protocol": "TLSv1.3", "negotiated_cipher": "TLS_AES_256_GCM_SHA384",
        "negotiated_group": "X25519", "negotiated_group_is_pq": false,
        "hybrid_pq": "rejected", "hybrid_pq_group_offered": "X25519MLKEM768",
        "tls1_0": "rejected", "tls1_1": "rejected", "rsa_kex_tls1_2": "rejected",
        "default_handshake": {"...": "..."}
      },
      "certificate": {                   // probed leaf
        "key_type": "RSA", "key_size": 2048, "signature_hash": "sha256",
        "signature_algorithm": "sha256WithRSAEncryption", "not_after": "2027-06-01T00:00:00+00:00",
        "days_remaining": 180, "subject_cn": "...", "issuer_cn": "...", "self_signed": false,
        "quantum_vulnerable_key": true
      },
      "configured_certificate": null,    // SAML x509cert facts (same shape)
      "ssh": null,                       // {"host_keys":[{"type","bits"}],"banner","server_pq_kex","server_pq_kex_basis","local_client_pq_kex"}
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

- **What endpoints actually negotiate,** unless probes are enabled. Even then,
  probes use the worker's openssl CLI, which may differ from Python's linked
  OpenSSL.
- **Inbound client TLS.** Browser and API traffic usually terminates at the
  F5/NGINX in front of Nautobot. Assess that listener separately.
- **Groups negotiated on live traffic.** These can't be observed in-process on
  Python < 3.15.
- **Server-side posture** of Redis, MySQL/PostgreSQL, Vault and LDAP beyond
  what a handshake reveals: preference order, client-cert requirements and so
  on.
- **Other VMs.** Local posture covers one worker only. Web nodes, other Celery
  workers and the scheduler may differ.
- **Host-level plumbing.** rsyslog → Splunk forwarding, OS repositories and
  proxies.
- **SSH server PQ KEX.** This is a banner heuristic, not a test.

## Change-control notes

- **Discovery and local posture open no network connections.** Their only
  subprocesses are local version/policy queries.
- **Probes are off by default.** When enabled they are scoped to an explicit
  allowlist, capped, logged, read-only and unauthenticated. A typical change
  request can say: "≤ 6 TLS handshakes per listed host from worker *X*, no
  credentials, no data."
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
| Prioritize key establishment (harvest-now-decrypt-later) | Probes, through `endpoint_no_hybrid_pq`, `pq_downgrade_by_policy` and `pq_untestable_client`, show per endpoint whether hybrid ML-KEM is possible today, and whether the blocker is the server, the client library, or OS policy |
| Transition planning | Local posture and the `local_openssl_lacks_pq` / `local_policy_lacks_pq_subpolicy` flags show what has to change on the hosts themselves (OpenSSL ≥ 3.5, RHEL `:PQ` subpolicy). That can go into the upgrade plan alongside the Nautobot upgrade |
| Retire weak crypto first | `plaintext_transport`, `tls_opportunistic`, `tls_verification_disabled`, `cert_rsa_key_too_small`, `cert_sha1_signature`, `saml_sha1_algorithm`, plus `legacy_tls_accepted`, `rsa_key_exchange_accepted` and `ssh_host_key_weak` from probes, are prerequisites: an endpoint still on plaintext or TLS 1.0 cannot be made post-quantum |
| CNSA 2.0 in acquisitions | Out of scope for a Job. The inventory does give procurement a list of the components (DB, Redis, Vault, IdP, Git) whose vendors need to answer CNSA 2.0 / ML-KEM questions. CNSA 2.0 specifies ML-KEM-1024, so for NSS-aligned customers set `endpoint_no_hybrid_pq.params.pq_group` to `SecP384r1MLKEM1024` (the default `X25519MLKEM768` is the widely deployed hybrid) |

## Testing

`tests/test_crypto_posture.py` (discovery, local posture, rules) and
`tests/test_crypto_probes.py` (probes) use stdlib `unittest`. It needs only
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
4. **Probe binaries.** Probes rely on the worker's `openssl` CLI (3.5+ to test
   ML-KEM) and `ssh-keyscan`. Should we add a Python-native TLS probe using
   `ssl` on Python 3.15+, where `SSLSocket.group()` exists?
