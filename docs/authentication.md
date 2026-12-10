---
title: Management API authentication and authorization
sort_rank: 12
---

Alertmanager's management API can require credentials for state-changing
requests and distinguish administrators from read-only users. Configure the
RBAC file with `--auth.config.file=/path/to/auth.yml`.

When the flag is not set, the API keeps its previous unauthenticated behavior
for embedders and existing deployments. For a network-reachable Alertmanager
that manages silences, enable this configuration and restrict network access
with a firewall or reverse proxy. TLS should be provided with
[`--web.config.file`](https://prometheus.io/docs/alerting/latest/https/) or a
TLS-terminating reverse proxy so credentials are not sent in cleartext.

## Roles and protected operations

| Role | Read endpoints (`GET`, `HEAD`, `OPTIONS`) | Write endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) |
| --- | --- | --- |
| `admin` | Yes | Yes, including silence creation/update/expiration, alert ingestion, and `POST /-/reload` |
| `user` or `viewer` | Yes | No; requests receive `403 Forbidden` |
| Anonymous | Yes, unless an external reverse proxy or `--web.config.file` enforces authentication | No; write requests receive `401 Unauthorized` |

The built-in gate protects the API v2 router and the root `/-/reload`
endpoint. Authentication failures return a JSON error and a `WWW-Authenticate:
Basic` challenge. Failed and denied attempts are logged with the method, path,
remote address, configured username/token name, and safe rejection reason.
Log records never include the password, bearer token, or `Authorization`
header.

## Configuration file

The file is YAML and is loaded at startup. Relative `password_file` and
`token_file` paths are resolved relative to the auth configuration file
directory.

```yaml
users:
  - username: admin
    role: admin
    password: "replace-with-a-long-random-password"

  - username: reader
    role: viewer
    password_file: /etc/alertmanager/reader-password

  - username: ci-reader
    role: user
    password_sha256: "<hex-encoded-sha256-password-digest>"

tokens:
  - name: amtool-admin
    role: admin
    token: "replace-with-a-long-random-token"

  - name: prometheus-ingestion
    role: admin
    token_file: /etc/alertmanager/prometheus-token
```

Each credential must use exactly one of inline secret, `*_file`, or
`*_sha256`. Role values `admin`, `user`, and `viewer` are accepted;
`read-only`, `readonly`, and `reader` are aliases for the ordinary read-only
role. An empty role defaults to read-only.

For a SHA-256 password digest, hash the exact password bytes without adding a
newline:

```sh
printf '%s' 'your-password' | sha256sum
```

Credential verification uses an immutable in-memory username/token table and a
constant-time digest comparison. There is no bcrypt or other slow password
hash on each request, so 1,000 concurrent verification attempts remain
cheap. The SHA-256 representation is a fast local credential check; protect
the configuration file and secret files with strict filesystem permissions
and prefer TLS or a trusted network.

## Client examples

`amtool` can send HTTP Basic credentials through the Alertmanager URL user
information:

```sh
amtool --alertmanager.url=http://admin:password@127.0.0.1:9093 silence query
```

For an admin write:

```sh
amtool --alertmanager.url=http://admin:password@127.0.0.1:9093 silence add \
  alertname=Example comment='maintenance window'
```

`amtool` also supports an HTTP client configuration file with basic auth or
authorization headers via `--http.config.file`.

A raw HTTP request uses standard Basic authentication:

```sh
curl -u admin:password \
  -X POST http://127.0.0.1:9093/api/v2/silences \
  -H 'Content-Type: application/json' \
  -d '{"comment":"maintenance","createdBy":"admin","startsAt":"2026-01-01T00:00:00Z","endsAt":"2026-01-01T02:00:00Z","matchers":[{"name":"alertname","value":"Example","isRegex":false,"isEqual":true}]}'
```

Bearer tokens are accepted as well:

```sh
curl -H 'Authorization: Bearer <token>' \
  http://127.0.0.1:9093/api/v2/silences
```

If Prometheus posts alerts directly to Alertmanager and the RBAC file is
enabled, configure Prometheus's Alertmanager client with an admin token or
Basic credential. Alternatively, keep alert ingestion on a network segment
protected by firewall rules and place the management API behind a reverse
proxy that applies the intended authentication boundary.
