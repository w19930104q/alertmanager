---
title: Alerts API
sort_rank: 6
nav_icon: sliders
---

**Important**: Prometheus takes care of sending alerts to the Alertmanager.
It is recommended to configure alerting rules in Prometheus based on time
series data instead of sending alerts to the Alerts API, as Prometheus supports
a number of special cases to make sure alerts are delivered even if Alertmanager
crashes or restarts.

You send alerts to Alertmanager via APIv2. The APIv2 is specified as an
OpenAPI specification that can be found [here](https://github.com/prometheus/alertmanager/blob/master/api/v2/openapi.yaml).

APIv1 was deprecated in Alertmanager version 0.16.0 and removed in Alertmanager
version 0.27.0.

To send alerts to APIv2 make a POST request to `api/v2/alerts`. You must set
the `Content-Type` header to `application/json`, and send JSON data containing
an array of alerts.

Here is an example:

```json
[
  {
    "labels": {
      "alertname": "<required_value>",
      "<name>": "<value>",
      ...
    },
    "annotations": {
      "<name>": "<value>",
    },
    "startsAt": "<RFC3339>",
    "endsAt": "<RFC3339>",
    "generatorURL": "<value>"
  },
  ...
]
```

All alerts have labels, annotations, an optional `startsAt` timestamp and an
optional `endsAt` timestamp. All timestamps are expected in the RFC3339 format.

Labels are used to deduplicate identical instances of the same alert, while
annotations are used to include other information about the alert, such as a
summary, description or a URL to a runbook.

The `startsAt` timestamp is the time the alert fired. If omitted, Alertmanager
sets `startsAt` to the current time.

The `endsAt` timestamp is the time the alert should be resolved. If omitted,
Alertmanager sets `endsAt` to the current time + `resolve_timeout`.

The `generatorURL` is a unique URL which links to the source of the alert. For
example, it might link to the firing rule in Prometheus.

## Expectations from clients

Clients are expected to re-send firing alerts to the Alertmanager at regular
intervals until the alert is resolved.

The exact interval depends on a number of variables such as the `endsAt`
timestamp, or if omitted the value of `resolve_timeout`. If the `endsAt`
timestamp is omitted, the Alertmanager will update the existing `endsAt`
timestamp for the alert to the current time + `resolve_timeout`.

Firing alerts are resolved once their `endsAt` timestamp has elapsed.

To ensure resolved notifications are sent for resolved alerts, clients are also
expected to re-send resolved alerts to the Alertmanager for up to 5 minutes
after the alert has resolved. As the Alertmanager is stateless, this ensures
that a resolved notification is sent even if the Alertmanager crashes or is
restarted.

## Alert history

Alertmanager records a queryable history of alert occurrences, state
transitions, and notification delivery attempts. The history is stored in
`<storage.path>/alert_history/` as daily JSONL segments and retained for the
duration configured with `--alert-history.retention`. The default retention is
`720h` (30 days).

Query the history with:

```http
GET /api/v2/alert-history?filter=alertname%3D%22HighLatency%22&start=2026-12-11T00:00:00Z&end=2026-12-12T00:00:00Z&limit=10000
```

The `filter` parameter uses the same matcher syntax as `GET /api/v2/alerts` and
may be repeated. `start` and `end` are RFC 3339 timestamps and filter by the
event time. `limit` defaults to `10000`, has a maximum of `100000`, and
`offset` supports pagination.

Each record has one of these types:

- `triggered`: the first record for an alert fingerprint and `startsAt`
  occurrence.
- `state_changed`: a deduplicated transition between `unprocessed`, `active`,
  `suppressed`, and `resolved`, including silence or inhibition IDs.
- `resolved`: processing of an alert's resolved end time.
- `notification_attempt`: one attempt to send a batch to a receiver
  integration, including the receiver, integration, attempt number, success
  state, error, and duration.
- `notification_suppressed`: a route mute or time interval prevented delivery.

For example, to find every history record for one alert name:

```bash
curl -s 'http://localhost:9093/api/v2/alert-history?filter=alertname%3D%22HighLatency%22' | jq
```

History recording is asynchronous from alert ingestion and notification
delivery. The in-memory index accepts records with a short lock, while disk
writes are performed by a background writer. If the disk write queue is full,
records remain queryable in memory until the next restart but the dropped
persistence event is exposed through
`alertmanager_alert_history_dropped_total`.
