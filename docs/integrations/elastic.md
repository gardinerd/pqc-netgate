![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../../pqc-netgate.jpg)

# pqc-netgate with Elastic

This gets pqc-netgate's events into Elasticsearch with Filebeat, where you can
search them and build alerts on them.

Tested with Filebeat 8.15.3 and Elasticsearch 8.15.3, on a single node.

## 1. Read the event file

On the host running pqc-netgate, use this as `filebeat.yml`, or merge it into
the one you have. Change `output.elasticsearch` to your cluster, with your
credentials.

```yaml
filebeat.inputs:
  - type: filestream
    id: pqc-netgate
    paths:
      - /var/lib/pqc-netgate/events.jsonl
    parsers:
      - ndjson:
          target: pqc_netgate
          add_error_key: true

processors:
  - timestamp:
      field: pqc_netgate.time
      layouts:
        - '2006-01-02T15:04:05Z07:00'
        - '2006-01-02T15:04:05.999999999Z07:00'
  - drop_fields:
      fields: ["pqc_netgate.replay"]
      ignore_missing: true

output.elasticsearch:
  hosts: ["https://elasticsearch.example:9200"]
```

The `timestamp` processor makes `@timestamp` the time of the connection rather
than the time Filebeat read the line. `replay` is only useful to
`pqc-netgate simulate`, so it is not sent.

The event file is readable only by root, so Filebeat has to run as root, which
is what its packages do by default.

## 2. Restart Filebeat

```sh
sudo systemctl restart filebeat
```

## 3. Check it

With the daemon in `ratchet` mode, connect to a server you know does
post-quantum key exchange, then connect to it again with a client that does
not. The second connection is refused. In Discover, on `filebeat-*`, this finds
it:

```text
pqc_netgate.reason : "PQC_DOWNGRADE_BLOCKED"
```

## Searches and alerts worth having

These are KQL. Each works as a saved search or as the query of an
Elasticsearch query rule.

| Question | Query |
| --- | --- |
| What was refused? | `pqc_netgate.verdict : "drop"` |
| Did a server stop doing post-quantum? | `pqc_netgate.reason : "PQC_DOWNGRADE_BLOCKED"` |
| Did a mail or database server stop offering TLS? | `pqc_netgate.reason : "STARTTLS_STRIPPED"` |
| Which programs still need upgrading? | `pqc_netgate.posture : "CLIENT_CLASSICAL_ONLY"`, grouped by `pqc_netgate.process` |
| Was enforcement turned off? | `pqc_netgate.verdict : ("mode-set" or "policy-reloaded")` |

## Notes

- Fields arrive under `pqc_netgate.` with the names listed in
  [the integration guide](getting-started.md#fields), which also gives the ECS
  field each one corresponds to.
- To send less in the first place, set `events = "findings"` under `[logging]`
  in the pqc-netgate policy.
