![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../../pqc-netgate.jpg)

# pqc-netgate with Wazuh

This gets refused connections, downgrades and first-time connections into Wazuh
as alerts. It takes a few minutes.

Tested with Wazuh 4.9.2 on Linux, reading `events.jsonl` with a `localfile`
entry on the manager. The same `localfile` entry goes in an agent's
`ossec.conf`; the rules always go on the manager.

## 1. Read the event file

On the host running pqc-netgate, add to `/var/ossec/etc/ossec.conf`:

```xml
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/pqc-netgate/events.jsonl</location>
  </localfile>
</ossec_config>
```

## 2. Add the rules

On the manager, save this as `/var/ossec/etc/rules/pqc_netgate_rules.xml`. If
you already use rule ids 100700 to 100704, renumber them.

```xml
<group name="pqc-netgate,">
  <rule id="100700" level="0">
    <decoded_as>json</decoded_as>
    <field name="schema">^1$</field>
    <field name="host_id">\.+</field>
    <description>pqc-netgate event</description>
  </rule>

  <rule id="100701" level="7">
    <if_sid>100700</if_sid>
    <field name="verdict">^drop$</field>
    <description>pqc-netgate refused a connection: $(reason)</description>
  </rule>

  <rule id="100702" level="10">
    <if_sid>100701</if_sid>
    <field name="reason">^PQC_DOWNGRADE_BLOCKED$|^STARTTLS_STRIPPED$</field>
    <description>pqc-netgate refused a downgraded connection: $(reason)</description>
  </rule>

  <rule id="100703" level="5">
    <if_sid>100700</if_sid>
    <field name="first_seen">^true$</field>
    <description>pqc-netgate: a program connected to a destination for the first time</description>
  </rule>

  <rule id="100704" level="8">
    <if_sid>100700</if_sid>
    <field name="verdict">^shed$|^degraded$|^restore$|^restore-failed$</field>
    <description>pqc-netgate is degraded or let a connection through unjudged</description>
  </rule>
</group>
```

```sh
sudo chown wazuh:wazuh /var/ossec/etc/rules/pqc_netgate_rules.xml
```

## 3. Restart

On the manager, and on the agent if it is a different host:

```sh
sudo /var/ossec/bin/wazuh-control restart
```

## 4. Check it

Wazuh reads lines written after it starts, so make a new one. On the
pqc-netgate host, with the daemon in `ratchet` mode, connect to a server you
know does post-quantum key exchange, then connect to it again with a client
that does not. The second connection is refused and Wazuh shows:

| Rule | Level | Alert |
| --- | --- | --- |
| 100702 | 10 | `pqc-netgate refused a downgraded connection: PQC_DOWNGRADE_BLOCKED` |

The other rules:

| Rule | Level | Raised for |
| --- | --- | --- |
| 100701 | 7 | Any other refused connection |
| 100703 | 5 | A program's first connection to a destination |
| 100704 | 8 | A connection let through unjudged, or the daemon reporting a problem |

On the manager, `tail -f /var/ossec/logs/alerts/alerts.json` shows them arrive.

## Notes

- Connections that were allowed and unremarkable match the base rule 100700 at
  level 0, so they raise nothing.
- To send less to Wazuh in the first place, set `events = "findings"` under
  `[logging]` in the pqc-netgate policy.
- Field names are listed in [the integration guide](getting-started.md#fields).
