# Python cleartext transport replay

The native `python-cleartext-client-url` rule recognizes a bound remote
`urllib3.HTTPConnectionPool`, `telnetlib.Telnet` constructor, or `open` call on
a bound Telnet instance. It records the transport and source locations with
redacted snippets.

```sh
python3 docs/semgrep-audit/python-cleartext-transport/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/python-cleartext-transport.json
```

The replay scans both unchanged pinned fixture bodies under distinct filenames.
The HTTP pool at line 4 reports, and the HTTPS pool at line 7 stays quiet. The
Telnet fixture takes its hostname from a command-line argument, so the native
rule leaves its destination unresolved. Independent controls exercise remote
Telnet aliases, a later connection on a bound instance, IPv6, and a remote HTTP
pool. They also check unresolved hosts, loopback destinations, empty hosts,
malformed arguments, local lookalike modules, and TLS selection.
