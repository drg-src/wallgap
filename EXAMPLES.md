# wallgap examples

One example per finding, printed by wallgap's own code from small test inputs (no live host; names, pids and rule numbers are examples). The first also shows the finding as it appears in the JSON report; the others have the same shape ([SCHEMA](SCHEMA.md#findings)).

## HEA001 docker-published-past-deny (high)

A container publishes 8080 with `docker run -p 8080:80`; the host's own input chain drops everything it does not allow. Docker's DNAT sends the packet down the forward path, past that chain.

Exit code: 2.

```
  [HIGH] HEA001 DNAT past deny  8080/tcp IPv4  container "web" (image
      "busybox:latest")
    Docker forwards this port to 172.17.0.2:80, past the host's input rules that
    deny it.
    exposed by:     rule 21 in ip table "filter" chain "DOCKER"
    firewall says:  input: the policy of inet table "host" chain "in"
    advice:         for Docker, bind the published port to 127.0.0.1 or drop the
                    translated (container) port in DOCKER-USER; for another DNAT
                    rule, drop the translated port on the path it takes (the
                    input path when the target is this host, otherwise the
                    forward path) or remove the rule
```

```json
{
  "accepted": null,
  "advice": "for Docker, bind the published port to 127.0.0.1 or drop the translated (container) port in DOCKER-USER; for another DNAT rule, drop the translated port on the path it takes (the input path when the target is this host, otherwise the forward path) or remove the rule",
  "contradicts": [
    "input: the policy of inet table \"host\" chain \"in\""
  ],
  "exposed_by": [
    "rule 21 in ip table \"filter\" chain \"DOCKER\""
  ],
  "families": [
    4
  ],
  "id": "HEA001",
  "message": "container \"web\" (image \"busybox:latest\") on port 8080/tcp: Docker forwards this port to 172.17.0.2:80, past the host's input rules that deny it",
  "name": "docker-published-past-deny",
  "port": 8080,
  "proto": "tcp",
  "service": {
    "complete": null,
    "count": 0,
    "exe": null,
    "id12": "016704b8acaa",
    "image": "busybox:latest",
    "kind": "container",
    "name": "web",
    "owner_status": null,
    "pid": null,
    "uid": null,
    "usual_for_port": "http-alt"
  },
  "severity": "high"
}
```

## HEA002 family-gap (high)

sshd listens on `[::]:22` (IPv4 and IPv6). An IPv4-only table drops port 22; nothing filters IPv6.

Exit code: 2.

```
  [HIGH] HEA002 family gap  22/tcp IPv6  process "sshd" (pid 812, uid 0) on
      [::]:22
    The port is allowed over IPv6 but denied over IPv4; nothing denies it over
    IPv6.
    exposed by:     no base chain on this hook, so the kernel accepts
    firewall says:  IPv4: rule 101 in ip table "f" chain "in"
    advice:         add the matching rule for the other address family, or bind
                    the service to one family
```

## HEA003 listener-default-accept (medium)

sshd listens on `0.0.0.0:22`; the input chain has no rule for it and its policy is accept.

Exit code: 2.

```
  [MEDIUM] HEA003 open by policy  22/tcp IPv4  process "sshd" (pid 812, uid 0)
      on 0.0.0.0:22
    The port is reachable over IPv4 only because of a chain policy or a rule
    that names no port.
    exposed by:     the policy of inet table "t" chain "c"
    advice:         add an explicit rule for this port, or bind the service to
                    loopback
```

## HEA004 docker-config-kernel-mismatch (medium)

Docker's config says a running container publishes 8080, but the kernel holds no DNAT rule for it: Docker's DOCKER chain is there but empty (the rules were flushed, for example by a firewall reload).

Exit code: 2.

```
  [MEDIUM] HEA004 docker/kernel mismatch  8080/tcp IPv4  container "web" (image
      "busybox:latest")
    The container's config publishes this port, but the kernel has no DNAT rule
    for it (Docker's rules may have been flushed, for example by a firewall
    reload).
    firewall says:  Docker's container config: publishes 8080/tcp
    advice:         check which side is current (restart the container or reload
                    the firewall); the kernel side is what is forwarded now
```

## HEA005 allow-rule-no-listener (low)

A rule allows 8443, but nothing listens on it and no DNAT uses it.

Exit code: 0 at the default failure level (medium); 2 with `--fail-on low`.

```
  [LOW] HEA005 allow, no listener  8443/tcp IPv4/IPv6  no known service
    A rule allows this port, but nothing listens on it and no DNAT uses it.
    exposed by:     rule 102 in inet table "t" chain "c"
    advice:         remove the rule, or start the service it was meant for
```

## HEA006 loopback-listener-with-allow (note)

PostgreSQL listens on `127.0.0.1:5432` and a rule allows 5432 (route_localnet is off, so the rule opens nothing today).

Exit code: 0 at the default failure level (medium); 2 with `--fail-on note`.

```
  [NOTE] HEA006 loopback allow  5432/tcp IPv4  process "postgres" (pid 901, uid
      112) on 127.0.0.1:5432
    A rule allows this loopback-only listener; other hosts cannot reach it while
    route_localnet is off.
    exposed by:     rule 103 in inet table "t" chain "c"
    advice:         none needed (a note only)
```

## HEA007 verdict-unknown (medium; it is also lost sight, so the run is partial)

sshd listens on `0.0.0.0:22`; the input chain hands port 22 to a userspace program (an nft `queue` rule, as an intrusion prevention system uses), so the verdict depends on that program.

Exit code: 3.

```
  [UNDECIDED] HEA007 undecided  22/tcp IPv4  process "sshd" (pid 812, uid 0) on
      0.0.0.0:22
    No verdict can be decided: the verdict 'queue' hands the packet elsewhere.
    exposed by:     rule 104 in inet table "t" chain "c"
    advice:         read the named rule by hand: wallgap could not evaluate it
```
