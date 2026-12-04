# wallgap

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Docker publishes container ports with its own NAT rules, so a port your host's input rules deny can still be forwarded to a container. wallgap reads one Linux host (its listeners, its firewall rules and Docker's published ports) and reports the ports where they disagree.

```
$ sudo python3 -I /root/wallgap/wallgap.py > report.json
-- wallgap 0.1.0 -- this host, local rules only --

  PORT           LISTENER  INPUT  DNAT                FINDING
  5353/udp IPv4  -         deny   -> 172.17.0.4:53    [HIGH  ] HEA001
                                                      [MEDIUM] HEA004
  8080/tcp IPv4  -         deny   -> 172.17.0.2:80    [HIGH  ] HEA001
[3 more rows cut]
full sight (local rules only, not an outside-in scan)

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
[7 more findings, the summary lines and 4 notes cut]
next: start with the HIGH findings; each block ends with its advice line
[EXIT 2] findings at or above medium, full sight
$ echo $?
2
```

Excerpt of real output on test input, not a live host: Docker's recorded ruleset, a host input chain that drops by default and test container data. [EXAMPLES.md](EXAMPLES.md) has one example per finding. On a live Docker 29.1.3 daemon in WSL 2, the release file reported the same kind of HEA001 for a published port the input rules deny.

wallgap only reads: it does not probe any host, talk to Docker's socket or change a rule.

## Install

Download `wallgap.py`, the SBOM and `SHA256SUMS` from [Releases](https://github.com/drg-src/wallgap/releases) into one folder, run `sha256sum -c SHA256SUMS`, then install it where only root can change it (wallgap refuses to run as root otherwise):

```
sudo install -D -m 0644 wallgap.py /root/wallgap/wallgap.py
```

Linux, Python 3.9 or newer, standard library only. Root and `nft` give full sight; a normal user gets a partial run.

## Use

```
sudo python3 -I /root/wallgap/wallgap.py > report.json
sudo python3 -I /root/wallgap/wallgap.py -o /root/wallgap/report.json --sarif /root/wallgap/report.sarif
sudo python3 -I /root/wallgap/wallgap.py --fail-on low
```

`-I` is required; without it wallgap exits 1. On a terminal the JSON report is not printed; use `-o FILE` or a redirect. `-o` and `--sarif` (SARIF 2.1.0) write mode 0600; a shell redirect uses your umask. `--fail-on` sets the failure level (default medium). The report names addresses, process ids and rule comments: store it like host details. More: [Output](DETAILS.md#output).

## Findings

| Id | Level | Reports |
|---|---|---|
| HEA001 | high | Docker or another DNAT rule forwards a port past input rules that deny it |
| HEA002 | high | Wildcard listener denied over one IP family, allowed over the other |
| HEA003 | medium | Listener other hosts can reach, allowed only by a chain policy or a rule that names no port |
| HEA004 | medium | Docker's container config and the kernel's DNAT rules disagree |
| HEA005 | low | A rule allows a port nothing listens on |
| HEA006 | note | A rule allows a loopback-only listener |
| HEA007 | medium | A verdict cannot be decided; the run is partial |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Full sight, nothing at or above the failure level |
| 1 | Error: bad arguments, refused environment, OS error, interruption |
| 2 | Findings, full sight |
| 3 | Partial sight, no findings |
| 4 | Partial sight with findings |

The first of 1, 4, 3, 2, 0 that applies wins, so a partial run never exits 0.

## Limits

- Local rules only: a firewall in front of the host is invisible, so exit 0 does not prove a port is unreachable.
- A verdict that depends on the source address, an interface, a rate, a set filled at run time or a hook wallgap does not model is conditional: it raises no HEA002 or HEA003 (the packets a partial DNAT leaves alone aside), a conditional translated verdict raises no HEA001, and sight stays full, so exit 0 is possible.
- Not read: eBPF, XDP and tc programs, nft netdev forwarding, TPROXY, IPVS, packet sockets and `ip rule`. Only new connections are judged.
- Root runs happened only inside WSL 2. Docker 29.1.3 (iptables backend) is tested from its recorded ruleset and in one live run (HEA001); firewalld only with fixtures.

All limits: [Not tested](DETAILS.md#not-tested).

## Authorized use

Use wallgap only on hosts you own or are authorized to test. Report a security problem privately: [SECURITY.md](SECURITY.md).

Reference: [DETAILS](DETAILS.md), [SCHEMA](SCHEMA.md), [release notes](https://github.com/drg-src/wallgap/releases). Tests: `python3 tests/run_tests.py`. MIT, see [LICENSE](LICENSE).

Made by drg-src 🐲
