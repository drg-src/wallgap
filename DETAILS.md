# wallgap details

Reference for the [README](README.md): look up what you need. Use wallgap only on systems you own or are explicitly authorized to test.

## What it reads

- Listening TCP and UDP sockets (IPv4 and IPv6) and the process that owns each.
- The nftables ruleset, including iptables-nft rules and legacy iptables tables. For each listener and family it decides whether a new connection from another host is allowed, denied, conditional or unknown.
- ufw's files and firewalld's saved zone and service files, for labels only: a label never changes a verdict.
- Docker's DNAT rules, the verdict for the translated packet, the container's name and image from Docker's config (read as root without following links; environment and labels are not kept) and whether dockerd runs.
- The nft and iptables tool versions, for the report.

wallgap never probes another host, never talks to Docker's socket and never changes a rule. Its only socket is netlink to the local kernel.

## How a verdict is reached

- A rule wallgap cannot evaluate gives "unknown", never allow or deny.
- A notrack rule, a header rewrite or an unreadable rule on the prerouting path that could touch the port makes the verdict "conditional". So does a match on the source, an interface, a rate or a set filled at run time, and a destination-address match that covers only part of an address range this host delivers locally.
- Only allow or deny can raise HEA002 or HEA003 (one exception: when a DNAT rule translates only some packets, the listener is judged on the packets it leaves alone and can get HEA003 while `input` reads conditional). HEA001 needs an allow for the translated packet and a deny from the host's own input chains.
- For a DNAT to another port of this host, a deny of the translated port counts toward HEA001 too, unless the DNAT has one target and every rule that lets the translated packet in names the published port as the original destination port (`ct original proto-dst`, `--ctorigdstport`).

## Findings

| Id | Level | Meaning |
|---|---|---|
| HEA001 | high | A DNAT rule forwards a port past the host's own input deny ("Docker" when a Docker chain or container is involved) |
| HEA002 | high | A wildcard listener (0.0.0.0 and [::]) is denied over one IP family and allowed over the other |
| HEA003 | medium | A listener other hosts can reach is allowed only by a chain policy, an accept that names no port, or no firewall |
| HEA004 | medium | Docker's config and the kernel disagree: a running container publishes a port with no DNAT rule, a DNAT points at no running container, or dockerd has iptables on but the kernel holds none of its rules |
| HEA005 | low | A rule allows a port nothing listens on and no DNAT uses |
| HEA006 | note | A rule allows a loopback-only listener |
| HEA007 | medium (lost sight) | A verdict cannot be decided; the run is partial |

- The ids are stable; SARIF adds HEA000 for lost sight. HEA007 always makes the run partial and cannot be filtered or accepted.
- `--fail-on high|medium|low|note` (default medium) sets which findings make the exit 2, or 4 when partial.
- HEA003 and a catch-all accept: an accept counts as naming a port when the jump that led to it names the port, or when an earlier rule sends every other port away (`tcp dport != 22 drop`) with no other condition. Otherwise name the port in its own rule before the catch-all (`tcp dport 22 accept`) or accept the finding. An allow resting on more than eight deciding rules gets no HEA003. A `return` after a negated port match that hands the other ports to a later catch-all accept in the calling chain still names the port, so HEA003 can be missed; a negated match that goes or jumps to a chain that accepts every other port gives no HEA003 either.
- A container counts as running only with a docker-proxy on its port or a live `State.Pid` started within 2 s of `State.StartedAt`; otherwise the notes report a stale state.
- **HEA005 time share.** The HEA005 scan has 5 s of the 30 s run, and the notes say how many candidate ports it did not check. Ranges over 64 ports are not expanded, and only the first 4096 ports are checked. At `--fail-on low` or `note` a cut scan or an undecided candidate makes the run partial.

## Exit codes

The table is in the [README](README.md#exit-codes). Partial sight means a reader that matters was not ok (listeners, owners, nft, iptables, network facts, the NAT walk, or Docker's config when Docker's rules exist), or a verdict is unknown or unchecked. As a normal user wallgap cannot read the firewall, so its runs are partial; full sight needs root and the `nft` program.

## Output

- **JSON report, schema 1** on stdout when it is a pipe or a file, or in the `-o` file. On a terminal without `-o` a line says how to get it; the exit code is the same either way. [SCHEMA.md](SCHEMA.md) lists every field; fields may be added within schema 1. The report names DNAT targets, process ids and rule comments: keep it with your host details.
- **SARIF 2.1.0** with `--sarif`: one rule per finding id plus HEA000. It leaves out process ids, rule text, comments and DNAT targets. A partial run is never a successful SARIF, so upload only on exit 0 or 2. It carries no hostname: give each host its own upload category.
- **The summary** on stderr: a table with one row per port and family (worst first; all-deny rows are counted, not listed), one block per finding with its advice, four summary lines, notes, `next:` lines and the exit line. At most 50 rows and 50 findings are printed; the JSON has the rest. The INPUT column shows the effective verdict, so a published port the input rules deny but Docker forwards reads allow there; its finding block names the deny (its JSON `input` can read conditional there).
- **Writes.** Output paths are checked before the first reader runs. Files are written next to the target and renamed into place with mode 0600; a link, device or other special file at the target is refused. As root, `-o` and `--sarif` go only into an existing root-owned folder only root can write, reached without links. An error after the paths were checked writes an error document (exit_code 1) to every requested output; an earlier error writes no file, so read the exit code first. As root, wallgap refuses to start when its own file or a folder above it can be changed by another user.

## Accepted findings

`--accept FILE` loads a JSON file of accepted findings. An accepted finding stays in every output, marked with its reason; only the exit code ignores it.

```
{"accept": [
  {"id": "HEA003", "proto": "tcp", "port": 8080, "family": 4,
   "service": {"exe": "/usr/bin/myapp", "uid": 1000},
   "reason": "internal build agent, reviewed", "expires": "2027-03-31"},
  {"id": "HEA001", "proto": "tcp", "port": 443, "family": 4,
   "service": {"container": "web", "image": "nginx:1.27"},
   "reason": "public web server", "expires": "2027-03-31"}
]}
```

- One id (HEA001 to HEA006), protocol, port and family per entry; no wildcards or ranges.
- HEA001 to HEA003 need a service: an executable and uid (matched only when exactly one owner was found), or a container name and image.
- `expires` is at most 180 days ahead (the dates above are examples) and valid through that day; expired and unmatched entries are listed.
- The file must be a regular file of at most 1 MiB, no link, owned by the user who runs wallgap and writable by no one else, for example `sudo install -D -o root -m 0644 accepted.json /etc/wallgap/accepted.json`. Anything wrong refuses the whole file (exit 1).

## Tested

| Component | What ran |
|---|---|
| Python | 3.14 on Windows; 3.9 to 3.14 on Ubuntu under WSL 2 (root runs on 3.14) |
| nftables 1.1.6, iptables-nft 1.8.11 | Recorded output, and real rulesets in throwaway network namespaces read as root in WSL 2 |
| ufw 0.36.2 | Its files and loaded ruleset, read as root in WSL 2 |
| Docker 29.1.3, iptables backend | Its recorded ruleset in a namespace, and the release file once against a live daemon in WSL 2 |
| firewalld, legacy iptables | Fixtures only |

- The suite passed on Windows (620+ checks, 86 skipped: Linux-only and root checks, and the two schema checks), on WSL 2 with Python 3.9 to 3.14 (690+ checks each) and there as root (710+ checks).
- Live Docker: the release file, run as root against Docker 29.1.3 with two busybox containers and a host input rule that drops a published port, reported HEA001 for that port, exit 2, full sight, and wrote 0600 outputs.
- A dry run of the release file in WSL 2 passed 14 of 14 steps: hash match, a root run that left the ruleset unchanged, 0600 outputs, and refusals of a world-writable folder, a link and a /dev/null copy; as `nobody` it exited 3.
- A 50,000-rule ruleset took about 7 s as root in WSL 2 (one machine).
- The SARIF was checked against the official SARIF 2.1.0 schema before release; that schema file is not in the repository, so those two checks are skipped unless you save it as `tests/fixtures/sarif-schema-2.1.0.json`.
- CI (`.github/workflows/tests.yml`): the suite on Python 3.9 to 3.14, a compile check and a release-file rebuild; the results are on the repository's Actions page.

## Not tested

- A real server: root runs happened only inside WSL 2, and the live Docker run too.
- Docker's nftables backend, rootless Docker, Podman, Swarm and IPv6 DNAT; a dockerd outside the usual bin folders (a snap install): whether it runs is unknown; without /var/lib/docker/containers, flushed Docker rules then give no HEA004 and sight stays full.
- HEA004 against a live daemon (flushed Docker rules or a stale container): test doubles only; the live run covered HEA001.
- firewalld on a real host (zones per interface, rich rules and policies are not read for labels), and legacy iptables on a legacy host. firewalld's default IPv6 reverse-path filter is a not-modelled rule, so IPv6 allows there read conditional.
- A host without `nft`: every verdict is unchecked there.
- Policy routing (`ip rule`) is not read, other network namespaces are not seen, and local routes count only from the main and local tables. On such hosts a verdict or a HEA001 can be wrong, or a HEA001 missing, while sight stays full; some cases read conditional or HEA007.
- ebtables, arptables and hooks wallgap does not model: a rule there turns an allow into conditional, so a finding can go unreported while sight stays full.
- eBPF, XDP and tc programs, nft netdev `fwd`, TPROXY, IPVS and packet sockets.
- Connections a conntrack helper expects and open sessions: only new connections are judged.
- Broadcast and multicast are sampled (the limited broadcast address, the IPv4 all-hosts group and ff02::1): a rule that lists exactly those and this host's addresses still reads deny, although a subnet broadcast or another joined group passes it. A raw payload rewrite of the port (such as `@th,16,16 set 22`) is not recognised.
- On a host with several addresses, a deny or DNAT for one address reads conditional, so a HEA001 or HEA004 can go unreported.
- Uploading the SARIF to GitHub code scanning.

## Verify a release

Each release carries `wallgap.py`, an SBOM (`wallgap-*.cdx.json`) and `SHA256SUMS`. Linux: `sha256sum -c SHA256SUMS`. Windows PowerShell: `Get-FileHash -Algorithm SHA256 .\wallgap.py` and compare with `SHA256SUMS` (case does not matter). This shows the download matches what was published; it is not a signature.

## Security and licence

See [SECURITY.md](SECURITY.md). MIT, see [LICENSE](LICENSE).
