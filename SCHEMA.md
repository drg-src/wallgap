# wallgap JSON report: schema

The JSON report has `"schema": "wallgap/report"` and `"schema_version": 1`.

## Stability
Fields may be added within schema version 1; renaming, retyping, removing or changing the meaning of a field bumps `schema_version`. Read the fields you need by name and ignore the rest.

The JSON is ASCII only, with no NaN. It names DNAT targets, process ids and rule comments: keep it with your host details (the SARIF leaves those out).

## Top-level fields
| Field | Type | Meaning |
|---|---|---|
| schema | string | Always `wallgap/report` |
| schema_version | integer | Always `1` in this schema |
| tool_version | string | The wallgap version that wrote the report |
| generated | string | UTC time of the run, `YYYY-MM-DDTHH:MM:SSZ` |
| exit_code | integer | The exit code of the run (0 to 4, see README) |
| fail_on | string | The failure level in force: `note`, `low`, `medium` or `high` |
| scope | string | A fixed note that the verdicts come from local rules only and are not an outside-in scan |
| sight | object | See below |
| readers | object | One entry per reader, see below |
| environment | object | See below |
| records | array | One record per port, protocol and family, see below |
| findings | array | The findings, most severe first, see below |
| accept | object or null | Null without `--accept`; otherwise see below |
| notes | array of strings | Free-text notes from the run: why a verdict is unknown, ufw and firewalld notes, Docker notes, the HEA005 time share note |

### sight
| Field | Type | Meaning |
|---|---|---|
| partial | boolean | True when the run could not see everything (exit 3 or 4 unless an error wins) |
| lost | array of strings | One reason per piece of lost sight; empty when `partial` is false |

### readers
An object with one key per reader: `listeners`, `owners`, `nft`, `iptables`, `ufw`, `firewalld`, `net`, `nat`, `docker`. Each value is:

| Field | Type | Meaning |
|---|---|---|
| status | string | `ok`, `not-applicable`, or a value that loses sight (for example `partial`, `failed`, `truncated`, `unchecked`, `untrusted`, `untrusted-binary`); `ufw` and `firewalld` give labels only and never lose sight |
| note | string | Why, when the status is not ok; empty otherwise |

### environment
| Field | Type | Meaning |
|---|---|---|
| tool_version | string | The wallgap version |
| python | string | The Python version that ran wallgap |
| kernel | string or null | The kernel release, or null where it cannot be read |
| root | boolean | Whether the run was as root |
| namespace | string | A fixed note that wallgap sees this network namespace only |
| tools | object | Informational: each tool that ran (`nft`, iptables save tools) mapped to the first line of its `--version` output, or null when that line looked unexpected |
| accept_sha256 | string or null | The sha256 of the accept file, or null without `--accept` |

### accept
| Field | Type | Meaning |
|---|---|---|
| entries | integer | Number of entries in the accept file, expired ones included |
| expired | array | The entries that had expired; they match nothing |
| unmatched | array | The valid entries that matched no finding |

Each entry in `expired` and `unmatched` has `id`, `proto`, `port`, `family`, `service` (object or null), `reason` and `expires`.

## records
One record per protocol, port and family, sorted by protocol, port, family.

| Field | Type | Meaning |
|---|---|---|
| proto | string | `tcp` or `udp` |
| port | integer | The port |
| family | integer | `4` or `6` |
| listeners | array | The listeners on this port and family, see below; empty for a published or rule-named port nothing listens on |
| docker | object or null | Docker's translation of this port, see below; null when no DNAT rule applies |
| forward | verdict or null | The verdict for the translated packet: on the forward path, or on the input path when the DNAT target is this host; its `path` says where the target is. Null when `docker` is null |
| findings | array of strings | The ids of the findings on this record |

### listeners (inside a record)
| Field | Type | Meaning |
|---|---|---|
| bind | string | The address the socket is bound to |
| scope | string | `wildcard`, `loopback`, `link-local` or `specific` |
| service | service | What is exposed, see below |
| input | verdict or null | The input-path verdict for a new connection from another host |
| effective | string | The verdict that applies: the translated packet's verdict when a DNAT rule translates the port, both combined when it translates only some packets, the input verdict when none does (`unknown` when a translation could not be settled) |
| labels | array of strings | ufw and firewalld labels; a label never changes a verdict |

### docker (inside a record)
| Field | Type | Meaning |
|---|---|---|
| dnat | string | `yes`, `maybe` or `unknown`: whether a DNAT rule translates this port |
| to | array | The translation targets, each a pair of address and port, or null when a target could not be followed |
| nat_rules | array of strings | The rules that translate the port, as short sentences |
| container | object or null | `name`, `image` and `id12` (the first 12 characters of the container id) of the running container that holds the target address, or null |
| config_status | string | `matched` when one running container holds the target address; `unchecked` when Docker's container config was not read; otherwise a short reason such as `no running container has this address` or `several containers match` |

### verdict (the shape of `input` and `forward`)
| Field | Type | Meaning |
|---|---|---|
| verdict | string | `allow`, `deny`, `conditional`, `unknown` or `unchecked` |
| path | string or null | Always `input` in a listener's `input`. In a record's `forward`: `input` when every DNAT target is this host, `forward` when every target is another host, null when the targets are not all on one path or wallgap cannot place one. It says where the target is, not which rules decided |
| decided_by | array of strings | The rules or chain policies that decided it, as short sentences (at most 8) |
| notes | array of strings | Why a verdict is unknown or conditional |
| not_modelled | array of strings | Rules on hooks the engine does not model that could change the verdict (at most 8) |

### service (inside a listener or a finding)
| Field | Type | Meaning |
|---|---|---|
| kind | string | `container`, `process` or `none` |
| name | string or null | The container name, or the process's own name for itself (`comm`, a claim by the process), or null |
| pid | integer or null | The process id, only when exactly one owner was found |
| uid | integer or null | The owner's uid, only when exactly one owner was found |
| exe | string or null | The owner's executable, only when exactly one owner was found |
| count | integer | How many owning processes were found |
| complete | boolean or null | Whether the owner walk was complete; null when no process is named |
| id12 | string or null | The first 12 characters of the container id, for a container |
| image | string or null | The container image, for a container |
| owner_status | string or null | For a process or a port without a named service: the owner reader's answer, such as `unknown` (owners could not be seen) or `not-found` (a complete walk found no process) |
| usual_for_port | string or null | The conventional service name for the port, a guess only; it never decides anything |

## findings
| Field | Type | Meaning |
|---|---|---|
| id | string | `HEA001` to `HEA007` |
| severity | string | `high`, `medium`, `low` or `note`. HEA007 carries `medium` here but is lost sight, never a finding level, and is never filtered or accepted |
| name | string | A short stable name for the id, for example `docker-published-past-deny` |
| proto | string | `tcp` or `udp` |
| port | integer | The port |
| families | array of integers | The IP families the finding covers, `4` and/or `6` |
| message | string | The finding as one sentence; host values in it are quoted and sanitized |
| advice | string | One fixed advice line per id. Advice only: wallgap changes nothing |
| service | service | What is exposed |
| exposed_by | array of strings | The rules that decided the exposure (at most 8) |
| contradicts | array of strings | What says otherwise (at most 8) |
| accepted | object or null | Null, or `reason` and `expires` of the accept entry that covers every family of the finding. An accepted finding stays in the report; only the exit code ignores it |

## Error document
A run that ends in an error after the output paths were checked writes a smaller document to every requested output, so no older report survives as the newest (an earlier error writes no file):

| Field | Type | Meaning |
|---|---|---|
| schema, schema_version, tool_version, generated, scope | as above | |
| exit_code | integer | Always `1` |
| error | string | `refused`, `os_error`, `interrupted` or `unexpected` |
| sight | object | `partial` true and one reason, `the run ended in an error` |
| findings | array | Always empty |
