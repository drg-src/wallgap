# Security policy

## Report a vulnerability in wallgap

Email contact@drg-src.dev with "wallgap security" in the subject. Do not open a public issue. Include:

- the version (`python3 -I wallgap.py --version`), your OS and your Python version;
- the command you ran, what you expected and what happened;
- any output with addresses, host names and rule comments removed.

You get a first reply within 7 days. Fixes go into the latest release only. The disclosure date is agreed with you; by default it is the release that contains the fix. You are credited in the release notes if you want to be.

## In scope

- A wrong allow, deny or clean result for a rule set wallgap says it can read.
- Partial sight reported as full sight, or exit 0 on a run that lost sight.
- File handling as root: links, special files, permissions, the output folder checks.
- Host names or rule comments that get past sanitising into the JSON, SARIF or the summary.
- Any reader that changes system state.

## Out of scope

- Flaws in Docker, nftables, iptables, ufw or firewalld themselves. Report those to the project that ships them.
- Limits already listed under [Not tested](DETAILS.md#not-tested).
- Someone who already has root on the host.

## Reports and logs

wallgap reads only the host it runs on. Its JSON report names addresses, process ids and rule comments. Do not paste a report into a public issue; share an excerpt privately with the host details removed.

## Release checksums

`SHA256SUMS` shows that a download matches the published files. It comes from the same place as the files and is not a signature.
