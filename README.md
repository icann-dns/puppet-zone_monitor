# zone\_monitor

#### Table of Contents

1. [Description](#description)
2. [Setup - The basics of getting started with zone_monitor](#setup)
    * [What zone_monitor affects](#what-zone_monitor-affects)
    * [Setup requirements](#setup-requirements)
    * [Beginning with zone_monitor](#beginning-with-zone_monitor)
3. [Usage - Configuration options and additional functionality](#usage)
4. [Limitations - OS compatibility, etc.](#limitations)
5. [Development - Guide for contributing to the module](#development)

## Description

This is a port of old perl script used to preform a bunch of monitoring.  specificly
#### rdns\_report
This script is used to check the delegations in the in-addr.arpa and ip6.arpa
zones. After prforming a zoner transfer of the zones from xfr.dns.icann.org it
preforms the following test for each delegation
  * check the NS records have at least an A or AAAA record
  * check the delegated zone is avalible ech listed nameserver
  * check the NS set at each nameserver matches the delegation
  * test zone at name server
  * test delegations match in the arpa zone and the authorative zone

#### rrsig\_report
The rrsig report is used to check that signing oprtations are prformed correctly.  
the following tests are preformed for RRSIG in every zone listed in 
`zone_moniotor::zones` that has `signed: true`.  zones are fetched from one of the 
`zone_monitor::gsi_servers`
 * check that the RRSIG experiy is longer then 3 days
 * check that the RRSIG experiy is longer 2 * the TTL

The Python `files/bin/rrsig_check.py` implementation is under development and is
not yet deployed by this module. To run its automated tests locally:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p test_rrsig_check.py -v
```

The tests use local fixtures and mocked transfers; they do not require access to
a DNS server. The RRSIG check GitHub Actions workflow runs the same tests on
pull requests and pushes to `main` or `master`.

To test a real transfer, create a JSON configuration file with the following
structure, replacing the example values with a reachable AXFR server, signed
zone and valid TSIG credentials:

```json
{
  "zones": {
    "example.": {"signer_policy": "default"}
  },
  "servers": ["192.0.2.1"],
  "tsig": {
    "name": "transfer-key.",
    "data": "REPLACE_WITH_BASE64_SECRET",
    "algo": "hmac-sha256"
  }
}
```

Keep the configuration file private and do not commit real TSIG credentials.
Set `umask 077` before creating it, and preferably store it outside the
repository. For example, after creating `./rrsig-config.json`, run:

```sh
chmod 600 ./rrsig-config.json
mkdir -p ./rrsig-metrics
python files/bin/rrsig_check.py --config ./rrsig-config.json \
  --prometheus --textfile-dir ./rrsig-metrics \
  --lock-file ./rrsig-metrics/rrsig_check.lock -vv
cat ./rrsig-metrics/rrsig_check.prom ./rrsig-metrics/rrsig_check_run.prom
```

The server must permit TCP AXFR and accept the supplied TSIG key. The command
exits with status 0 on success and 1 on a check or write failure. Use
`python files/bin/rrsig_check.py --help` to see all options.

When run with `--prometheus`, the Python script atomically writes
`rrsig_check.prom` and `rrsig_check_run.prom` to `--textfile-dir` (default
`/var/lib/prometheus/node-exporter`). The directory must already exist and be
writable by the script and readable by the node_exporter textfile collector.
Failed zone transfers are reported with `dns_rrsig_check_success` set to `0`
and no signature metrics; a new run does not reload earlier snapshots.

The separate run textfile provides `dns_rrsig_run_success`,
`dns_rrsig_run_timestamp_seconds` (completion time), and
`dns_rrsig_run_selected_zones`. A valid configuration with no signed zones is a
successful run with zero selected zones. Invalid configuration preserves the
previous zone textfile and writes failed run status without a selected-zone
count. The two files are replaced independently, not as one transaction.
File-write failures, crashes and skipped overlapping runs can leave run status
stale, so alert on missing or stale run status and monitor the process exit
status as well as `dns_rrsig_run_success`.

Entries in `servers` must be IPv4 or IPv6 addresses. The TSIG
key must have a valid DNS name, a supported HMAC algorithm, and a nonempty
base64-encoded secret.

`--transfer-timeout` (default 10 seconds) limits each transfer response,
`--transfer-lifetime` (default 120 seconds) limits each transfer, and
`--run-timeout` (default 600 seconds) limits the transfer phase. The remaining
run time caps each transfer's timeout and lifetime; zones not attempted before
the deadline report a failed check. Scanning a transferred zone and writing
textfiles are not interrupted, so the complete process can exceed this deadline.
Finishing a scan after the deadline does not itself make the run fail.

Runs use a non-blocking local lock at `--lock-file` (default
`/tmp/rrsig_check.lock`), including when `--prometheus` is not set. A
concurrent run using the same lock exits with an error without changing metrics.
The lock file is retained to ensure all processes lock the same inode; its
directory must be writable and its existing file accessible to the service
account. Configure the same lock path for all runs writing the same textfiles,
and use an appropriately protected directory if multiple users share the host.
This local lock does not coordinate runs on different hosts.

Use repeatable positive integer thresholds to select cumulative expiration
counts, for example:

```sh
rrsig_check.py --prometheus --days-threshold 1 --days-threshold 2 \
  --days-threshold 7 --ttl-threshold 1 --ttl-threshold 2 --ttl-threshold 3
```

Day thresholds default to 2 and 3 days; TTL thresholds default to 1 and 2
times each record's TTL. Specifying an option replaces that option's defaults.
Duplicates are ignored. Counts include unexpired signatures expiring at or
before the threshold; expired signatures are reported separately.

#### zone\_report
this script is used to test all slaves and masters are serving the zones we think 
they should.  for each zone the following tests are preformed against each master
and slave.  if the zone is signd tests are also preformed against the 
`zone_monitor::gsi_servers`.  further if monitor\_imrs is enabled we also run thes
tests against all imrs nodes marked as `status['operational']`.  

all tests are preformed over TCP and UDP.  Futrther if the all IPv4 and IPv6 address are tested

 * try to fetch the SOA and DNSKEY
 * check the RRSIG on the SOAi and DNSKEY to ensure it wont expire within
    - 2 days
    - 2 * the TTL
    - at least 20% time remaining
  * ensure we can get a serial number
  * ensure the serial is are within two revisions of all tested servers

The report uses the follwing status:
 * SOASIG: bad SOA signiture
 * KEYSIG: bad DNSKEY sig
 * ERROR: DNS error from the NS   e.g. REFUSED, SERVFAIL etc
 * DOWN: Server is down
each tests the that fails will have an array indicating wchi protocol and IP version faild this is made up if keys of the form `$ip_version$protocol` e.g.
 * [6u]: indicats tests failed over IPv6 UDP
 * [4t, 6u]: indicats tests failed over IPv6 UDP and IPv4 TCP

### Beginning with zone_monitor

you can use this module directly by including `zone_monitor` and setting the
`zones`, `remotes`, `tsigs` and `default_tsig_name`.  however it is designed to be
compatible with the `icann-dns` module so we can use the same dfata structres as such you can call this module using

```puppet
 class {'dns':
   ensure => 'absent',
   monitor_class => 'zone_monitor`
}
```
