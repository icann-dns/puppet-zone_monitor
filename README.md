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

