#!/usr/bin/env python3
"""This is just a template of booiler plat code to copy into new scripts."""

import json
import logging
import time

from argparse import ArgumentParser, Namespace
from dataclasses import dataclass

import dns.zone
import dns.query
import dns.xfr
import dns.tsig
import dns.tsigkeyring

from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class Tsig:
    name: str
    data: str
    algo: str
    _keyring: dns.tsigkeyring | None = None

    @property
    def keyring(self) -> dns.tsigkeyring:
        if self._keyring is None:
            self._keyring = dns.tsigkeyring.from_text({self.name: self.data})
        return self._keyring


@dataclass
class ZoneMetricts:
    zone_name: str
    rrsig_count: int = 0
    ttl_warn_count: int = 0
    ttl_critical_count: int = 0
    days_warn_count: int = 0
    days_critical_count: int = 0
    rrsig_total_count: int = 0
    checked: bool = False
    zone: dns.zone.Zone | None = None


def get_args() -> Namespace:
    """Parse and return the arguments.

    Returns:
        Namespace: The parsed argument namespace
    """
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("-W", "--days-warn", type=int, default=3)
    parser.add_argument("-C", "--days-critical", type=int, default=2)
    parser.add_argument("-w", "--ttl-warn", type=int, default=2)
    parser.add_argument("-c", "--ttl-critical", type=int, default=1)
    parser.add_argument("--config", type=Path, default="/etc/icann/rrsig_check.json")
    parser.add_argument("-v", "--verbose", action="count", default=0)
    return parser.parse_args()


def get_log_level(args_level: int) -> int:
    """Convert an integer to a logging log level.

    Arguments:
        args_level (int): The log level as an integer

    Returns:
        int: the logging loglevel
    """
    return {
        0: logging.ERROR,
        1: logging.WARN,
        2: logging.INFO,
        3: logging.DEBUG,
    }.get(args_level, logging.DEBUG)


def axfr(zone_name: str, server: str, tsig: Tsig) -> dns.zone.Zone:
    """Perform an AXFR for the given zone and master using the provided TSIG keyring.

    Arguments:
        zone_name (str): The zone to transfer
        server (str): The master server to query
        tsig (Tsig): The TSIG key for authentication
    Returns:
        dns.zone.Zone: The transferred zone
    """
    logger.info("Performing AXFR for zone %s from master %s", zone_name, server)
    zone = dns.zone.Zone(zone_name, relativize=False)
    query, _ = dns.xfr.make_query(
        zone,
        serial=None,
        keyring=tsig.keyring,
        keyname=tsig.name,
        keyalgorithm=tsig.algo,
    )

    dns.query.inbound_xfr(
        server,
        zone,
        query=query,
        timeout=10,
        lifetime=120,
    )
    return zone


def get_tsig(tsigs: dict) -> Tsig:
    if not tsigs or len(tsigs) > 1:
        logger.error("Expected exactly one TSIG key in the configuration")
        raise ValueError("Invalid TSIG configuration")
    tsig_keyname, tsig_config = next(iter(tsigs.items()))
    return Tsig(name=tsig_keyname, data=tsig_config["data"], algo=tsig_config["algo"])


def parse_zone(
    zone_metrics: ZoneMetricts,
    ttl_warn: int,
    ttl_critical: int,
    days_warn: int,
    days_critical: int,
) -> ZoneMetricts:
    """Parse the given DNS zone and calculate metrics based on TTL and RRSIG expiration.

    Arguments:
        zone_metrics (ZoneMetricts): The DNS zone metrics object to update
        ttl_warn (int): TTL warning threshold
        ttl_critical (int): TTL critical threshold
        days_warn (int): RRSIG warning threshold in days
        days_critical (int): RRSIG critical threshold in days

    Returns:
        ZoneMetricts: The calculated zone metrics
    """
    time_now = int(time.time())
    zone_metrics.checked = True
    for _name, ttl, rdata in zone_metrics.zone.iterate_rdatas("RRSIG"):
        zone_metrics.rrsig_total_count += 1
        if time_now - (86400 * days_critical) >= rdata.expiration:
            zone_metrics.days_critical_count += 1
        elif time_now - (86400 * days_warn) >= rdata.expiration:
            zone_metrics.days_warn_count += 1
        if time_now - (ttl * ttl_critical) >= rdata.expiration:
            zone_metrics.ttl_critical_count += 1
        elif time_now - (ttl * ttl_warn) >= rdata.expiration:
            zone_metrics.ttl_warn_count += 1
    return zone_metrics


def main() -> int:
    """Main program Entry point.

    Returns:
        int: the status return code
    """
    args = get_args()
    logging.basicConfig(level=get_log_level(args.verbose))

    metricts = []
    ret_code = 0
    config = json.loads(args.config.read_text())

    try:
        tsig = get_tsig(config["dns::tsigs"])
    except ValueError:
        return 1

    logger.debug("Using TSIG keyname: %s", tsig.name)

    for zone_name, zone_config in config["dns::zones"].items():
        zone = None
        zone_metrics = ZoneMetricts(zone_name=zone_name)
        if "signer_policy" not in zone_config:
            logger.warning("Zone %s does not have a signer_policy", zone_name)
            continue
        logger.info("Processing zone: %s", zone_name)
        for server in config["dns::default_masters"]:
            logger.info("Processing master: %s", server)
            zone = axfr(zone_name, server, tsig)
            if zone is not None:
                break
        if zone is None:
            logger.error("Failed to transfer zone %s from any master", zone_name)
            ret_code = 1
            continue
        zone_metrics.zone = zone
        parse_zone(
            zone_metrics,
            ttl_warn=args.ttl_warn,
            ttl_critical=args.ttl_critical,
            days_warn=args.days_warn,
            days_critical=args.days_critical,
        )
        metricts.append(zone_metrics)

    return ret_code


if __name__ == "__main__":
    raise SystemExit(main())
