#!/usr/bin/env python3
"""Check RRSIG expiration times in signed DNS zones."""

import base64
import binascii
import fcntl
import ipaddress
import json
import logging
import os
import time

from argparse import ArgumentParser, ArgumentTypeError, Namespace
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import dns.zone
import dns.query
import dns.name
import dns.rdatatype
import dns.xfr
import dns.tsigkeyring
import dns.tsig
import dns.exception
from prometheus_client import (
    CollectorRegistry,
    Gauge,
    generate_latest,
    write_to_textfile,
)

from pathlib import Path

logger = logging.getLogger(__name__)

PROMETHEUS_METRICS = {
    "dns_rrsig_count": ("Number of RRSIGs in the zone.", ("zone",)),
    "dns_rrsig_expiring_days_count": (
        "Number of unexpired RRSIGs expiring within the specified number of days.",
        ("zone", "days"),
    ),
    "dns_rrsig_expiring_ttl_count": (
        "Number of unexpired RRSIGs expiring within the specified number of TTL periods.",
        ("zone", "ttls"),
    ),
    "dns_rrsig_expired_count": ("Number of expired RRSIGs in the zone.", ("zone",)),
    "dns_rrsig_earliest_expiration_timestamp_seconds": (
        "Earliest RRSIG expiration as a Unix timestamp in seconds.",
        ("zone",),
    ),
    "dns_rrsig_check_success": (
        "Whether the most recent RRSIG check succeeded.",
        ("zone",),
    ),
    "dns_rrsig_check_timestamp_seconds": (
        "Unix timestamp in seconds of the most recent successful RRSIG check.",
        ("zone",),
    ),
}


@dataclass
class Tsig:
    name: str
    data: str
    algo: str
    _keyring: dict[dns.name.Name, bytes] | None = None

    @property
    def keyring(self) -> dict[dns.name.Name, bytes]:
        """Return the decoded TSIG keyring, creating it on first access.

        Returns:
            dict[dns.name.Name, bytes]: Key names mapped to binary secrets
        """
        # Decode the key only once; dnspython expects DNS names and binary secrets.
        if self._keyring is None:
            self._keyring = dns.tsigkeyring.from_text({self.name: self.data})
        return self._keyring


@dataclass
class Config:
    config_path: Path
    zones: list[str]
    servers: list[str]
    tsig: Tsig

    @classmethod
    def from_json_file(cls, config_path: Path) -> "Config":
        """Read and validate a JSON configuration file.

        Arguments:
            config_path (Path): Path to the JSON configuration file

        Returns:
            Config: Configuration containing selected zones, masters and TSIG settings
        """
        config = cls._validate_config(
            json.loads(config_path.read_text(encoding="utf-8"))
        )
        tsig = Tsig(
            name=config["tsig"]["name"],
            data=config["tsig"]["data"],
            algo=config["tsig"]["algo"],
        )
        zones = []
        for zone_name, zone_config in config["zones"].items():
            # Selection depends on the key being present, even if its value is empty.
            if "signer_policy" in zone_config:
                zones.append(zone_name)
            else:
                logger.warning("Zone %s does not have a signer_policy", zone_name)
        return cls(
            config_path=config_path,
            zones=zones,
            servers=config["servers"],
            tsig=tsig,
        )

    @staticmethod
    def _validate_config(config: object) -> dict:
        """Validate the required structure of the DNS monitoring configuration.

        Arguments:
            config (object): Parsed JSON configuration

        Returns:
            dict: The validated configuration
        """
        if not isinstance(config, dict):
            raise ValueError("Configuration must be a JSON object")

        zones = config.get("zones")
        servers = config.get("servers")
        tsig = config.get("tsig")
        if not isinstance(zones, dict):
            raise ValueError("Configuration must contain a zones object")
        if not isinstance(tsig, dict):
            raise ValueError("Configuration must contain a tsig object")
        if (
            not isinstance(servers, list)
            or not servers
            or not all(isinstance(server, str) and server for server in servers)
        ):
            raise ValueError(
                "Configuration must contain a non-empty servers list"
            )
        for zone_name, zone_config in zones.items():
            if not isinstance(zone_name, str) or not isinstance(zone_config, dict):
                raise ValueError(
                    "Every entry in zones must map a zone name to an object"
                )
            try:
                dns.name.from_text(zone_name)
            except dns.exception.DNSException as exc:
                raise ValueError(f"Invalid zone name {zone_name!r}") from exc

        # dnspython's inbound transfer API requires IP addresses, not hostnames.
        for server in servers:
            try:
                ipaddress.ip_address(server)
            except ValueError as exc:
                raise ValueError(f"Invalid master IP address {server!r}") from exc

        name, data, algo = tsig.get("name"), tsig.get("data"), tsig.get("algo")
        if not all(isinstance(value, str) and value for value in (name, data, algo)):
            raise ValueError("TSIG must contain non-empty name, data and algo values")
        try:
            keyname = dns.name.from_text(name)
            algorithm = dns.name.from_text(algo)
            secret = base64.b64decode(data, validate=True)
            if not secret:
                raise ValueError("TSIG secret must not be empty")
            dns.tsig.HMACTSig(secret, algorithm)
        except (
            dns.exception.DNSException,
            ValueError,
            binascii.Error,
            NotImplementedError,
        ) as exc:
            raise ValueError(f"Invalid TSIG key {name!r}: {exc}") from exc
        if keyname == dns.name.root:
            raise ValueError("TSIG key name must not be empty")

        return config


@dataclass
class ZoneMetricsSnapshot:
    checked_at: int
    rrsig_expire_count: int = 0
    rrsig_total_count: int = 0
    rrsig_expiration_min: int | None = None
    rrsig_expiration_max: int | None = None
    expiring_days_counts: dict[int, int] = field(default_factory=dict)
    expiring_ttl_counts: dict[int, int] = field(default_factory=dict)


@dataclass
class ZoneMetrics:
    zone_name: str
    zone: dns.zone.Zone | None = None
    checked: bool = False
    snapshot: ZoneMetricsSnapshot | None = None

    def parse(
        self,
        days_thresholds: Iterable[int],
        ttl_thresholds: Iterable[int],
    ) -> None:
        """Replace the snapshot after successfully scanning the zone.

        Snapshot times are Unix timestamps; extrema are None if no RRSIGs exist.
        Day thresholds are in days and TTL thresholds are multiples of the TTL.
        Expiring counts are cumulative and exclude already expired signatures.

        Arguments:
            days_thresholds (Iterable[int]): Expiration thresholds in days
            ttl_thresholds (Iterable[int]): Expiration thresholds in TTL multiples

        Returns:
            None: The snapshot and check status are updated in place
        """
        self.checked = False
        if self.zone is None:
            raise ValueError(f"No zone available to parse for {self.zone_name}")

        # Build a new snapshot so a failed scan cannot replace the last good one.
        snapshot = ZoneMetricsSnapshot(
            checked_at=int(time.time()),
            expiring_days_counts={value: 0 for value in sorted(set(days_thresholds))},
            expiring_ttl_counts={value: 0 for value in sorted(set(ttl_thresholds))},
        )
        # Iterate all records: filtering by RRSIG alone can miss covered types.
        for _name, ttl, rdata in self.zone.iterate_rdatas():
            if rdata.rdtype != dns.rdatatype.RRSIG:
                continue
            snapshot.rrsig_total_count += 1
            if (
                snapshot.rrsig_expiration_min is None
                or rdata.expiration < snapshot.rrsig_expiration_min
            ):
                snapshot.rrsig_expiration_min = rdata.expiration
            if (
                snapshot.rrsig_expiration_max is None
                or rdata.expiration > snapshot.rrsig_expiration_max
            ):
                snapshot.rrsig_expiration_max = rdata.expiration
            # Both values are Unix seconds; expired signatures are counted separately.
            remaining = rdata.expiration - snapshot.checked_at
            if remaining <= 0:
                snapshot.rrsig_expire_count += 1
            else:
                for days in snapshot.expiring_days_counts:
                    if remaining <= 86400 * days:
                        snapshot.expiring_days_counts[days] += 1
                for ttls in snapshot.expiring_ttl_counts:
                    if remaining <= ttl * ttls:
                        snapshot.expiring_ttl_counts[ttls] += 1
        self.snapshot = snapshot
        self.checked = True

    def add_to_prometheus(self, gauge: Callable[[str], Gauge]) -> None:
        """Add this zone's samples to shared Prometheus gauges.

        Failed checks retain their last successful snapshot, if any. Zones with
        no signatures omit the earliest-expiration sample.

        Arguments:
            gauge (Callable[[str], Gauge]): Retrieve a shared gauge by metric name

        Returns:
            None: Samples are added to the shared gauges
        """
        snapshot = self.snapshot
        if self.checked and snapshot is None:
            raise ValueError(f"Checked zone has no metrics snapshot: {self.zone_name}")
        if snapshot is None:
            gauge("dns_rrsig_check_success").labels(zone=self.zone_name).set(0)
            return
        gauge("dns_rrsig_count").labels(zone=self.zone_name).set(
            snapshot.rrsig_total_count
        )
        for days, count in sorted(snapshot.expiring_days_counts.items()):
            gauge("dns_rrsig_expiring_days_count").labels(
                zone=self.zone_name, days=str(days)
            ).set(count)
        for ttls, count in sorted(snapshot.expiring_ttl_counts.items()):
            gauge("dns_rrsig_expiring_ttl_count").labels(
                zone=self.zone_name, ttls=str(ttls)
            ).set(count)
        gauge("dns_rrsig_expired_count").labels(zone=self.zone_name).set(
            snapshot.rrsig_expire_count
        )
        if snapshot.rrsig_expiration_min is not None:
            gauge("dns_rrsig_earliest_expiration_timestamp_seconds").labels(
                zone=self.zone_name
            ).set(snapshot.rrsig_expiration_min)
        gauge("dns_rrsig_check_success").labels(zone=self.zone_name).set(
            int(self.checked)
        )
        gauge("dns_rrsig_check_timestamp_seconds").labels(zone=self.zone_name).set(
            snapshot.checked_at
        )

    def to_prometheus(self) -> str:
        """Return a complete Prometheus text exposition for this zone.

        For multiple zones in one textfile, use prometheus_text() instead.

        Returns:
            str: Prometheus text exposition for this zone
        """
        return prometheus_text([self])


def prometheus_registry(zones: Iterable[ZoneMetrics]) -> CollectorRegistry:
    """Build a registry containing metrics for the given zones.

    An unchecked or failed zone reports success 0. If a previous snapshot exists,
    its counts and successful-check timestamp are retained; otherwise those
    samples are omitted. Empty zones omit the earliest-expiration sample.

    Arguments:
        zones (Iterable[ZoneMetrics]): Zone results to include

    Returns:
        CollectorRegistry: Registry containing the zone metrics
    """
    registry = CollectorRegistry()
    gauges: dict[str, Gauge] = {}

    # Register each metric family once, and only when a zone has a sample for it.
    def gauge(name: str) -> Gauge:
        """Get or create a gauge in the shared registry.

        Arguments:
            name (str): Name of a metric in PROMETHEUS_METRICS

        Returns:
            Gauge: Shared gauge for the metric
        """
        if name not in gauges:
            help_text, labels = PROMETHEUS_METRICS[name]
            gauges[name] = Gauge(name, help_text, labels, registry=registry)
        return gauges[name]

    seen_zones: set[str] = set()
    for zone in zones:
        if zone.zone_name in seen_zones:
            raise ValueError(f"Duplicate zone in Prometheus output: {zone.zone_name}")
        seen_zones.add(zone.zone_name)
        zone.add_to_prometheus(gauge)
    return registry


def prometheus_text(zones: Iterable[ZoneMetrics]) -> str:
    """Render zones as a single Prometheus textfile, grouping metric families.

    Arguments:
        zones (Iterable[ZoneMetrics]): Zone results to include

    Returns:
        str: Prometheus text exposition for the zones
    """
    return generate_latest(prometheus_registry(zones)).decode("utf-8")


def positive_int(value: str) -> int:
    """Parse a positive integer for an argparse option.

    Arguments:
        value (str): Command-line value to parse

    Returns:
        int: The parsed positive integer
    """
    try:
        result = int(value)
    except ValueError as exc:
        raise ArgumentTypeError(f"{value!r} is not an integer") from exc
    if result < 1:
        raise ArgumentTypeError(f"{value!r} must be a positive integer")
    return result


def get_args() -> Namespace:
    """Parse and return the arguments.

    Returns:
        Namespace: The parsed argument namespace
    """
    parser = ArgumentParser(description=__doc__)
    parser.add_argument(
        "--days-threshold",
        action="append",
        type=positive_int,
        metavar="DAYS",
        help="count unexpired signatures expiring within DAYS; repeatable (default: 2, 3)",
    )
    parser.add_argument(
        "--ttl-threshold",
        action="append",
        type=positive_int,
        metavar="TTLS",
        help="count unexpired signatures expiring within TTLS times their TTL; repeatable (default: 1, 2)",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default="/usr/local/etc/zone_monitor/rrsig_check.json",
    )
    parser.add_argument(
        "--textfile-dir",
        type=Path,
        default="/var/lib/prometheus/node-exporter",
        help="directory for Prometheus textfiles (default: %(default)s)",
    )
    parser.add_argument(
        "--lock-file",
        type=Path,
        default="/tmp/rrsig_check.lock",
        help="shared lock file for this check (default: %(default)s)",
    )
    parser.add_argument(
        "--transfer-timeout",
        type=positive_int,
        default=10,
        metavar="SECONDS",
        help="per-response transfer timeout (default: %(default)s)",
    )
    parser.add_argument(
        "--transfer-lifetime",
        type=positive_int,
        default=120,
        metavar="SECONDS",
        help="maximum duration of each transfer (default: %(default)s)",
    )
    parser.add_argument(
        "--run-timeout",
        type=positive_int,
        default=600,
        metavar="SECONDS",
        help="overall transfer deadline (default: %(default)s)",
    )
    parser.add_argument(
        "-P",
        "--prometheus",
        action="store_true",
        help="write metrics for the node_exporter textfile collector",
    )
    parser.add_argument("-v", "--verbose", action="count", default=0)
    args = parser.parse_args()

    # Explicit thresholds replace defaults; sorting and deduplication stabilize output.
    args.days_threshold = sorted(set(args.days_threshold or [2, 3]))
    args.ttl_threshold = sorted(set(args.ttl_threshold or [1, 2]))

    return args


def get_log_level(args_level: int) -> int:
    """Convert an integer to a logging log level.

    Arguments:
        args_level (int): Number of verbosity flags

    Returns:
        int: The corresponding logging level
    """
    return {
        0: logging.ERROR,
        1: logging.WARN,
        2: logging.INFO,
        3: logging.DEBUG,
    }.get(args_level, logging.DEBUG)


def axfr(
    zone_name: str, server: str, tsig: Tsig, *, timeout: float, lifetime: float
) -> dns.zone.Zone:
    """Perform an AXFR for the given zone and master using the provided TSIG keyring.

    Arguments:
        zone_name (str): The zone to transfer
        server (str): IP address of the master server to query
        tsig (Tsig): The TSIG key for authentication
        timeout (float): Timeout in seconds for each response
        lifetime (float): Maximum transfer duration in seconds

    Returns:
        dns.zone.Zone: The transferred zone
    """
    logger.info("Performing AXFR for zone %s from master %s", zone_name, server)
    zone = dns.zone.Zone(zone_name, relativize=False)
    # A query without a serial requests a full AXFR rather than an incremental IXFR.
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
        timeout=timeout,
        lifetime=lifetime,
    )
    return zone


def write_run_status(
    directory: Path, success: bool, selected_zones: int | None
) -> None:
    """Write run status independently of the zone metrics textfile.

    Arguments:
        directory (Path): Directory for the run status textfile
        success (bool): Whether the run succeeded
        selected_zones (int | None): Number selected, or None if unknown

    Returns:
        None: Run status is written to the textfile
    """
    registry = CollectorRegistry()
    Gauge(
        "dns_rrsig_run_success",
        "Whether the most recent RRSIG monitoring run succeeded.",
        registry=registry,
    ).set(int(success))
    Gauge(
        "dns_rrsig_run_timestamp_seconds",
        "Unix timestamp in seconds when the most recent RRSIG run completed.",
        registry=registry,
    ).set(time.time())
    # A configuration error leaves the number of selected zones unknown, not zero.
    if selected_zones is not None:
        Gauge(
            "dns_rrsig_run_selected_zones",
            "Number of zones selected by the most recent RRSIG run.",
            registry=registry,
        ).set(selected_zones)
    write_to_textfile(str(directory / "rrsig_check_run.prom"), registry)


def check_zone(
    zone_name: str, config: Config, args: Namespace, deadline: float
) -> ZoneMetrics:
    """Transfer and scan one zone, trying each master until one succeeds.

    Arguments:
        zone_name (str): Zone to check
        config (Config): Master servers and TSIG settings
        args (Namespace): Transfer timeouts and expiration thresholds
        deadline (float): Monotonic deadline for the run

    Returns:
        ZoneMetrics: Checked metrics, or an unchecked result if transfer failed
    """
    zone_metrics = ZoneMetrics(zone_name=zone_name)
    logger.info("Processing zone: %s", zone_name)
    for server in config.servers:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            logger.error("Run deadline reached before transferring zone %s", zone_name)
            break
        logger.info("Processing master: %s", server)
        try:
            zone_metrics.zone = axfr(
                zone_name,
                server,
                config.tsig,
                timeout=min(args.transfer_timeout, remaining),
                lifetime=min(args.transfer_lifetime, remaining),
            )
            break
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            # Continue with the next master; parse only after a successful transfer.
            logger.warning(
                "AXFR for zone %s from master %s failed: %s",
                zone_name,
                server,
                exc,
            )
    if zone_metrics.zone is None:
        logger.error("Failed to transfer zone %s from any master", zone_name)
        return zone_metrics
    try:
        zone_metrics.parse(
            days_thresholds=args.days_threshold,
            ttl_thresholds=args.ttl_threshold,
        )
    finally:
        # Retain the snapshot, not the potentially large transferred zone.
        zone_metrics.zone = None
    return zone_metrics


def write_metrics(
    directory: Path, metrics: Iterable[ZoneMetrics], success: bool, selected_zones: int
) -> bool:
    """Write zone metrics and run status to separate Prometheus textfiles.

    Arguments:
        directory (Path): Directory for the textfiles
        metrics (Iterable[ZoneMetrics]): Zone results to export
        success (bool): Whether the checks succeeded
        selected_zones (int): Number of zones selected for checking

    Returns:
        bool: True if both textfiles were written successfully
    """
    path = directory / "rrsig_check.prom"
    written = True
    # The two files are written independently; status reflects a zone-file failure.
    try:
        write_to_textfile(str(path), prometheus_registry(metrics))
    except OSError as exc:
        logger.error("Failed to write Prometheus textfile %s: %s", path, exc)
        written = False
    try:
        write_run_status(directory, success and written, selected_zones)
    except OSError as exc:
        logger.error("Failed to write Prometheus run status: %s", exc)
        written = False
    return written


def run_check(args: Namespace) -> int:
    """Transfer and scan the configured zones, then write requested metrics.

    Arguments:
        args (Namespace): Parsed command-line options

    Returns:
        int: Zero on success, or one if a check or write fails
    """
    # Monotonic time is unaffected by wall-clock adjustments during the run.
    deadline = time.monotonic() + args.run_timeout
    try:
        config = Config.from_json_file(args.config)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        logger.error("Invalid configuration: %s", exc)
        if args.prometheus:
            try:
                # Preserve the previous zone metrics while reporting the failed run.
                write_run_status(args.textfile_dir, False, None)
            except OSError as write_exc:
                logger.error("Failed to write Prometheus run status: %s", write_exc)
        return 1

    metrics: list[ZoneMetrics] = []
    success = True
    for zone_name in config.zones:
        zone_metrics = check_zone(zone_name, config, args, deadline)
        if args.prometheus:
            # Keep failures too, so they export a per-zone success value of zero.
            metrics.append(zone_metrics)
        if not zone_metrics.checked:
            success = False

    if args.prometheus and not write_metrics(
        args.textfile_dir, metrics, success, len(config.zones)
    ):
        success = False
    return 0 if success else 1


def main() -> int:
    """Run the check while holding a non-blocking, process-wide lock.

    Returns:
        int: Zero on success, or one if the lock or check fails
    """
    args = get_args()
    logging.basicConfig(level=get_log_level(args.verbose))
    # Path.open() cannot set O_NOFOLLOW or the 0o600 creation mode.
    try:
        fd = os.open(args.lock_file, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        logger.error("Failed to acquire RRSIG check lock %s: %s", args.lock_file, exc)
        return 1
    # Keep the lock file and descriptor for the whole run; closing releases the lock.
    with os.fdopen(fd, "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            logger.error("Another RRSIG check holds lock %s", args.lock_file)
            return 1
        except OSError as exc:
            logger.error(
                "Failed to acquire RRSIG check lock %s: %s", args.lock_file, exc
            )
            return 1
        return run_check(args)


if __name__ == "__main__":
    raise SystemExit(main())
