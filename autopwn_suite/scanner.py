# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
from dataclasses import dataclass
from ipaddress import ip_address
from multiprocessing import Event, Process
from socket import AF_INET, AF_INET6, SOCK_DGRAM, socket
from time import monotonic, sleep

from rich import box
from rich.table import Table

from autopwn_suite.logger import banner, console_safe
from autopwn_suite.nmap_backend import PortScanner
from autopwn_suite.nmap_progress import ScanCancelled, scan_with_progress
from autopwn_suite.text import printable
from autopwn_suite.utils import ScanMode, ScanType, is_root


@dataclass()
class TargetInfo:
    mac: str = "Unknown"
    vendor: str = "Unknown"
    os: str = "Unknown"
    os_accuracy: int = 0
    os_type: str = "Unknown"

    def colored(self) -> str:

        return (
            f"[yellow]MAC Address :[/yellow] {console_safe(self.mac)}\n"
            + f"[yellow]Vendor :[/yellow] {console_safe(self.vendor)}\n"
            + f"[yellow]OS :[/yellow] {console_safe(self.os)}\n"
            + f"[yellow]Accuracy :[/yellow] {console_safe(self.os_accuracy)}\n"
            + f"[yellow]Type :[/yellow] {console_safe(self.os_type[:20])}\n"
        )

    def __str__(self) -> str:
        return (
            f"MAC Address : {self.mac}"
            + f" Vendor : {self.vendor}\n"
            + f"OS : {self.os}"
            + f" Accuracy : {self.os_accuracy}"
            + f" Type : {self.os_type}"
            + "\n"
        )


# A router that answers within a millisecond makes Nmap wait only 100 ms for every other address, and a Wi-Fi device in
# power saving often takes longer. The minimum rate keeps the longer wait from slowing down a mostly empty network.
DISCOVERY_WAIT = " --min-rtt-timeout 500ms --min-rate 100"


def RequestedNames(host) -> list[str]:
    """The hostnames of a host of an Nmap result that the user asked for. A PTR name is left out: whoever runs the
    address chooses it, so it must not decide where requests go."""
    names = [entry.get("name") for entry in host.get("hostnames") or [] if entry.get("type") == "user"]
    return list(dict.fromkeys(name for name in names if name))


def _excluding(exclude) -> dict:
    return {"exclude": exclude} if exclude else {}


def _hosts_up(nm, names) -> list:
    """The addresses that are up. `names`, if given, receives the requested hostnames of each: the port scan runs on
    the address, so its result no longer has them."""
    hosts = nm.all_hosts(up_only=True)
    if names is not None:
        for host in hosts:
            names[host] = RequestedNames(nm[host])
    return hosts


# do a ping scan using nmap
def TestPing(target, mode=ScanMode.Normal, *, offline=False, progress=None, should_stop=None, names=None, exclude=()) -> list:
    nm = PortScanner()
    if isinstance(target, list):
        target = " ".join(target)
    if mode == ScanMode.Evade and is_root():
        arguments = "-sn -T 2 -f -g 53 --data-length 10"
    else:
        arguments = "-sn" + DISCOVERY_WAIT
    arguments += " -n" if offline else ""
    if progress is not None:
        scan_with_progress(nm, target, arguments, progress, should_stop, **_excluding(exclude))
    else:
        nm.scan(hosts=target, arguments=arguments, **_excluding(exclude))

    return _hosts_up(nm, names)


# do a arp scan using nmap
def TestArp(target, mode=ScanMode.Normal, *, offline=False, progress=None, should_stop=None, names=None, exclude=()) -> list:
    nm = PortScanner()
    if isinstance(target, list):
        target = " ".join(target)
    if mode == ScanMode.Evade:
        arguments = "-sn -PR -T 2 -f -g 53 --data-length 10"
    else:
        arguments = "-sn -PR" + DISCOVERY_WAIT
    arguments += " -n" if offline else ""
    if progress is not None:
        scan_with_progress(nm, target, arguments, progress, should_stop, **_excluding(exclude))
    else:
        nm.scan(hosts=target, arguments=arguments, **_excluding(exclude))

    return _hosts_up(nm, names)


def nmap_seconds(value) -> str:
    """A time for an Nmap option. Nmap refuses a bare number of 10000 or more, so seconds get their unit; a value that
    already has one, such as "15s" or "5m", stays as it is."""
    text = str(value)
    return text if text[-1:].isalpha() else f"{text}s"


# run a port scan on target using nmap
class PortScanFailed(SystemExit):
    """Nmap could not scan a target. Uncaught it still ends the run with the message and status 1; the CLI
    catches it to scan the remaining targets, and raises it again after the last one."""


def PortScan(
    target,
    log,
    scanspeed=5,
    host_timeout=240,
    mode=ScanMode.Normal,
    customflags="",
    *, os_detection=True, progress=None, should_stop=None, exclude=(),
) -> PortScanner:

    log.logger("info", _("Scanning {target} for open ports ...").format(target=target))

    nm = PortScanner()
    # If customflags already specifies a scan technique (-sS, -sU, -sT, etc.),
    # don't add the default -sS so the techniques don't conflict.
    import re as _re
    _has_scan_type = bool(_re.search(r'-s[STAUWMNFX]', customflags))
    default_scan = [] if _has_scan_type else ["-sS"]
    # The caller decides whether OS detection runs: the dashboard passes its checkbox, and the CLI passes True, which
    # keeps the -O it has always run as root. A "-O" that customflags carries is taken out here and added back below
    # only when it was asked for, so one setting runs the option once instead of leaving it on with the setting off.
    os_flag = _re.compile(r'(?<!\S)-O(?!\S)')
    os_scan = ["-O"] if os_detection else []
    try:
        if is_root():
            customflags = os_flag.sub("", customflags)
            base_flags = default_scan + [
                "-sV",
                "--host-timeout",
                nmap_seconds(host_timeout),
                "-Pn",
                *os_scan,
                "-T",
                str(scanspeed),
            ]
            if mode == ScanMode.Evade:
                base_flags += ["-f", "-g", "53", "--data-length", "10"]
            arguments = " ".join(base_flags + [customflags])
        else:
            # The dashboard always sends a scan technique and may send -O; Nmap refuses
            # both without raw-socket privileges. -sT is Nmap's unprivileged default.
            raw_socket_flag = _re.compile(r'(?<!\S)(?:-O|-s[SAWMNFX])(?!\S)')
            dropped = raw_socket_flag.findall(customflags)
            if dropped:
                log.logger("warning", _("Not running as root; dropping {flags}, which need raw-socket privileges.").format(flags=', '.join(dropped)))
                customflags = raw_socket_flag.sub("", customflags)
            arguments = " ".join(
                [
                    "-sV",
                    "--host-timeout",
                    nmap_seconds(host_timeout),
                    "-Pn",
                    "-T",
                    str(scanspeed),
                    customflags,
                ]
            )
        if progress is not None:
            scan_with_progress(nm, target, arguments, progress, should_stop, **_excluding(exclude))
        else:
            nm.scan(hosts=target, arguments=arguments, **_excluding(exclude))
    except ScanCancelled:
        raise
    except ValueError as e:  # a target or option that validation refused: nothing was scanned
        raise SystemExit(_("Error: {error}").format(error=printable(str(e), multiline=True))) from e
    except Exception as e:
        raise PortScanFailed(_("Error: {error}").format(error=printable(str(e), multiline=True))) from e
    else:
        return nm


def CreateNoise(target, offline=False, stop=None) -> None:
    nm = PortScanner()
    # Terminating this process would not stop its Nmap child, so the parent sets `stop` instead.
    should_stop = stop.is_set if stop is not None else None
    while True:
        try:
            if is_root():
                nm.scan(hosts=target, arguments="-A -T 5 -D RND:10" + (" -n" if offline else ""), should_stop=should_stop)
            else:
                nm.scan(hosts=target, arguments="-A -T 5" + (" -n" if offline else ""), should_stop=should_stop)
        except ScanCancelled:
            return
        except KeyboardInterrupt:
            raise SystemExit(_("Ctr+C, aborting.")) from None
        else:
            break


# Every noise host costs a Python process and an `nmap -A -T 5`, so a large network is sampled.
MAX_NOISE_HOSTS = 32
NOISE_STOP_GRACE = 5


def NoiseScan(target, log, console, scantype=ScanType.ARP, noisetimeout=None, *, offline=False, exclude=()) -> None:
    banner(_("Creating noise..."), "green", console)

    options = {**({"offline": True} if offline else {}), **_excluding(exclude)}
    Uphosts = TestPing(target, **options)
    if scantype == ScanType.ARP:
        if is_root():
            Uphosts = TestArp(target, **options)

    if not Uphosts:
        log.logger("warning", _("No hosts found for noise scan."))
        raise SystemExit(1)

    if len(Uphosts) > MAX_NOISE_HOSTS:
        log.logger("warning", _("Creating noise on the first {limit} of {count} hosts.").format(limit=MAX_NOISE_HOSTS, count=len(Uphosts)))
        Uphosts = Uphosts[:MAX_NOISE_HOSTS]

    stop = Event()
    NoisyProcesses = []
    try:
        with console.status(_("Creating noise ..."), spinner="line"):
            for host in Uphosts:
                log.logger("info", _("Started creating noise on {host}...").format(host=host))
                P = Process(target=CreateNoise, args=(host, offline, stop))
                P.start()
                NoisyProcesses.append(P)

            if noisetimeout:
                sleep(noisetimeout)
            else:
                while True:
                    sleep(1)

        log.logger("info", _("Noise scan complete!"))
        raise SystemExit
    except KeyboardInterrupt:
        log.logger("error", _("Noise scan interrupted!"))
        raise SystemExit from None
    finally:
        # Terminating a child would leave its Nmap running, so ask the children to end their own Nmap first.
        stop.set()
        deadline = monotonic() + NOISE_STOP_GRACE
        for P in NoisyProcesses:
            P.join(timeout=max(0.0, deadline - monotonic()))
        for P in NoisyProcesses:
            if P.is_alive():
                P.terminate()
                P.join(timeout=2)


def DiscoverHosts(target, console, scantype=ScanType.ARP, mode=ScanMode.Normal, *, offline=False, progress=None, should_stop=None, names=None, exclude=()) -> list:
    if isinstance(target, list):
        banner(
            _("Scanning {count} target(s) using {scantype} scan ...").format(
                count=len(target), scantype=scantype.name
            ),
            "green",
            console,
        )
    else:
        banner(
            _("Scanning {target} using {scantype} scan ...").format(
                target=target, scantype=scantype.name
            ),
            "green",
            console,
        )

    scan = TestArp if scantype == ScanType.ARP else TestPing
    return scan(target, mode, offline=offline, progress=progress, should_stop=should_stop, names=names, **_excluding(exclude))


def InitHostInfo(target_key) -> TargetInfo:
    try:
        mac = target_key["addresses"]["mac"]
    except (KeyError, IndexError):
        mac = "Unknown"

    try:
        vendors = target_key["vendor"]
        if isinstance(vendors, dict):
            vendor = vendors.get(mac) or next(iter(vendors.values()), "Unknown")
        else:
            vendor = vendors[0]
    except (KeyError, IndexError, TypeError):
        vendor = "Unknown"

    try:
        os = target_key["osmatch"][0]["name"]
    except (KeyError, IndexError):
        os = "Unknown"

    try:
        os_accuracy = target_key["osmatch"][0]["accuracy"]
    except (KeyError, IndexError):
        os_accuracy = "Unknown"

    try:
        os_type = target_key["osmatch"][0]["osclass"][0]["type"]
    except (KeyError, IndexError):
        os_type = "Unknown"

    return TargetInfo(
        mac=mac,
        vendor=vendor,
        os=os,
        os_accuracy=os_accuracy,
        os_type=os_type,
    )


def InitPortInfo(port) -> tuple[str, str, str, str]:
    return tuple(port.get(key) or "Unknown" for key in ("state", "name", "product", "version"))


def ResolveScanHosts(nm, target=None) -> list[str]:
    """Resolve a requested hostname/range to the host keys Nmap returned."""
    if target is not None:
        try:
            nm[target]
        except KeyError:
            pass
        else:
            return [target]
    return list(nm.all_hosts())


def HostTimedOut(host) -> bool:
    """Whether Nmap gave up on this host at --host-timeout, so its ports may be incomplete."""
    return str(host.get("timedout", "false")).lower() == "true"


def _is_own_address(address: str) -> bool:
    """Whether this machine has the address: a socket can be bound to it. Linux also binds a broadcast address, but
    refuses to connect to it. Nothing is sent. Nmap's reason does not tell: with -Pn it is "user-set" for every host
    that was not probed, such as one outside the local network. An empty or unspecified address would bind the socket
    to every interface, so it is refused."""
    try:
        own = ip_address(address)
        if own.is_unspecified:
            return False
        with socket(AF_INET6 if own.version == 6 else AF_INET, SOCK_DGRAM) as probe:
            probe.bind((str(own), 0))
            probe.connect(probe.getsockname())
    except (OSError, ValueError):
        return False
    return True


def AnalyseScanResults(nm, log, console, target=None) -> list:
    """
    Analyse and print scan results.
    """
    HostArray = []
    hosts = ResolveScanHosts(nm, target)
    if not hosts:
        target_label = target or "scan"
        log.logger("warning", _("Target {target} seems to be offline.").format(target=target_label))
        return []
    if target is None or hosts != [target]:
        for host in hosts:
            HostArray.extend(AnalyseScanResults(nm, log, console, host))
        return HostArray

    CurrentTargetInfo = InitHostInfo(nm[target])

    if _is_own_address(target):
        log.logger("info", _("Target {target} seems to be us.").format(target=target))

    try:
        tcp_ports = nm[target]["tcp"]
    except KeyError:
        tcp_ports = {}
    try:
        udp_ports = nm[target]["udp"]
    except KeyError:
        udp_ports = {}

    timed_out = HostTimedOut(nm[target])
    if timed_out:
        log.logger("warning", _("Nmap timed out on {target}; port coverage is incomplete.").format(target=target))

    if len(tcp_ports) == 0 and len(udp_ports) == 0:
        if not timed_out:
            log.logger("warning", _("Target {target} seems to have no open ports.").format(target=target))
        return HostArray

    banner(_("Portscan results for {target}").format(target=target), "green", console)

    # A routed target has no MAC address; its detected OS is still shown.
    if not (CurrentTargetInfo.mac == "Unknown" and CurrentTargetInfo.os == "Unknown"):
        console.print(CurrentTargetInfo.colored(), justify="center")

    table = Table(box=box.MINIMAL)

    table.add_column(_("Port"), style="cyan")
    table.add_column(_("State"), style="white")
    table.add_column(_("Service"), style="blue")
    table.add_column(_("Product"), style="red")
    table.add_column(_("Version"), style="purple")

    for port, data in tcp_ports.items():
        state, service, product, version = InitPortInfo(data)
        table.add_row(str(port), console_safe(state), console_safe(service), console_safe(product), console_safe(version))

        if state == "open":
            HostArray.insert(len(HostArray), [target, port, service, product, version])

    for port, data in udp_ports.items():
        state, service, product, version = InitPortInfo(data)
        table.add_row(f"{port}/udp", console_safe(state), console_safe(service), console_safe(product), console_safe(version))
        if state == "open":
            HostArray.append([target, port, service, product, version, "udp"])

    console.print(table, justify="center")

    return HostArray
