# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""
Unit tests for the scanner module.
"""
import threading
from unittest.mock import MagicMock, call, patch

import pytest

from autopwn_suite.nmap_backend import PortScanner
from autopwn_suite.nmap_progress import ScanCancelled
from autopwn_suite.scanner import (
    MAX_NOISE_HOSTS,
    AnalyseScanResults,
    CreateNoise,
    DiscoverHosts,
    InitHostInfo,
    InitPortInfo,
    NoiseScan,
    PortScan,
    PortScanFailed,
    TargetInfo,
    TestArp,
    TestPing,
    _is_own_address,
)
from autopwn_suite.utils import ScanMode, ScanType


@pytest.fixture
def mock_port_scanner():
    """Fixture for the project's Nmap adapter."""
    with patch("autopwn_suite.scanner.PortScanner") as mock_scanner_class:
        mock_instance = MagicMock()
        mock_scanner_class.return_value = mock_instance
        yield mock_instance


@pytest.mark.unit
class TestDiscoveryFunctions:
    """Tests for host discovery functions like TestPing and TestArp."""

    def test_test_ping_normal_mode(self, mock_port_scanner):
        """Verify TestPing calls nmap with correct arguments in normal mode."""
        target = "192.168.1.1"
        mock_port_scanner.all_hosts.return_value = [target]

        hosts = TestPing(target)

        mock_port_scanner.scan.assert_called_once_with(hosts=target, arguments="-sn --min-rtt-timeout 500ms --min-rate 100")
        assert hosts == [target]

    def test_arp_discovery_waits_for_devices_that_answer_slowly(self, mock_port_scanner):
        """Without the wait Nmap gives up after 100 ms on a network with a fast router (issue 254)."""
        TestArp("192.0.2.0/24")

        mock_port_scanner.scan.assert_called_once_with(hosts="192.0.2.0/24", arguments="-sn -PR --min-rtt-timeout 500ms --min-rate 100")

    @patch("autopwn_suite.scanner.is_root", return_value=True)
    def test_test_arp_evade_mode(self, mock_is_root, mock_port_scanner):
        """Verify TestArp calls nmap with correct arguments in evade mode."""
        target = "192.168.1.0/24"
        TestArp(target, mode=ScanMode.Evade)

        mock_port_scanner.scan.assert_called_once_with(
            hosts=target, arguments="-sn -PR -T 2 -f -g 53 --data-length 10"
        )

    @patch("autopwn_suite.scanner.TestArp")
    @patch("autopwn_suite.scanner.TestPing")
    def test_discover_hosts_uses_arp(self, mock_test_ping, mock_test_arp):
        """Verify DiscoverHosts calls TestArp when specified."""
        target = "192.168.1.0/24"
        mock_console = MagicMock()
        DiscoverHosts(target, mock_console, scantype=ScanType.ARP)

        mock_test_arp.assert_called_once()
        mock_test_ping.assert_not_called()


@pytest.mark.unit
class TestPortScan:
    """Tests for the PortScan function."""

    @patch("autopwn_suite.scanner.is_root", return_value=True)
    def test_port_scan_as_root(self, mock_is_root, mock_port_scanner):
        """Verify PortScan uses sudo arguments when run as root."""
        target = "127.0.0.1"
        mock_log = MagicMock()

        PortScan(target, mock_log, scanspeed=4, customflags="-A")

        # Note: The arguments are joined with spaces, so we check for substrings.
        kwargs = mock_port_scanner.scan.call_args.kwargs
        assert "-sS" in kwargs["arguments"]
        assert "-O" in kwargs["arguments"]
        assert "-T 4" in kwargs["arguments"]
        assert "-A" in kwargs["arguments"]

    @patch("autopwn_suite.scanner.is_root", return_value=False)
    def test_port_scan_as_non_root(self, mock_is_root, mock_port_scanner):
        """Verify PortScan does not use sudo arguments when not root."""
        target = "127.0.0.1"
        mock_log = MagicMock()

        PortScan(target, mock_log)

        kwargs = mock_port_scanner.scan.call_args.kwargs
        assert "-sS" not in kwargs["arguments"]
        assert "-O" not in kwargs["arguments"]

    @pytest.mark.parametrize("root", [True, False])
    @pytest.mark.parametrize("host_timeout, argument", [(240, "240s"), (10000, "10000s"), (0, "0s"), ("15s", "15s"), ("3h", "3h")])
    def test_port_scan_gives_the_host_timeout_a_unit(self, mock_port_scanner, root, host_timeout, argument):
        """Nmap refuses a bare number of 10000 or more, so such a host timeout made every scan fail (#181)."""
        with patch("autopwn_suite.scanner.is_root", return_value=root):
            PortScan("127.0.0.1", MagicMock(), host_timeout=host_timeout)

        arguments = mock_port_scanner.scan.call_args.kwargs["arguments"].split()
        assert arguments[arguments.index("--host-timeout") + 1] == argument

    @pytest.mark.parametrize("technique", ["-sS", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX"])
    @patch("autopwn_suite.scanner.is_root", return_value=False)
    def test_port_scan_as_non_root_drops_raw_socket_flags_from_customflags(self, mock_is_root, mock_port_scanner, technique):
        """The dashboard always sends a scan technique and may send -O; Nmap refuses both without root."""
        mock_log = MagicMock()

        PortScan("127.0.0.1", mock_log, customflags=f"{technique} -p 22,80 --version-intensity 5 -O")

        arguments = mock_port_scanner.scan.call_args.kwargs["arguments"].split()
        assert technique not in arguments and "-O" not in arguments
        assert "-sV" in arguments and "-p" in arguments and "22,80" in arguments
        assert "--version-intensity" in arguments and "5" in arguments
        mock_log.logger.assert_called_with(
            "warning", f"Not running as root; dropping {technique}, -O, which need raw-socket privileges."
        )

    @pytest.mark.parametrize("flags", ["-sT -p 80", "-sU", "-sV --osscan-guess", ""])
    @patch("autopwn_suite.scanner.is_root", return_value=False)
    def test_port_scan_as_non_root_leaves_other_flags_alone(self, mock_is_root, mock_port_scanner, flags):
        mock_log = MagicMock()

        PortScan("127.0.0.1", mock_log, customflags=flags)

        assert mock_port_scanner.scan.call_args.kwargs["arguments"].endswith(f" {flags}")
        mock_log.logger.assert_called_once_with("info", "Scanning 127.0.0.1 for open ports ...")

    @patch("autopwn_suite.scanner.is_root", return_value=True)
    def test_port_scan_as_root_keeps_customflags_verbatim(self, mock_is_root, mock_port_scanner):
        mock_log = MagicMock()

        PortScan("127.0.0.1", mock_log, customflags="-sA -p 80")

        arguments = mock_port_scanner.scan.call_args.kwargs["arguments"].split()
        assert arguments.count("-sA") == 1 and arguments.count("-p") == 1
        assert arguments.count("-O") == 1  # the scanner's own, added because os_detection defaults to True
        mock_log.logger.assert_called_once_with("info", "Scanning 127.0.0.1 for open ports ...")

    @patch("autopwn_suite.scanner.is_root", return_value=True)
    def test_os_detection_runs_only_when_the_caller_asks_for_it(self, mock_is_root, mock_port_scanner):
        """The dashboard passes its checkbox; an unchecked box left the scanner's -O in the command line."""
        mock_log = MagicMock()

        PortScan("127.0.0.1", mock_log, os_detection=False)

        arguments = mock_port_scanner.scan.call_args.kwargs["arguments"].split()
        assert "-O" not in arguments

    @patch("autopwn_suite.scanner.is_root", return_value=True)
    def test_os_detection_runs_once_even_when_customflags_carry_it(self, mock_is_root, mock_port_scanner):
        """A "-O" in customflags is the same option, not a second one: the command line carries exactly one."""
        mock_log = MagicMock()

        PortScan("127.0.0.1", mock_log, customflags="-sA -O", os_detection=True)

        arguments = mock_port_scanner.scan.call_args.kwargs["arguments"].split()
        assert arguments.count("-O") == 1

    @patch("autopwn_suite.scanner.is_root", return_value=True)
    def test_a_customflags_os_flag_is_dropped_when_os_detection_is_off(self, mock_is_root, mock_port_scanner):
        """Otherwise a caller that turns OS detection off would still send the probes with a -O in customflags."""
        mock_log = MagicMock()

        PortScan("127.0.0.1", mock_log, customflags="-sA -O -p 80", os_detection=False)

        arguments = mock_port_scanner.scan.call_args.kwargs["arguments"].split()
        assert "-O" not in arguments
        assert "-sA" in arguments and "-p" in arguments and "80" in arguments


@pytest.mark.unit
@pytest.mark.parametrize("failure, raised", [(RuntimeError("Nmap scan failed"), PortScanFailed),
                                             (ValueError("Nmap target must not look like an option"), SystemExit)])
def test_port_scan_tells_a_failed_scan_from_a_refused_target(mock_port_scanner, failure, raised):
    """The CLI saves the recorded output after a failed scan; a refused target ends the run as before."""
    mock_port_scanner.scan.side_effect = failure
    with patch("autopwn_suite.scanner.is_root", return_value=False), pytest.raises(SystemExit) as stopped:
        PortScan("192.0.2.10", MagicMock())
    assert type(stopped.value) is raised and stopped.value.code == f"Error: {failure}"


@pytest.mark.unit
class TestResultParsing:
    """Tests for functions that parse nmap results."""

    def test_init_host_info_full_data(self, mock_nmap_result):
        """Verify InitHostInfo parses a complete nmap result."""
        target_key = mock_nmap_result["scan"]["192.168.1.1"]
        # Add some OS data to the mock
        target_key["vendor"] = ["TestVendor"]
        target_key["osmatch"] = [
            {
                "name": "Linux 5.4",
                "accuracy": "100",
                "osclass": [{"type": "general purpose"}],
            }
        ]

        info = InitHostInfo(target_key)

        assert isinstance(info, TargetInfo)
        assert info.vendor == "TestVendor"
        assert info.os == "Linux 5.4"

    def test_init_host_info_missing_data(self):
        """Verify InitHostInfo handles missing keys gracefully."""
        info = InitHostInfo({})  # Empty dictionary
        assert info.mac == "Unknown"
        assert info.vendor == "Unknown"
        assert info.os == "Unknown"

    def test_init_port_info_full_data(self):
        """Verify InitPortInfo parses a complete port data dictionary."""
        port_data = {
            "state": "open",
            "name": "http",
            "product": "Apache httpd",
            "version": "2.4.41",
        }
        state, service, product, version = InitPortInfo(port_data)
        assert state == "open"
        assert service == "http"
        assert product == "Apache httpd"
        assert version == "2.4.41"

    def test_init_port_info_partial_data(self):
        """Verify InitPortInfo handles empty strings and falls back to 'Unknown'."""
        port_data = {"state": "open", "name": "http", "product": "", "version": ""}
        state, service, product, version = InitPortInfo(port_data)
        assert state == "open"
        assert service == "http"
        assert product == "Unknown"
        assert version == "Unknown"

    def test_analyse_scan_results_host_offline(self, mock_rich_console):
        """Verify it handles an offline host (KeyError) gracefully."""
        mock_log = MagicMock()
        mock_scanner_obj = MagicMock()
        mock_scanner_obj.__getitem__.side_effect = KeyError

        host_array = AnalyseScanResults(mock_scanner_obj, mock_log, mock_rich_console, "192.168.1.99")

        assert host_array == []
        mock_log.logger.assert_called_with("warning", "Target 192.168.1.99 seems to be offline.")

    def test_analyse_scan_results_no_open_ports(self, mock_nmap_result, mock_rich_console):
        """Verify it handles a host with no open TCP ports."""
        mock_log = MagicMock()
        target_ip = "192.168.1.1"

        mock_host_result = MagicMock()
        mock_host_result.all_tcp.return_value = []  # No open ports
        mock_scanner_obj = MagicMock()
        mock_scanner_obj.__getitem__.return_value = mock_host_result

        host_array = AnalyseScanResults(mock_scanner_obj, mock_log, mock_rich_console, target_ip)

        assert host_array == []
        mock_log.logger.assert_called_with("warning", f"Target {target_ip} seems to have no open ports.")
        # Ensure no table was printed
        mock_rich_console.print.assert_not_called()

    @patch("autopwn_suite.scanner.is_root", return_value=True)
    def test_analyse_scan_results_localhost_detection(self, mock_is_root, mock_nmap_result, mock_rich_console):
        """Verify it logs a message when scanning the local host."""
        mock_log = MagicMock()
        target_ip = "127.0.0.1"
        host_data = {"status": {"reason": "localhost-response"}, "tcp": {}}

        # Create a mock for the host-specific result object
        mock_host_result = MagicMock()
        mock_host_result.all_tcp.return_value = []  # Simulate no open ports
        mock_host_result.__getitem__.side_effect = host_data.__getitem__

        mock_scanner_obj = MagicMock()
        mock_scanner_obj.__getitem__.return_value = mock_host_result

        AnalyseScanResults(mock_scanner_obj, mock_log, mock_rich_console, target_ip)

        mock_log.logger.assert_any_call("info", f"Target {target_ip} seems to be us.")

    @pytest.mark.parametrize("root", [True, False])
    @pytest.mark.parametrize("target_ip, ours", [
        ("127.0.0.1", True), ("192.0.2.1", False), ("2001:db8::1", False), ("127.255.255.255", False),
    ])
    def test_only_an_address_of_this_machine_is_reported_as_us(self, mock_rich_console, root, target_ip, ours):
        """With -Pn Nmap's reason is "user-set" for a host outside the local network, which was reported as us (#194)."""
        mock_log = MagicMock()
        nm = PortScanner("nmap")
        nm.load_xml(
            f'''<nmaprun><host><status state="up" reason="user-set" reason_ttl="0"/>
            <address addr="{target_ip}" addrtype="{"ipv6" if ":" in target_ip else "ipv4"}"/></host>
            <runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>''')
        assert nm[target_ip]["status"]["reason"] == "user-set"

        with patch("autopwn_suite.scanner.is_root", return_value=root):
            AnalyseScanResults(nm, mock_log, mock_rich_console, target_ip)

        assert (call("info", f"Target {target_ip} seems to be us.") in mock_log.logger.call_args_list) is ours

    @pytest.mark.parametrize("address", ["", "0.0.0.0", "::", "scanner.invalid"])
    def test_the_own_address_check_never_binds_every_interface(self, address):
        with patch("autopwn_suite.scanner.socket") as opened:
            assert _is_own_address(address) is False
        opened.assert_not_called()

    @patch("autopwn_suite.scanner.Table")
    def test_analyse_scan_results_table_content(self, mock_table_class, mock_nmap_result, mock_rich_console):
        """Verify the content of the results table is correct."""
        mock_log = MagicMock()
        target_ip = "192.168.1.1"
        mock_table_instance = MagicMock()
        mock_table_class.return_value = mock_table_instance

        # Create a mock for the result of nm[target]
        mock_host_result = MagicMock()
        mock_host_result.__getitem__.side_effect = mock_nmap_result["scan"][target_ip].__getitem__
        mock_host_result.all_tcp.return_value = list(mock_nmap_result["scan"][target_ip]["tcp"].keys())

        mock_scanner_obj = MagicMock()
        mock_scanner_obj.__getitem__.return_value = mock_host_result

        AnalyseScanResults(mock_scanner_obj, mock_log, mock_rich_console, target_ip)

        # Verify columns were added
        expected_calls = [call("Port", style="cyan"), call("State", style="white"), call("Service", style="blue"), call("Product", style="red"), call("Version", style="purple")]
        mock_table_instance.add_column.assert_has_calls(expected_calls)

        # Verify the row was added with the correct data
        mock_table_instance.add_row.assert_called_once_with("80", "open", "http", "Apache httpd", "2.4.41")

        # Verify the table was printed
        mock_rich_console.print.assert_called_with(mock_table_instance, justify="center")

    @pytest.mark.parametrize("info, shown", [
        (TargetInfo(os="Linux 5.15", os_accuracy=96, os_type="general purpose"), True),  # routed: no MAC address
        (TargetInfo(mac="00:00:5E:00:53:01", vendor="Example"), True),
        (TargetInfo(), False),
    ], ids=["os-without-mac", "mac-without-os", "neither"])
    def test_host_details_are_shown_when_either_the_mac_or_the_os_is_known(self, mock_nmap_result, mock_rich_console, info, shown):
        """The details were printed only when both were known, so a routed target never showed its detected OS."""
        target_ip = "192.168.1.1"
        mock_host_result = MagicMock()
        mock_host_result.__getitem__.side_effect = mock_nmap_result["scan"][target_ip].__getitem__
        mock_scanner_obj = MagicMock()
        mock_scanner_obj.__getitem__.return_value = mock_host_result

        with patch("autopwn_suite.scanner.InitHostInfo", return_value=info):
            AnalyseScanResults(mock_scanner_obj, MagicMock(), mock_rich_console, target_ip)

        assert (call(info.colored(), justify="center") in mock_rich_console.print.call_args_list) is shown

    def test_analyse_scan_results_no_target_provided(self, mock_nmap_result, mock_rich_console):
        """Verify it correctly determines the target if none is provided."""
        mock_log = MagicMock()
        target_ip = "192.168.1.1"

        # Create a mock for the result of nm[target]
        mock_host_result = MagicMock()
        mock_host_result.__getitem__.side_effect = mock_nmap_result["scan"][target_ip].__getitem__
        mock_host_result.all_tcp.return_value = list(mock_nmap_result["scan"][target_ip]["tcp"].keys())

        # Create a mock that behaves like a PortScanner object
        mock_scanner_obj = MagicMock()
        mock_scanner_obj.all_hosts.return_value = [target_ip] # This is the key part for this test
        mock_scanner_obj.__getitem__.return_value = mock_host_result

        # Call with target=None
        host_array = AnalyseScanResults(mock_scanner_obj, mock_log, mock_rich_console, target=None)

        assert len(host_array) == 1
        assert host_array[0][0] == target_ip # Verify it used the correct target

    def test_analyse_scan_results(self, mock_nmap_result, mock_rich_console):
        """Verify AnalyseScanResults prints a table and returns open ports."""
        mock_log = MagicMock()
        target_ip = "192.168.1.1"

        # Create a mock for the result of nm[target]
        mock_host_result = MagicMock()
        # Configure it to behave like a dictionary
        mock_host_result.__getitem__.side_effect = mock_nmap_result["scan"][target_ip].__getitem__
        # Configure the all_tcp() method
        mock_host_result.all_tcp.return_value = list(mock_nmap_result["scan"][target_ip]["tcp"].keys())

        # Create a mock that behaves like a PortScanner object
        mock_scanner_obj = MagicMock()
        mock_scanner_obj.__getitem__.return_value = mock_host_result

        host_array = AnalyseScanResults(
            mock_scanner_obj, mock_log, mock_rich_console, target_ip
        )

        # Verify a table was printed
        mock_rich_console.print.assert_called()
        # Verify the open port was returned
        assert len(host_array) == 1
        assert host_array[0] == [target_ip, 80, "http", "Apache httpd", "2.4.41"]


@pytest.mark.unit
class TestNoiseScan:
    """Tests for the NoiseScan function."""

    @patch("autopwn_suite.scanner.sleep")
    @patch("autopwn_suite.scanner.Process")
    @patch("autopwn_suite.scanner.TestPing", return_value=["192.168.1.1", "192.168.1.2"])
    def test_noise_scan_creates_processes(self, mock_test_ping, mock_process, mock_sleep):
        """Verify that NoiseScan creates a process for each discovered host."""
        mock_log = MagicMock()
        mock_console = MagicMock()

        # By providing a noisetimeout, we avoid the `while True` loop.
        # We can then mock sleep to raise an exception after the for loop has completed.
        mock_sleep.side_effect = [None, SystemExit] # Allow first sleep, exit on second.

        with pytest.raises(SystemExit):
            # Provide a timeout to bypass the problematic `while True` loop
            NoiseScan("192.168.1.0/24", mock_log, mock_console, scantype=ScanType.Ping, noisetimeout=1)

        # Should be called for each of the two hosts
        assert mock_process.call_count == 2
        mock_process.return_value.start.assert_called()

    @patch("autopwn_suite.scanner.sleep")
    @patch("autopwn_suite.scanner.Process")
    @patch("autopwn_suite.scanner.TestPing", return_value=["192.168.1.1"])
    def test_noise_scan_with_timeout(self, mock_test_ping, mock_process, mock_sleep):
        """Verify that sleep is called with the correct timeout."""
        mock_log = MagicMock()
        mock_console = MagicMock()
        # Mock sleep to raise an exception to exit the function after it's called.
        mock_sleep.side_effect = SystemExit

        with pytest.raises(SystemExit):
            NoiseScan("192.168.1.0/24", mock_log, mock_console, scantype=ScanType.Ping, noisetimeout=10)

        mock_sleep.assert_called_once_with(10)

    def test_noise_child_ends_its_nmap_when_told_to_stop(self, mock_port_scanner):
        """Terminating the child process would orphan its Nmap, so the child must watch a stop event."""
        stop = threading.Event()

        def scan(hosts, arguments, should_stop=None):
            assert should_stop is not None and not should_stop()
            stop.set()
            assert should_stop()
            raise ScanCancelled("Scan stopped by user")

        mock_port_scanner.scan.side_effect = scan

        CreateNoise("192.0.2.1", False, stop)  # returns instead of raising

        mock_port_scanner.scan.assert_called_once()

    @patch("autopwn_suite.scanner.sleep")
    @patch("autopwn_suite.scanner.Process")
    @patch("autopwn_suite.scanner.TestPing", return_value=["192.0.2.1", "192.0.2.2"])
    def test_noise_scan_asks_children_to_stop_before_joining_them(self, mock_test_ping, mock_process, mock_sleep):
        """The stop event is set first, and a child that already ended is not terminated."""
        process = mock_process.return_value
        process.is_alive.return_value = False
        set_when_joined = []
        process.join.side_effect = lambda timeout=None: set_when_joined.append(
            mock_process.call_args.kwargs["args"][2].is_set())

        with pytest.raises(SystemExit):
            NoiseScan("192.0.2.0/24", MagicMock(), MagicMock(), scantype=ScanType.Ping, noisetimeout=1)

        assert set_when_joined == [True, True]
        process.terminate.assert_not_called()

    @patch("autopwn_suite.scanner.sleep")
    @patch("autopwn_suite.scanner.Process")
    @patch("autopwn_suite.scanner.TestPing", return_value=[f"192.0.2.{n}" for n in range(1, 41)])
    def test_noise_scan_samples_a_large_network(self, mock_test_ping, mock_process, mock_sleep):
        """One process and one `nmap -A` per host must not be started for every host of a large range."""
        mock_log = MagicMock()

        with pytest.raises(SystemExit):
            NoiseScan("192.0.2.0/24", mock_log, MagicMock(), scantype=ScanType.Ping, noisetimeout=1)

        assert mock_process.call_count == MAX_NOISE_HOSTS
        started = [call_.kwargs["args"][0] for call_ in mock_process.call_args_list]
        assert started == [f"192.0.2.{n}" for n in range(1, MAX_NOISE_HOSTS + 1)]
        warning = [c.args[1] for c in mock_log.logger.call_args_list if c.args[0] == "warning"]
        assert warning == [f"Creating noise on the first {MAX_NOISE_HOSTS} of 40 hosts."]
