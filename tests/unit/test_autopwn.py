# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""
Unit tests for the main autopwn.py script.
"""
from unittest.mock import DEFAULT, MagicMock, patch

import pytest

from autopwn_suite.cli import StartScanning, main
from autopwn_suite.scanner import PortScanFailed
from autopwn_suite.utils import GetHostsToScan, NoHostsFound


@pytest.mark.unit
class TestMainExecution:
    """Tests for the main function in autopwn.py."""

    @patch("autopwn_suite.cli.cli")
    def test_main_version_flag(self, mock_cli, capsys):
        """Verify that the -v flag prints the version and exits."""
        # Mock the CLI arguments to simulate '-v'
        mock_args = MagicMock()
        mock_args.version = True
        mock_args.no_color = True  # To simplify console mocking
        mock_cli.return_value = mock_args

        with pytest.raises(SystemExit):
            main()

        captured = capsys.readouterr()
        assert "AutoPWN Suite v" in captured.out

    @patch("autopwn_suite.cli.SaveOutput")
    @patch("autopwn_suite.cli.InitializeReport")
    @patch("autopwn_suite.cli.StartScanning")
    @patch("autopwn_suite.cli.ParamPrint")
    @patch("autopwn_suite.cli.InitReport")
    @patch("autopwn_suite.cli.InitArgsAPI")
    @patch("autopwn_suite.cli.InitArgsMode")
    @patch("autopwn_suite.cli.InitArgsScanType")
    @patch("autopwn_suite.cli.InitArgsTarget")
    @patch("autopwn_suite.cli.InitAutomation")
    @patch("autopwn_suite.cli.InitArgsConf")
    @patch("autopwn_suite.cli.CheckConnection")
    @patch("autopwn_suite.cli.print_banner")
    @patch("autopwn_suite.cli.cli")
    def test_main_basic_scan_flow(self, mock_cli, mock_banner, mock_check_connection, mock_init_conf, mock_init_auto, mock_init_target, mock_init_scantype, mock_init_mode, mock_init_api, mock_init_report, *other_mocks):
        """Verify the main orchestration flow of the application."""
        mock_args = MagicMock()
        mock_args.version = False
        mock_args.config = None  # No config file
        mock_args.exclude = mock_args.exclude_file = None
        mock_args.daemon_install = False
        mock_args.daemon_uninstall = False
        mock_args.create_config = False
        mock_args.no_color = True
        mock_args.web = False
        mock_args.report = None # Explicitly set no report
        mock_args.vulnerability_source = "auto"
        mock_args.vuln_db = None
        mock_args.scan_interval = None # Prevent TypeError on comparison
        mock_cli.return_value = mock_args

        # Configure the mock for InitReport to return a tuple
        mock_init_report.return_value = (None, None)

        main()

        all_mocks = [
            mock_banner, mock_check_connection, mock_init_conf, mock_init_auto,
            mock_init_target, mock_init_scantype, mock_init_mode, mock_init_api,
            mock_init_report
        ] + list(other_mocks)

        # Verify that all the main setup and execution functions are called
        # Note: InitArgsConf is not called in this path because args.config is None
        for func in all_mocks:
            if func is mock_check_connection:
                func.assert_not_called()
                continue
            if func is mock_init_conf:
                func.assert_not_called()
                continue
            func.assert_called_once()

    @patch("autopwn_suite.cli.SaveOutput")
    @patch("autopwn_suite.cli.InitializeReport")
    @patch("autopwn_suite.cli.StartScanning")
    @patch("autopwn_suite.cli.ParamPrint")
    @patch("autopwn_suite.cli.InitReport")
    @patch("autopwn_suite.cli.InitArgsAPI")
    @patch("autopwn_suite.cli.InitArgsMode")
    @patch("autopwn_suite.cli.InitArgsScanType")
    @patch("autopwn_suite.cli.InitArgsTarget")
    @patch("autopwn_suite.cli.InitAutomation")
    @patch("autopwn_suite.cli.InitArgsConf")
    @patch("autopwn_suite.cli.CheckConnection")
    @patch("autopwn_suite.cli.print_banner")
    @patch("autopwn_suite.cli.cli")
    def test_main_with_config_file(self, mock_cli, mock_banner, mock_check_connection, mock_init_conf, mock_init_auto, mock_init_target, mock_init_scantype, mock_init_mode, mock_init_api, mock_init_report, *other_mocks):
        """Verify that InitArgsConf is called when a config file is provided."""
        mock_args = MagicMock()
        mock_args.version = False
        mock_args.config = "test.ini"
        mock_args.exclude = mock_args.exclude_file = None
        mock_args.daemon_install = False
        mock_args.daemon_uninstall = False
        mock_args.create_config = False
        mock_args.no_color = True
        mock_args.web = False
        mock_args.report = None
        mock_args.vulnerability_source = "auto"
        mock_args.vuln_db = None
        mock_args.scan_interval = None # Prevent TypeError on comparison
        mock_cli.return_value = mock_args

        # Configure the mock for InitReport to return a tuple
        mock_init_report.return_value = (None, None)

        main()

        # Specifically check that InitArgsConf was called because a config was provided
        mock_init_conf.assert_called_once()

    @patch("autopwn_suite.cli.InstallDaemon")
    @patch("autopwn_suite.cli.cli")
    @patch("autopwn_suite.cli.print_banner") # Patch functions that should NOT be called
    @patch("autopwn_suite.cli.CheckConnection")
    @patch("autopwn_suite.cli.InitArgsConf")
    def test_main_daemon_install_flow(self, mock_init_conf, mock_check_connection, mock_print_banner, mock_cli, mock_install_daemon):
        """Verify that the --daemon-install flag correctly triggers the installer and exits."""
        mock_args = MagicMock()
        mock_args.version = False
        mock_args.daemon_install = True # This is the key for this test
        mock_args.no_color = True
        mock_cli.return_value = mock_args

        with pytest.raises(SystemExit):
            main()

        # Verify that InstallDaemon was called exactly once
        mock_install_daemon.assert_called_once()

        # Verify that other parts of the main flow were NOT called
        # because daemon_install should short-circuit the execution.
        mock_print_banner.assert_not_called()
        mock_check_connection.assert_not_called()
        mock_init_conf.assert_not_called()
        # We don't need to assert on all other InitArgs* functions
        # as they are downstream from print_banner and CheckConnection.
        # If those aren't called, neither should the others.

        # Verify that cli was called to get the arguments
        mock_cli.assert_called_once()

    @pytest.mark.parametrize("installed, status", [(True, None), (False, 1)])
    @patch("autopwn_suite.cli.InstallDaemon")
    @patch("autopwn_suite.cli.cli")
    def test_daemon_install_exits_with_status_1_when_nothing_was_installed(self, mock_cli, mock_install_daemon, installed, status):
        """It exited with status 0 after a refusal or a failed step, so a provisioning script saw success."""
        mock_cli.return_value = MagicMock(version=False, daemon_install=True, no_color=True)
        mock_install_daemon.return_value = installed

        with pytest.raises(SystemExit) as stopped:
            main()

        assert stopped.value.code == status


@pytest.mark.unit
class TestEmptyDiscovery:
    """With a scan interval (the daemon) an empty discovery is a finished round: the process waits for the
    next one instead of exiting, because systemd restarts an exited service after 5 seconds."""

    @staticmethod
    def run_main(scan_interval):
        args = MagicMock(
            version=False, config=None, daemon_install=False, daemon_uninstall=False, create_config=False,
            no_color=True, web=False, web_reset_account=False, offline=False, update_vuln_db=False,
            vuln_db_status=False, vulnerability_source="auto", vuln_db=None, scan_interval=scan_interval,
            exclude=None, exclude_file=None)
        with patch("autopwn_suite.cli.cli", return_value=args), patch.multiple(
                "autopwn_suite.cli", print_banner=DEFAULT, InitAutomation=DEFAULT, InitArgsTarget=DEFAULT,
                InitArgsScanType=DEFAULT, InitArgsMode=DEFAULT, InitArgsAPI=DEFAULT, InitReport=DEFAULT,
                ParamPrint=DEFAULT, StartScanning=DEFAULT, InitializeReport=DEFAULT, SaveOutput=DEFAULT,
                sleep=DEFAULT) as mocks:
            mocks["InitReport"].return_value = (None, None)
            mocks["StartScanning"].side_effect = NoHostsFound("No hosts found! Oct 19 2026 12:00:00 - Scan completed.")
            main()
        return mocks

    def test_a_daemon_waits_for_its_next_round(self):
        mocks = self.run_main(3600)

        mocks["sleep"].assert_called_once_with(3600)
        # Nothing was scanned: no empty report is sent and no empty output file is written.
        mocks["InitializeReport"].assert_not_called()
        mocks["SaveOutput"].assert_not_called()

    @pytest.mark.parametrize("scan_interval", [None, 0])
    def test_a_single_run_still_ends_with_the_message_and_a_failure_status(self, scan_interval):
        with pytest.raises(SystemExit) as stopped:
            self.run_main(scan_interval)

        assert isinstance(stopped.value, NoHostsFound)
        assert "No hosts found!" in str(stopped.value) and stopped.value.code

    def test_discovery_without_hosts_raises_the_dedicated_exit(self):
        with pytest.raises(NoHostsFound, match="No hosts found!"):
            GetHostsToScan([], MagicMock())


@pytest.mark.unit
class TestFailedRound:
    """With a scan interval (the daemon) a scan that fails also waits for the next round: it exited at once,
    so systemd restarted the service after 5 seconds and a lasting failure scanned the network continuously."""

    FAILURES = [RuntimeError("NVD lookup failed: HTTP 429"), PortScanFailed("Error: Nmap scan failed")]

    @staticmethod
    def run_main(scan_interval, failure, during_sleep=None, save_failure=None, offline=False, report_failure=None):
        args = MagicMock(
            version=False, config=None, daemon_install=False, daemon_uninstall=False, create_config=False,
            no_color=True, web=False, web_reset_account=False, offline=offline, update_vuln_db=False,
            vuln_db_status=False, vulnerability_source="auto", vuln_db=None, scan_interval=scan_interval,
            exclude=None, exclude_file=None)
        with patch("autopwn_suite.cli.cli", return_value=args), patch.multiple(
                "autopwn_suite.cli", print_banner=DEFAULT, InitAutomation=DEFAULT, InitArgsTarget=DEFAULT,
                InitArgsScanType=DEFAULT, InitArgsMode=DEFAULT, InitArgsAPI=DEFAULT, InitReport=DEFAULT,
                ParamPrint=DEFAULT, StartScanning=DEFAULT, InitializeReport=DEFAULT, SaveOutput=DEFAULT,
                VulnerabilityLookup=DEFAULT, Logger=DEFAULT, sleep=DEFAULT) as mocks:
            mocks["VulnerabilityLookup"].return_value.local = None
            mocks["InitReport"].return_value = ("method", "receiver")
            mocks["StartScanning"].side_effect = failure
            mocks["sleep"].side_effect = during_sleep
            mocks["InitializeReport"].side_effect = report_failure
            # SaveOutput clears the recorded console output, so a report sent after it would be empty.
            mocks["SaveOutput"].side_effect = lambda *a: mocks.update(reports_before_save=mocks["InitializeReport"].call_count)
            if save_failure is not None:
                mocks["SaveOutput"].side_effect = save_failure
            with pytest.raises(SystemExit) as stopped:
                main()
        return mocks, stopped.value

    @staticmethod
    def logged(mocks):
        return [call.args[1] for call in mocks["Logger"].return_value.logger.call_args_list]

    def check_report(self, mocks, sent):
        """A failed port scan is reported once, before the output is saved, and a scan that ended early never."""
        assert mocks["reports_before_save"] == mocks["InitializeReport"].call_count == int(sent)
        if sent:
            assert mocks["InitializeReport"].call_args.args[:2] == ("method", "receiver")
        # A failed port scan ended no scan early: every target was attempted.
        assert any("did not finish" in text for text in self.logged(mocks)) != sent

    @pytest.mark.parametrize("failure", FAILURES, ids=["lookup", "nmap"])
    def test_a_daemon_waits_for_its_next_round_and_then_exits_with_status_1(self, failure, capsys):
        shown_before_the_wait = []

        mocks, stopped = self.run_main(3600, failure, lambda seconds: shown_before_the_wait.append(capsys.readouterr().err))

        mocks["sleep"].assert_called_once_with(3600)
        # The reason is on stderr when the round fails, not an interval later, and the status is still a failure.
        assert shown_before_the_wait == [f"{failure}\n"]
        assert stopped.code == 1 and stopped.__cause__ is failure
        # As in a single run: the recorded output is saved once, and only a failed port scan is reported.
        mocks["SaveOutput"].assert_called_once()
        self.check_report(mocks, sent=isinstance(failure, PortScanFailed))

    @pytest.mark.parametrize("scan_interval, repeated", [(3600, True), (0, False), (None, False)])
    @pytest.mark.parametrize("failure", [None, *FAILURES], ids=["completed", "lookup", "nmap"])
    def test_only_a_scan_with_an_interval_is_saved_as_a_repeated_one(self, failure, scan_interval, repeated):
        mocks, _stopped = self.run_main(scan_interval, failure, save_failure=SystemExit)

        assert mocks["SaveOutput"].call_args.args[-1] is repeated

    @pytest.mark.parametrize("scan_interval", [None, 0])
    @pytest.mark.parametrize("failure", FAILURES, ids=["lookup", "nmap"])
    def test_a_single_run_still_ends_at_once_with_the_message(self, failure, scan_interval):
        mocks, stopped = self.run_main(scan_interval, failure)

        assert stopped.code == str(failure)
        mocks["sleep"].assert_not_called()
        mocks["SaveOutput"].assert_called_once()
        self.check_report(mocks, sent=isinstance(failure, PortScanFailed))

    @pytest.mark.parametrize("scan_interval", [None, 60])
    @pytest.mark.parametrize("failure", FAILURES, ids=["lookup", "nmap"])
    def test_offline_mode_sends_no_report_of_a_failed_scan(self, failure, scan_interval):
        mocks, stopped = self.run_main(scan_interval, failure, offline=True)

        assert stopped.code == (1 if scan_interval else str(failure))
        mocks["InitializeReport"].assert_not_called()
        mocks["SaveOutput"].assert_called_once()

    @pytest.mark.parametrize("scan_interval", [None, 60])
    def test_a_refused_target_or_option_reports_and_saves_nothing(self, scan_interval):
        mocks, stopped = self.run_main(scan_interval, SystemExit("Error: refused option"))

        assert stopped.code == "Error: refused option"
        for name in ("InitializeReport", "SaveOutput", "sleep"):
            mocks[name].assert_not_called()

    def test_a_report_that_cannot_be_written_skips_neither_the_output_nor_the_wait(self):
        mocks, stopped = self.run_main(60, self.FAILURES[1], report_failure=OSError("disk full"))

        mocks["SaveOutput"].assert_called_once()
        assert "The report could not be sent." in self.logged(mocks)
        mocks["sleep"].assert_called_once_with(60)
        assert stopped.code == 1

    def test_an_output_that_cannot_be_saved_does_not_skip_the_wait(self):
        mocks, stopped = self.run_main(60, self.FAILURES[0], save_failure=OSError("disk full"))

        mocks["sleep"].assert_called_once_with(60)
        assert stopped.code == 1


@pytest.mark.unit
@patch("autopwn_suite.cli.check_nmap")
class TestStartScanning:
    """Tests for the StartScanning function."""

    @patch("builtins.input")
    @patch("autopwn_suite.cli.NoiseScan")
    def test_start_scanning_noise_mode(self, mock_noise_scan, mock_input, mock_check_nmap):
        """Verify that only NoiseScan is called in Noise mode."""
        args = MagicMock(yes_please=False)
        # NoiseScan is designed to exit the program. We simulate this behavior.
        mock_noise_scan.side_effect = SystemExit

        from autopwn_suite.cli import InitAutomation
        from autopwn_suite.utils import ScanMode, ScanType
        InitAutomation(args) # Set up the global state
        with pytest.raises(SystemExit):
            StartScanning(args, "target", ScanType.Ping, ScanMode.Noise, "apiKey", MagicMock(), MagicMock(), MagicMock())
        mock_noise_scan.assert_called_once()

    @patch("autopwn_suite.cli.webvuln")
    @patch("autopwn_suite.cli.GetExploitsFromArray")
    @patch("autopwn_suite.cli.SearchSploits")
    @patch("autopwn_suite.cli.AnalyseScanResults")
    @patch("autopwn_suite.cli.PortScan")
    @patch("autopwn_suite.cli.WebScan", return_value=True)
    @patch("autopwn_suite.cli.UserConfirmation", return_value=(True, True, True))
    @patch("autopwn_suite.cli.GetHostsToScan", return_value=["192.168.1.1"])
    @patch("autopwn_suite.cli.DiscoverHosts")
    def test_full_scan_flow(self, mock_discover, mock_get_hosts, mock_user_confirm, mock_web_scan, mock_port_scan, mock_analyse, mock_search_vulns, mock_get_exploits, mock_webvuln, mock_check_nmap):
        """Verify all scanning functions are called when user confirms all."""
        args = MagicMock(skip_discovery=False, yes_please=False)
        from autopwn_suite.cli import InitAutomation
        InitAutomation(args)
        from autopwn_suite.utils import ScanMode

        # Mock return values to allow the chain to complete
        mock_port_scan.return_value = MagicMock()
        mock_analyse.return_value = [["192.168.1.1", 80, "http", "Apache", "2.4"]]
        mock_search_vulns.return_value = ["vulns_array"]

        StartScanning(args, "target", "scantype", ScanMode.Normal, "apiKey", MagicMock(), MagicMock(), MagicMock())

        mock_discover.assert_called_once()
        mock_port_scan.assert_called_once()
        mock_search_vulns.assert_called_once()
        mock_get_exploits.assert_called_once()
        mock_webvuln.assert_called_once()

    @patch("autopwn_suite.cli.webvuln")
    @patch("autopwn_suite.cli.GetExploitsFromArray")
    @patch("autopwn_suite.cli.SearchSploits", return_value=["vulns_array"])
    @patch("autopwn_suite.cli.AnalyseScanResults", return_value=[["192.168.1.1", 80, "http", "Apache", "2.4"]])
    @patch("autopwn_suite.cli.PortScan")
    @patch("autopwn_suite.cli.WebScan", return_value=False)
    @patch("autopwn_suite.cli.UserConfirmation", return_value=(True, True, True))
    @patch("autopwn_suite.cli.GetHostsToScan", return_value=["192.168.1.1"])
    @patch("autopwn_suite.cli.DiscoverHosts")
    def test_exploits_download_unless_the_operator_chose_offline(
            self, mock_discover, mock_get_hosts, mock_user_confirm, mock_web_scan, mock_port_scan, mock_analyse,
            mock_search_vulns, mock_get_exploits, mock_webvuln, mock_check_nmap):
        from types import SimpleNamespace

        from autopwn_suite.cli import InitAutomation
        from autopwn_suite.utils import ScanMode
        # (vulnerability_source, downloads): the operator chose offline, so nothing is downloaded; auto fell back to
        # the local database after NVD failed, which does not make the scan offline (#108).
        for source, downloads in (("offline", 0), ("auto", 1)):
            args = MagicMock(skip_discovery=False, yes_please=False, vulnerability_source=source)
            InitAutomation(args)
            mock_get_exploits.reset_mock()
            lookup = SimpleNamespace(source="offline", local_preferred=False)
            StartScanning(args, "target", "scantype", ScanMode.Normal, "apiKey", MagicMock(), MagicMock(), MagicMock(),
                          lookup=lookup)
            assert mock_get_exploits.call_count == downloads

    @patch("autopwn_suite.cli.webvuln")
    @patch("autopwn_suite.cli.GetExploitsFromArray")
    @patch("autopwn_suite.cli.SearchSploits", return_value=[])
    @patch("autopwn_suite.cli.AnalyseScanResults", return_value=[["192.168.1.1", 443, "https", "nginx", "1"]])
    @patch("autopwn_suite.cli.PortScan")
    @patch("autopwn_suite.cli.WebScan", return_value=True)
    @patch("autopwn_suite.cli.UserConfirmation", return_value=(True, False, False))
    @patch("autopwn_suite.cli.GetHostsToScan", return_value=["192.168.1.1"])
    @patch("autopwn_suite.cli.DiscoverHosts")
    def test_insecure_tls_flag_reaches_web_checks_only_when_requested(
            self, mock_discover, mock_get_hosts, mock_user_confirm, mock_web_scan, mock_port_scan, mock_analyse,
            mock_search_vulns, mock_get_exploits, mock_webvuln, mock_check_nmap):
        from autopwn_suite.cli import InitAutomation
        from autopwn_suite.utils import ScanMode
        for insecure, controls in ((True, {"verify_tls": False}), (False, None)):
            args = MagicMock(skip_discovery=False, yes_please=False, insecure_tls=insecure)
            InitAutomation(args)
            mock_webvuln.reset_mock()
            StartScanning(args, "target", "scantype", ScanMode.Normal, "apiKey", MagicMock(), MagicMock(), MagicMock())
            assert mock_webvuln.call_args.kwargs.get("controls") == controls

    @patch("autopwn_suite.cli.webvuln")
    @patch("autopwn_suite.cli.GetExploitsFromArray")
    @patch("autopwn_suite.cli.SearchSploits")
    @patch("autopwn_suite.cli.AnalyseScanResults")
    @patch("autopwn_suite.cli.PortScan")
    @patch("autopwn_suite.cli.WebScan", return_value=False)
    @patch("autopwn_suite.cli.UserConfirmation", return_value=(True, False, False)) # User says NO to vuln scan
    @patch("autopwn_suite.cli.GetHostsToScan", return_value=["192.168.1.1"])
    @patch("autopwn_suite.cli.DiscoverHosts")
    def test_partial_scan_flow(self, mock_discover, mock_get_hosts, mock_user_confirm, mock_web_scan, mock_port_scan, mock_analyse, mock_search_vulns, mock_get_exploits, mock_webvuln, mock_check_nmap):
        """Verify vuln scan and exploit download are skipped if user says no."""
        args = MagicMock(skip_discovery=False, yes_please=False)
        from autopwn_suite.cli import InitAutomation
        from autopwn_suite.utils import ScanMode
        InitAutomation(args)
        StartScanning(args, "target", "scantype", ScanMode.Normal, "apiKey", MagicMock(), MagicMock(), MagicMock())

        mock_port_scan.assert_called_once()
        mock_search_vulns.assert_not_called()
        mock_get_exploits.assert_not_called()

    @staticmethod
    def scan_four_hosts(outcomes):
        """Scan four hosts whose port scans end with `outcomes`; return what ended it, the scanned and the web-checked hosts."""
        from autopwn_suite.cli import InitAutomation
        from autopwn_suite.utils import ScanMode
        args = MagicMock(skip_discovery=True, yes_please=False)
        InitAutomation(args)
        hosts = [f"192.0.2.{number}" for number in range(1, 5)]
        with patch.multiple("autopwn_suite.cli", check_targets=DEFAULT, AnalyseScanResults=DEFAULT, SearchSploits=DEFAULT,
                            webvuln=DEFAULT, PortScan=DEFAULT), \
             patch("autopwn_suite.cli.UserConfirmation", return_value=(True, False, False)), \
             patch("autopwn_suite.cli.WebScan", return_value=True), \
             patch("autopwn_suite.cli.ResolveScanHosts", side_effect=lambda result, host: [host]), \
             patch("autopwn_suite.cli.web_endpoints", side_effect=lambda host, ports, result, names: [host]):
            from autopwn_suite import cli
            cli.PortScan.side_effect = outcomes
            stopped = None
            try:
                StartScanning(args, hosts, "scantype", ScanMode.Normal, "apiKey", MagicMock(), MagicMock(), MagicMock())
            except (SystemExit, KeyboardInterrupt) as exc:
                stopped = exc
            return (stopped, [call.args[0][-1] for call in cli.PortScan.call_args_list],
                    [call.args[0][-1] for call in cli.webvuln.call_args_list])

    def test_a_failed_port_scan_does_not_stop_the_scan_of_the_other_hosts(self, mock_check_nmap, capsys):
        stopped, scanned, web_checked = self.scan_four_hosts(
            [MagicMock(), PortScanFailed("Error: Nmap crashed"), MagicMock(), MagicMock()])

        assert scanned == ["1", "2", "3", "4"] and web_checked == ["1", "3", "4"]
        assert isinstance(stopped, PortScanFailed) and stopped.code == "Port scan failed for 192.0.2.2."
        assert capsys.readouterr().err == "Error: Nmap crashed\n"

    def test_every_target_whose_port_scan_failed_is_named_at_the_end(self, mock_check_nmap, capsys):
        stopped, scanned, _checked = self.scan_four_hosts([PortScanFailed(f"Error: {number}") for number in range(1, 5)])

        assert scanned == ["1", "2", "3", "4"]
        assert stopped.code == "Port scan failed for 192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4."
        assert capsys.readouterr().err == "Error: 1\nError: 2\nError: 3\nError: 4\n"

    def test_the_reason_of_a_failed_port_scan_is_shown_when_something_else_ends_the_scan(self, mock_check_nmap, capsys):
        stopped, scanned, _checked = self.scan_four_hosts([PortScanFailed("Error: Nmap crashed"), KeyboardInterrupt()])

        assert scanned == ["1", "2"] and isinstance(stopped, KeyboardInterrupt)
        assert capsys.readouterr().err == "Error: Nmap crashed\n"

    def test_a_refused_target_or_option_still_ends_the_scan_at_once(self, mock_check_nmap):
        stopped, scanned, _checked = self.scan_four_hosts([MagicMock(), SystemExit("Error: refused option")])

        assert scanned == ["1", "2"]
        assert not isinstance(stopped, PortScanFailed) and stopped.code == "Error: refused option"

    @pytest.mark.parametrize("skip_discovery", [True, False])
    def test_a_hostname_target_is_web_checked_by_its_name(self, mock_check_nmap, skip_discovery):
        """After discovery the port scan runs on the address and only knows its reverse DNS name (#173)."""
        from autopwn_suite.cli import InitAutomation
        from autopwn_suite.utils import ScanMode
        args = MagicMock(skip_discovery=skip_discovery, yes_please=True, offline=False, vulnerability_source="online",
                         nmap_flags="", insecure_tls=False)
        InitAutomation(args)
        def discover(*_args, names, **_kwargs):
            names["192.0.2.1"] = ["site.test"]
            return ["192.0.2.1"]
        typed = [{"name": "site.test", "type": "user"}] if skip_discovery else []
        result = {"192.0.2.1": {"hostnames": [*typed, {"name": "ptr.test", "type": "PTR"}], "tcp": {8080: {"name": "http"}}}}
        with patch("autopwn_suite.cli.DiscoverHosts", side_effect=discover), \
             patch("autopwn_suite.cli.PortScan", return_value=result), \
             patch("autopwn_suite.cli.ResolveScanHosts", return_value=["192.0.2.1"]), \
             patch("autopwn_suite.cli.AnalyseScanResults", return_value=[["192.0.2.1", 8080, "http", "", ""]]), \
             patch("autopwn_suite.cli.UserConfirmation", return_value=(True, False, False)), \
             patch("autopwn_suite.cli.WebScan", return_value=True), patch("autopwn_suite.cli.webvuln") as webvuln:
            StartScanning(args, "site.test", "scantype", ScanMode.Normal, "apiKey", MagicMock(), MagicMock(), MagicMock())
        assert [call.args[0] for call in webvuln.call_args_list] == ["http://site.test:8080/"]

    @patch("builtins.input")
    @patch("autopwn_suite.cli.DiscoverHosts")
    def test_skip_discovery(self, mock_discover, mock_input, mock_check_nmap):
        """Verify DiscoverHosts is not called when skip_discovery is True."""
        args = MagicMock(skip_discovery=True, yes_please=False)
        from autopwn_suite.cli import InitAutomation
        from autopwn_suite.utils import ScanMode
        InitAutomation(args)
        # Mock UserConfirmation and WebScan to prevent the scan from proceeding into slow network calls
        with patch("autopwn_suite.cli.UserConfirmation", return_value=(False, False, False)), \
             patch("autopwn_suite.cli.WebScan", return_value=False):
            StartScanning(args, "target", "scantype", ScanMode.Normal, "apiKey", MagicMock(), MagicMock(), MagicMock())

        mock_discover.assert_not_called()


@pytest.mark.unit
@pytest.mark.parametrize("flags", ["-oX scan.xml", "--script-args 'unclosed"])
def test_unusable_nmap_flags_are_refused_before_any_traffic(flags):
    args = MagicMock(nmap_flags=flags, offline=False, vulnerability_source="online", skip_discovery=False)
    with patch("autopwn_suite.cli.check_nmap"), patch("autopwn_suite.cli.DiscoverHosts") as discover:
        with pytest.raises(SystemExit):
            StartScanning(args, "192.0.2.0/24", "arp", "normal", None, MagicMock(), MagicMock(), MagicMock())
    discover.assert_not_called()
