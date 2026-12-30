# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""
Unit tests for the utility functions in autopwn_suite/utils.py.
"""
import argparse
import os
import sys
from datetime import datetime
from subprocess import CalledProcessError
from unittest.mock import MagicMock, patch

import pytest

from autopwn_suite.utils import (
    DEVNULL,
    CheckConnection,
    Confirmation,
    DetectIPRange,
    GetHostsToScan,
    InitArgsAPI,
    InitArgsConf,
    InitArgsMode,
    InitArgsScanType,
    InitArgsTarget,
    InitAutomation,
    InitReport,
    ParamPrint,
    ReportType,
    SaveOutput,
    ScanMode,
    ScanType,
    UserConfirmation,
    check_nmap,
    is_root,
    read_file_any_encoding,
)


@pytest.fixture
def mock_console():
    """Fixture for a mocked Rich Console."""
    console = MagicMock()
    console.save_html = MagicMock()
    console.save_svg = MagicMock()
    console.save_text = MagicMock()
    console.print = MagicMock()
    return console


@pytest.mark.unit
class TestSaveOutput:
    """Tests for the SaveOutput function."""

    def test_save_with_specified_output_file(self, mock_console, temp_dir):
        """
        Verify file is saved to the specified path when output_file is provided.
        """
        output_path = temp_dir / "my_report.html"
        target = "127.0.0.1"

        SaveOutput(mock_console, "html", str(output_path), None, target)

        # Verify the correct save method was called with the absolute path
        mock_console.save_html.assert_called_once_with(str(output_path))

        # Verify the confirmation message is printed with the correct path
        mock_console.print.assert_called_once()
        call_args, _ = mock_console.print.call_args
        assert f"Report saved to [cyan]{output_path}[/cyan]" in call_args[0]

    @patch("autopwn_suite.utils.datetime")
    def test_save_with_automatic_filename(self, mock_datetime, mock_console, temp_dir, monkeypatch):
        """
        Verify file is saved with an automatic name (DATE-HOST.ext) in the 'outputs'
        directory when no output_file is provided.
        """
        # Mock datetime.now() to return a fixed date
        mock_datetime.now.return_value = datetime(2023, 10, 27)
        target = "192.168.1.10"
        expected_filename = "2023-10-27_192.168.1.10.txt"

        # Restore cwd before temp_dir is removed, including on assertion failures.
        with monkeypatch.context() as patch_context:
            patch_context.chdir(temp_dir)
            SaveOutput(mock_console, "txt", None, "outputs", target)

        expected_relative_path = os.path.join("outputs", expected_filename)

        # Verify the correct save method was called
        mock_console.save_text.assert_called_once_with(expected_relative_path)

        # Verify the confirmation message is printed
        mock_console.print.assert_called_once()
        call_args, _ = mock_console.print.call_args
        assert f"Report saved to [cyan]{expected_relative_path}[/cyan]" in call_args[0]

    def test_save_adds_correct_extension(self, mock_console, temp_dir):
        """
        Verify that the correct file extension is added if not present.
        """
        output_path = temp_dir / "my_report"  # No extension
        target = "127.0.0.1"

        SaveOutput(mock_console, "svg", str(output_path), None, target)

        # Verify it was called with the extension added
        mock_console.save_svg.assert_called_once_with(str(output_path) + ".svg")

    @patch("autopwn_suite.utils.datetime")
    def test_save_with_multihost_target(self, mock_datetime, mock_console, temp_dir, monkeypatch):
        """
        Verify an automatic filename with 'multihost' is created for a list of targets.
        """
        # Mock datetime.now() to return a fixed date
        mock_datetime.now.return_value = datetime(2023, 10, 27)
        targets = ["192.168.1.10", "192.168.1.11"]
        expected_filename = "2023-10-27_multihost.html"

        with monkeypatch.context() as patch_context:
            patch_context.chdir(temp_dir)
            SaveOutput(mock_console, "html", None, "outputs", targets)

        expected_relative_path = os.path.join("outputs", expected_filename)

        # Verify the correct save method was called
        mock_console.save_html.assert_called_once_with(expected_relative_path)
        # Verify the confirmation message is printed
        mock_console.print.assert_called_with(f"Report saved to [cyan]{expected_relative_path}[/cyan]")

    @pytest.mark.parametrize("folder", ["outputs", None])
    @pytest.mark.parametrize(
        "target, expected",
        [
            ("192.168.*.*", "192.168._._"),
            ("2001:db8::10", "2001_db8__10"),
            ("host.test:8080", "host.test_8080"),
            ("what?.test", "what_REDACTED"),  # what follows a ? is a query part, and the name is printed in the report
            ("10.0.0.0/24", "10.0.0.0_24"),
            ("a\\b\"c<d>e|f", "a_b_c_d_e_f"),
            ("x" * 300, "x" * 100),
        ],
    )
    @patch("autopwn_suite.utils.datetime")
    def test_automatic_filename_is_valid_on_every_platform(
        self, mock_datetime, mock_console, temp_dir, monkeypatch, target, expected, folder
    ):
        """A target such as `192.168.*.*` or an IPv6 address must not break saving the report after a long scan."""
        mock_datetime.now.return_value = datetime(2023, 10, 27)

        with monkeypatch.context() as patch_context:
            patch_context.chdir(temp_dir)
            SaveOutput(mock_console, "txt", None, folder, target)

        saved = mock_console.save_text.call_args.args[0]
        assert os.path.basename(saved) == f"2023-10-27_{expected}.txt"
        assert not set(os.path.basename(saved)) & set(':*?"<>|\\/')

    @pytest.mark.parametrize("folder", ["reports", None])
    @patch("autopwn_suite.utils.datetime")
    def test_repeated_scans_keep_the_earlier_reports_of_the_day(self, mock_datetime, folder, temp_dir, monkeypatch):
        from rich.console import Console

        console = Console(record=True, width=60)
        with monkeypatch.context() as patch_context:
            patch_context.chdir(temp_dir)
            for hour in (4, 16):
                mock_datetime.now.return_value = datetime(2023, 10, 27, hour, 5, 9)
                console.print(f"round {hour}")
                SaveOutput(console, "txt", None, folder, "192.0.2.1", None, True)

        saved = {path.name: path.read_text(encoding="utf-8") for path in (temp_dir / (folder or "outputs")).iterdir()}
        assert sorted(saved) == ["2023-10-27_04-05-09_192.0.2.1.txt", "2023-10-27_16-05-09_192.0.2.1.txt"]
        assert "round 4" in saved["2023-10-27_04-05-09_192.0.2.1.txt"]
        assert "round 16" in saved["2023-10-27_16-05-09_192.0.2.1.txt"]

    def test_report_with_a_wildcard_target_is_really_written(self, temp_dir, monkeypatch):
        from rich.console import Console

        console = Console(record=True, width=60)
        console.print("report body")
        with monkeypatch.context() as patch_context:
            patch_context.chdir(temp_dir)
            SaveOutput(console, "txt", None, "outputs", "192.168.*.*:80")
        written = [path.name for path in (temp_dir / "outputs").iterdir()]
        assert len(written) == 1 and written[0].endswith("_192.168._.__80.txt")
        assert "report body" in (temp_dir / "outputs" / written[0]).read_text(encoding="utf-8")


@pytest.mark.unit
class TestWebPortOption:
    """--web-port and AUTOPWN_WEB_PORT are validated, not allowed to crash the parser."""

    def parse(self, monkeypatch, *argv, env=None):
        from autopwn_suite.utils import cli
        if env is None:
            monkeypatch.delenv("AUTOPWN_WEB_PORT", raising=False)
        else:
            monkeypatch.setenv("AUTOPWN_WEB_PORT", env)
        with patch("sys.argv", ["autopwn.py", *argv]):
            return cli()

    def test_default_is_8080(self, monkeypatch):
        assert self.parse(monkeypatch).web_port == 8080

    def test_environment_and_option_set_the_port(self, monkeypatch):
        assert self.parse(monkeypatch, env="9090").web_port == 9090
        assert self.parse(monkeypatch, "--web-port", "9191", env="9090").web_port == 9191

    @pytest.mark.parametrize("value", ["abc", "", "0", "-1", "65536", "99999", "80.5"])
    def test_malformed_or_out_of_range_environment_port_is_a_usage_error(self, monkeypatch, capsys, value):
        with pytest.raises(SystemExit) as exit_:
            self.parse(monkeypatch, env=value)
        assert exit_.value.code == 2
        assert "AUTOPWN_WEB_PORT" in capsys.readouterr().err

    @pytest.mark.parametrize("value", ["abc", "0", "-5", "65536", "99999"])
    def test_malformed_or_out_of_range_option_port_is_a_usage_error(self, monkeypatch, value):
        with pytest.raises(SystemExit) as exit_:
            self.parse(monkeypatch, "--web-port", value)
        assert exit_.value.code == 2

    def test_a_bad_environment_value_does_not_override_a_good_option(self, monkeypatch):
        assert self.parse(monkeypatch, "--web-port", "8081", env="abc").web_port == 8081


@pytest.mark.unit
class TestCommandLineRangeChecks:
    """Command-line values are rejected where the config loader rejects them, instead of failing later."""

    def parse(self, *argv):
        from autopwn_suite.utils import cli
        with patch("sys.argv", ["autopwn.py", *argv]):
            return cli()

    @pytest.mark.parametrize("option", ["-nt", "--noise-timeout"])
    @pytest.mark.parametrize("value", ["-5", "-1", "abc", "1.5", ""])
    def test_a_noise_timeout_that_is_not_whole_seconds_is_a_usage_error(self, option, value, capsys):
        with pytest.raises(SystemExit) as exit_:
            self.parse(option, value)
        assert exit_.value.code == 2
        assert "noise-timeout" in capsys.readouterr().err

    @pytest.mark.parametrize("option", ["-ht", "--host-timeout"])
    @pytest.mark.parametrize("value", ["-5", "-240", "abc", ""])
    def test_a_negative_host_timeout_is_a_usage_error(self, option, value, capsys):
        with pytest.raises(SystemExit) as exit_:
            self.parse(option, value)
        assert exit_.value.code == 2
        assert "host-timeout" in capsys.readouterr().err

    @pytest.mark.parametrize("option", ["-rpesp", "--report-email-server-port"])
    @pytest.mark.parametrize("value", ["0", "-1", "65536", "99999", "abc", ""])
    def test_an_out_of_range_smtp_port_is_a_usage_error(self, option, value, capsys):
        with pytest.raises(SystemExit) as exit_:
            self.parse(option, value)
        assert exit_.value.code == 2
        assert "report-email-server-port" in capsys.readouterr().err

    def test_whole_second_and_port_values_still_parse(self):
        args = self.parse("-nt", "30", "-ht", "0", "-rpesp", "587")
        assert (args.noise_timeout, args.host_timeout, args.report_email_server_port) == (30, 0, 587)
        args = self.parse("-nt", "0", "-rpesp", "465")
        assert (args.noise_timeout, args.report_email_server_port) == (0, 465)

    def test_the_defaults_are_unchanged(self):
        args = self.parse()
        assert (args.noise_timeout, args.host_timeout, args.report_email_server_port) == (None, 240, None)


@pytest.mark.unit
class TestInitArgsConf:
    """Tests for the InitArgsConf function."""

    def test_read_config_file(self, temp_file):
        """Verify that arguments are correctly read from a config file."""
        config_content = """
[AUTOPWN]
target = 192.168.1.0/24
speed = 5
auto = true

[REPORT]
output = test_report
method = email
"""
        config_path = temp_file("test.ini", config_content)
        args = argparse.Namespace(config=str(config_path))
        mock_log = MagicMock()

        InitArgsConf(args, mock_log)

        assert args.target == "192.168.1.0/24"
        assert args.speed == 5
        assert args.yes_please is True
        assert args.output == "test_report"
        assert args.report == "email"

    def test_no_config_arg(self):
        """Verify the function returns immediately if no config arg is passed."""
        args = argparse.Namespace(config=None)
        # We can patch something inside the function to see if it's called
        with patch("autopwn_suite.utils.ConfigParser") as mock_parser:
            InitArgsConf(args, MagicMock())
            mock_parser.assert_not_called()

    @patch("autopwn_suite.utils.ConfigParser.read", side_effect=FileNotFoundError)
    def test_config_file_not_found(self, mock_read):
        """Verify SystemExit is raised if the config file is not found."""
        args = argparse.Namespace(config="nonexistent.ini")
        mock_log = MagicMock()
        with pytest.raises(SystemExit):
            InitArgsConf(args, mock_log)
        mock_log.logger.assert_called_with("error", "Config file not found!")

    @patch("autopwn_suite.utils.ConfigParser.read", side_effect=PermissionError)
    def test_config_permission_error(self, mock_read):
        """Verify SystemExit is raised on a permission error."""
        args = argparse.Namespace(config="no_access.ini")
        mock_log = MagicMock()
        with pytest.raises(SystemExit):
            InitArgsConf(args, mock_log)
        mock_log.logger.assert_called_with("error", "Permission denied while trying to read config file!")


@pytest.mark.unit
class TestConfigPrecedence:
    """Command-line flags win over the config file, which wins over the built-in defaults."""

    def load(self, temp_file, config, *argv):
        from autopwn_suite.utils import cli
        path = temp_file("precedence.ini", config)
        with patch("sys.argv", ["autopwn.py", "-c", str(path), *argv]):
            args = cli()
        InitArgsConf(args, MagicMock())
        return args

    def test_a_typed_flag_wins_over_the_config_file(self, temp_file):
        assert self.load(temp_file, "[AUTOPWN]\nmode = normal\n", "--mode", "evade").mode == "evade"

    def test_a_config_value_applies_when_its_flag_is_not_typed(self, temp_file):
        assert self.load(temp_file, "[AUTOPWN]\nmode = noise\n", "--speed", "5").mode == "noise"

    def test_the_default_applies_when_neither_sets_the_option(self, temp_file):
        assert self.load(temp_file, "[AUTOPWN]\nspeed = 5\n").mode == "normal"

    @pytest.mark.parametrize("argv", [
        ("--mode", "normal"), ("--mode=normal",), ("-m", "normal"), ("-mnormal",), ("--mod", "normal"),
    ])
    def test_a_flag_typed_with_its_default_value_wins(self, temp_file, argv):
        assert self.load(temp_file, "[AUTOPWN]\nmode = evade\n", *argv).mode == "normal"

    @pytest.mark.parametrize("config, argv, attribute, expected", [
        ("[AUTOPWN]\nhostfile = config.txt\n", ("--host-file", "typed.txt"), "host_file", "typed.txt"),
        ("[AUTOPWN]\napikey = config\n", ("--api", "typed"), "api", "typed"),
        ("[AUTOPWN]\nauto = false\n", ("--yes-please",), "yes_please", True),
        ("[AUTOPWN]\noffline = false\n", ("--offline",), "offline", True),
        ("[AUTOPWN]\noutput_type = svg\n", ("--output-type", "txt"), "output_type", "txt"),
        ("[REPORT]\noutputtype = svg\n", ("--output-type", "txt"), "output_type", "txt"),
        ("[REPORT]\nmethod = none\n", ("--report", "webhook"), "report", "webhook"),
        ("[REPORT]\nemail_port = 25\n", ("--report-email-server-port", "587"), "report_email_server_port", 587),
        ("[WEBUI]\nhost = 0.0.0.0\n", ("--web-host", "127.0.0.1"), "web_host", "127.0.0.1"),
    ])
    def test_flags_win_where_the_config_key_has_another_name(self, temp_file, config, argv, attribute, expected):
        assert getattr(self.load(temp_file, config, *argv), attribute) == expected

    def test_a_typed_host_file_wins_over_a_config_target(self, temp_file):
        hosts = temp_file("hosts.txt", "192.0.2.1\n")
        args = self.load(temp_file, "[AUTOPWN]\ntarget = 192.0.2.99\n", "-hf", str(hosts))
        assert InitArgsTarget(args, MagicMock()) == ["192.0.2.1"]

    @pytest.mark.parametrize("config", ["[REPORT]\noutput = from_config\n", "[REPORT]\noutput = from_config\noutputfolder = other\n"])
    def test_a_typed_output_folder_wins_over_a_config_output(self, temp_file, config):
        args = self.load(temp_file, config, "-of", "typed")
        assert (args.output, args.output_folder) == (self.load(temp_file, "[AUTOPWN]\n").output, "typed")

    def test_the_config_file_wins_over_an_environment_default(self, temp_file, monkeypatch):
        monkeypatch.setenv("AUTOPWN_WEB_PORT", "9090")
        assert self.load(temp_file, "[WEBUI]\nport = 9191\n").web_port == 9191

    def test_an_invalid_config_value_is_refused_even_when_a_flag_overrides_it(self, temp_file):
        with pytest.raises(SystemExit) as exit_:
            self.load(temp_file, "[AUTOPWN]\nmode = invalid\n", "--mode", "evade")
        assert exit_.value.code == 1


@pytest.mark.unit
class TestInitArgsTarget:
    """Tests for the InitArgsTarget function."""

    def test_target_from_args(self):
        """Verify target is taken directly from args."""
        args = argparse.Namespace(target="10.0.0.1", host_file=None)
        mock_log = MagicMock()
        target = InitArgsTarget(args, mock_log)
        assert target == "10.0.0.1"

    def test_target_from_host_file(self, temp_file):
        """Verify targets are read from a host file."""
        host_file_content = "10.0.0.2\n10.0.0.3"
        host_file_path = temp_file("hosts.txt", host_file_content)
        args = argparse.Namespace(target=None, host_file=str(host_file_path))
        mock_log = MagicMock()

        target = InitArgsTarget(args, mock_log)
        assert target == ["10.0.0.2", "10.0.0.3"]

    def test_target_from_host_file_not_found(self):
        """Verify error is logged if host file is not found."""
        args = argparse.Namespace(target=None, host_file="nonexistent.txt")
        mock_log = MagicMock()

        with patch("autopwn_suite.utils.DetectIPRange") as detect:
            with pytest.raises(SystemExit):
                InitArgsTarget(args, mock_log)
            detect.assert_not_called()

        mock_log.logger.assert_called_with("error", "Host file not found!")

    @patch("builtins.open", side_effect=PermissionError)
    def test_target_from_host_file_permission_error(self, mock_open):
        """Verify a permission error is logged if the host file is unreadable."""
        args = argparse.Namespace(target=None, host_file="unreadable.txt")
        mock_log = MagicMock()

        with patch("autopwn_suite.utils.DetectIPRange") as detect:
            with pytest.raises(SystemExit):
                InitArgsTarget(args, mock_log)
            detect.assert_not_called()

        mock_log.logger.assert_called_with("error", "Permission denied while trying to read host file!")

    @patch("builtins.open", side_effect=Exception("Generic file error"))
    def test_target_from_host_file_generic_exception(self, mock_open):
        """Verify a generic exception is logged if the host file is unreadable."""
        args = argparse.Namespace(target=None, host_file="badfile.txt")
        mock_log = MagicMock()

        with patch("autopwn_suite.utils.DetectIPRange") as detect:
            with pytest.raises(SystemExit):
                InitArgsTarget(args, mock_log)
            detect.assert_not_called()

        mock_log.logger.assert_called_with("error", "Unknown error while trying to read host file!")

    @patch("builtins.input", return_value="10.0.1.0/24")
    def test_target_from_interactive_input(self, mock_input, monkeypatch):
        """Verify target is taken from user input when no other options are provided."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        args = argparse.Namespace(target=None, host_file=None)
        mock_log = MagicMock()
        target = InitArgsTarget(args, mock_log)
        assert target == "10.0.1.0/24"
        mock_input.assert_called_once_with("Enter target range to scan : ")

    @patch("autopwn_suite.utils.DetectIPRange", return_value="192.168.1.1/24")
    def test_target_from_auto_detection(self, mock_detect, monkeypatch):
        """Verify target is auto-detected in automatic mode."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", True)
        args = argparse.Namespace(target=None, host_file=None)
        target = InitArgsTarget(args, MagicMock())
        assert target == "192.168.1.1/24"
        mock_detect.assert_called_once()

    @patch("builtins.input")
    @patch("autopwn_suite.utils.DetectIPRange", side_effect=Exception("Detection failed"))
    def test_automatic_mode_exits_on_detection_error(self, mock_detect, mock_input, monkeypatch):
        """With -y nobody may be there to answer, so a failed detection must not ask."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", True)
        args = argparse.Namespace(target=None, host_file=None)
        log = MagicMock()
        with pytest.raises(SystemExit) as stopped:
            InitArgsTarget(args, log)
        assert stopped.value.code == 1
        mock_input.assert_not_called()
        assert "Detection failed" in log.logger.call_args_list[0].args[1]


@pytest.mark.unit
class TestInitArgsScanType:
    """Tests for the InitArgsScanType function."""

    @patch("autopwn_suite.utils.is_root", return_value=True)
    def test_arp_scan_as_root(self, mock_is_root):
        """Verify ARP scan is selected when root."""
        args = argparse.Namespace(scan_type="arp")
        scan_type = InitArgsScanType(args, MagicMock())
        assert scan_type == ScanType.ARP

    @patch("autopwn_suite.utils.is_root", return_value=False)
    def test_arp_scan_as_non_root(self, mock_is_root):
        """Verify Ping scan is used with a warning when not root."""
        args = argparse.Namespace(scan_type="arp")
        mock_log = MagicMock()
        scan_type = InitArgsScanType(args, mock_log)
        assert scan_type == ScanType.Ping
        mock_log.logger.assert_called_with(
            "warning",
            "You need to be root in order to run arp scan.\n"
            + "Changed scan mode to Ping Scan.",
        )


@pytest.mark.unit
class TestIsRoot:
    """Tests for the is_root function."""

    @patch("autopwn_suite.utils.getuid", create=True)
    def test_is_root_linux_true(self, mock_getuid):
        """Test root on Linux."""
        mock_getuid.return_value = 0
        assert is_root() is True

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows specific test")
    @patch("autopwn_suite.utils.windll", create=True)
    def test_is_root_windows_true(self, mock_windll):
        """Test admin on Windows."""
        # Simulate being on Windows by creating a mock for getuid that raises an error
        with patch("autopwn_suite.utils.getuid", side_effect=NameError, create=True):
            mock_windll.shell32.IsUserAnAdmin.return_value = 1
            assert is_root() is True

    @pytest.mark.skipif(sys.platform == "win32", reason="Linux specific test")
    @patch("autopwn_suite.utils.getuid", create=True)
    def test_is_root_linux_false(self, mock_getuid):
        """Test non-root on Linux."""
        mock_getuid.return_value = 1000  # Non-zero UID
        assert is_root() is False

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows specific test")
    @patch("autopwn_suite.utils.windll", create=True)
    def test_is_root_windows_false(self, mock_windll):
        """Test non-admin on Windows."""
        # Simulate being on Windows by creating a mock for getuid that raises an error
        with patch("autopwn_suite.utils.getuid", side_effect=NameError, create=True):
            mock_windll.shell32.IsUserAnAdmin.return_value = 0
            assert is_root() is False


@pytest.mark.unit
@patch("autopwn_suite.utils.get_terminal_width", return_value=80)
def test_param_print(mock_width, mock_console):
    """Verify the parameter print function formats output correctly."""
    args = argparse.Namespace(
        output=None,
        output_folder="outputs",
        skip_discovery=True,
        host_file="hosts.txt",
        host_timeout=300,
        speed=4,
        nmap_flags="-sC",
        report="webhook",
        yes_please=True,
    )
    targetarg = "192.168.1.0/24"
    scantype = ScanType.ARP
    scanmode = ScanMode.Normal
    apiKey = "test-key"
    mock_log = MagicMock()

    # Call InitAutomation to create the global variable that ParamPrint depends on
    InitAutomation(args)

    ParamPrint(args, targetarg, scantype, scanmode, apiKey, mock_console, mock_log)

    mock_console.print.assert_called_once()
    output = mock_console.print.call_args[0][0]
    assert "Target : 192.168.1.0/24" in output
    assert "Output folder : [yellow]outputs[/yellow]" in output
    assert "Skip discovery: True" in output
    assert "Scan type : [red]ARP[/red]" in output
    assert "Nmap flags : [blue]-sC[/blue]" in output
    assert "Reporting method : webhook" in output

    @patch("autopwn_suite.utils.get_terminal_width", return_value=80)
    def test_param_print_evade_mode(self, mock_width, mock_console):
        """Verify ParamPrint formats correctly for Evade mode."""
        args = argparse.Namespace(
            output="evade_report.txt",
            skip_discovery=False,
            host_file=None,
            host_timeout=240, # Default, should not be printed
            speed=3,
            nmap_flags="",
            report=None,
            yes_please=False,
        )
        InitAutomation(args)

        ParamPrint(args, "target", ScanType.ARP, ScanMode.Evade, None, mock_console, MagicMock())

        mock_console.print.assert_called_once()
        output = mock_console.print.call_args[0][0]
        assert "Scan mode : Evade" in output
        assert "Scan type : [red]ARP[/red]" in output

    @patch("autopwn_suite.utils.get_terminal_width", return_value=80)
    def test_param_print_noise_mode(self, mock_width, mock_console):
        """Verify ParamPrint formats correctly for Noise mode."""
        args = argparse.Namespace(
            output=None,
            skip_discovery=False,
            host_file=None,
            host_timeout=240,
            speed=3,
            nmap_flags="",
            report=None,
            yes_please=False,
        )
        InitAutomation(args)

        ParamPrint(args, "target", ScanType.Ping, ScanMode.Noise, "api-key", mock_console, MagicMock())

        mock_console.print.assert_called_once()
        output = mock_console.print.call_args[0][0]
        assert "Scan mode : Noise" in output
        assert "Scan type" not in output # Should not be printed in noise mode
        assert "Scan speed" not in output # Should not be printed in noise mode


@pytest.mark.unit
class TestUserConfirmation:
    """Tests for the UserConfirmation function."""

    def test_automatic_mode_returns_all_true(self):
        """Verify it returns (True, True, True) when DontAskForConfirmation is True."""
        mock_args = argparse.Namespace(yes_please=True, skip_exploit_download=False)
        InitAutomation(mock_args) # Initialize the global DontAskForConfirmation
        result = UserConfirmation(mock_args)
        assert result == (True, True, True)

    @patch("autopwn_suite.utils.Confirmation")
    def test_interactive_mode_all_yes(self, mock_confirmation):
        """Verify it returns (True, True, True) when user answers 'y' to all prompts."""
        mock_args = argparse.Namespace(yes_please=False, skip_exploit_download=False)
        InitAutomation(mock_args) # Initialize the global DontAskForConfirmation
        mock_confirmation.return_value = True  # Simulate user always saying 'y'

        result = UserConfirmation(mock_args)

        assert result == (True, True, True)
        assert mock_confirmation.call_count == 3

    @patch("autopwn_suite.utils.Confirmation", return_value=False)
    def test_interactive_mode_no_to_portscan(self, mock_confirmation):
        """Verify it returns (False, False, False) if user says 'n' to portscan."""
        mock_args = argparse.Namespace(yes_please=False, skip_exploit_download=False)
        InitAutomation(mock_args) # Initialize the global DontAskForConfirmation

        result = UserConfirmation(mock_args)

        assert result == (False, False, False)
        mock_confirmation.assert_called_once()  # Should exit after the first question

    @patch("autopwn_suite.utils.Confirmation", side_effect=[True, False])
    def test_interactive_mode_no_to_vulnscan(self, mock_confirmation):
        """Verify it returns (True, False, False) if user says 'n' to vulnscan."""
        mock_args = argparse.Namespace(yes_please=False, skip_exploit_download=False)
        InitAutomation(mock_args) # Initialize the global DontAskForConfirmation

        result = UserConfirmation(mock_args)

        assert result == (True, False, False)
        assert mock_confirmation.call_count == 2  # Should exit after the second question

    @patch("autopwn_suite.utils.Confirmation", return_value=True)
    def test_interactive_mode_skip_exploit_download(self, mock_confirmation):
        """Verify it returns (True, True, False) when skip_exploit_download is True."""
        mock_args = argparse.Namespace(yes_please=False, skip_exploit_download=True)
        InitAutomation(mock_args)
        result = UserConfirmation(mock_args) # This will call Confirmation twice
        assert result == (True, True, False)


@pytest.mark.unit
class TestDetectIPRange:
    """Tests for the DetectIPRange function."""

    @patch("autopwn_suite.utils.Popen")
    @patch("autopwn_suite.utils.GetIpAdress", return_value="192.168.1.100")
    @patch("autopwn_suite.utils.system", return_value="windows")
    def test_detect_ip_range_windows(self, mock_system, mock_get_ip, mock_popen):
        """Verify IP range detection on Windows."""
        mock_proc = MagicMock()
        # Simulate the output of 'ipconfig'
        mock_proc.communicate.return_value = (
            b"   IPv4 Address. . . . . . . . . . . : 192.168.1.100\r\n"
            b"   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n",
            None,
        )
        mock_popen.return_value = mock_proc

        ip_range = DetectIPRange()

        assert ip_range == "192.168.1.100/24"

    # Two adapters, the second one with Traditional Chinese labels as code page
    # 950 writes them. 192.168.1.1 is also the start of 192.168.1.10 and the
    # gateway of the first adapter. The last address shows its state.
    IPCONFIG = (
        b"\r\nWindows IP Configuration\r\n\r\n"
        b"Ethernet adapter Ethernet:\r\n\r\n"
        b"   Link-local IPv6 Address . . . . . : fe80::1%12\r\n"
        b"   IPv4 Address. . . . . . . . . . . : 192.168.1.10\r\n"
        b"   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n"
        b"   Default Gateway . . . . . . . . . : 192.168.1.1\r\n\r\n"
    ) + (
        "乙太網路卡 vEthernet:\r\n\r\n"
        "   IPv4 位址 . . . . . . . . . . . . : 192.168.1.1\r\n"
        "   子網路遮罩 . . . . . . . . . . . .: 255.255.240.0\r\n"
        "   IPv4 位址 . . . . . . . . . . . . : 192.168.1.7(偏好選項) \r\n"
        "   子網路遮罩 . . . . . . . . . . . .: 255.255.252.0\r\n"
        "   預設閘道 . . . . . . . . . . . . .: \r\n"
    ).encode("cp950")

    def _detect_on_windows(self, ip, output):
        process = MagicMock()
        process.communicate.return_value = (output, None)
        with patch("autopwn_suite.utils.system", return_value="Windows"), \
                patch("autopwn_suite.utils.GetIpAdress", return_value=ip), \
                patch("autopwn_suite.utils.Popen", return_value=process):
            return DetectIPRange()

    @pytest.mark.parametrize("ip, expected", [
        ("192.168.1.10", "192.168.1.10/24"),
        ("192.168.1.1", "192.168.1.1/20"),
        ("192.168.1.7", "192.168.1.7/22"),
    ])
    def test_windows_reads_the_mask_of_the_exact_address(self, ip, expected):
        """An address that only starts the same, or a gateway, is not a match."""
        assert self._detect_on_windows(ip, self.IPCONFIG) == expected

    @pytest.mark.parametrize("mask, prefix", [
        ("255.255.255.255", 32), ("255.255.0.0", 16), ("255.192.0.0", 10), ("255.0.0.0", 8),
    ])
    def test_windows_accepts_every_mask(self, mask, prefix):
        """Masks wider than /16 used to end in a KeyError."""
        output = f"   IPv4 Address : 10.0.0.5\r\n   Subnet Mask : {mask}\r\n".encode()
        assert self._detect_on_windows("10.0.0.5", output) == f"10.0.0.5/{prefix}"

    @pytest.mark.parametrize("output", [
        b"", IPCONFIG, b"   IPv4 Address : 192.168.1\r\n",
        b"   IPv4 Address : 192.168.1\r\n   Subnet Mask : \r\n",
        b"   IPv4 Address : 192.168.1\r\n   Subnet Mask : 0.0.0.0\r\n",
    ])
    def test_windows_reports_an_address_without_a_mask(self, output):
        """It used to read past the end of the output forever."""
        with pytest.raises(RuntimeError, match="no usable subnet mask for 192.168.1$"):
            self._detect_on_windows("192.168.1", output)

    # 192.0.2.1 is also the start of 192.0.2.10 and the peer of the tunnel.
    IFCONFIG = (
        b"lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
        b"\tinet 127.0.0.1 netmask 0xff000000\n"
        b"\tinet6 ::1 prefixlen 128\n"
        b"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        b"\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0x4\n"
        b"\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255\n"
        b"utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
        b"\tinet 198.51.100.2 --> 192.0.2.1 netmask 0xffffffff\n"
        b"en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        b"\tinet 192.0.2.1 netmask 0xfffff000 broadcast 192.0.15.255\n"
    )

    def _detect_on_macos(self, ip, output):
        process = MagicMock()
        process.communicate.return_value = (output, None)
        with patch("autopwn_suite.utils.system", return_value="Darwin"), \
                patch("autopwn_suite.utils.GetIpAdress", return_value=ip), \
                patch("autopwn_suite.utils.Popen", return_value=process) as spawn:
            ip_range = DetectIPRange()
        assert spawn.call_args.args[0] == ["ifconfig"]
        return ip_range

    @pytest.mark.parametrize("ip, expected", [
        ("192.0.2.10", "192.0.2.10/24"),
        ("192.0.2.1", "192.0.2.1/20"),
        ("198.51.100.2", "198.51.100.2/32"),
    ])
    def test_macos_reads_the_mask_of_the_exact_address(self, ip, expected):
        """macOS has no `ip` command, so running it raised FileNotFoundError (#183)."""
        assert self._detect_on_macos(ip, self.IFCONFIG) == expected

    @pytest.mark.parametrize("output", [
        b"", IFCONFIG, b"\tinet 192.0.2\n", b"\tinet 192.0.2 netmask\n", b"\tinet 192.0.2 netmask none\n",
        b"\tinet 192.0.2 netmask 0x1ffffffff\n", b"\tinet 192.0.2 netmask 0xff00ff00\n", b"\tinet 192.0.2 netmask 0x00000000\n",
    ])
    def test_macos_reports_an_address_without_a_usable_mask(self, output):
        with pytest.raises(RuntimeError, match="no usable subnet mask for 192.0.2$"):
            self._detect_on_macos("192.0.2", output)

    @patch("autopwn_suite.utils.Popen")
    @patch("autopwn_suite.utils.GetIpAdress", return_value="10.0.2.15")
    @patch("autopwn_suite.utils.system", return_value="linux")
    def test_detect_ip_range_linux(self, mock_system, mock_get_ip, mock_popen):
        """Verify IP range detection on Linux."""
        mock_proc = MagicMock()
        # Simulate the output of 'ip addr show'
        mock_proc.stdout.read.return_value = (
            b"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc ...\n"
            b"    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic eth0\n"
        )
        mock_popen.return_value = mock_proc

        ip_range = DetectIPRange()

        assert ip_range == "10.0.2.15/24"


@pytest.mark.unit
class TestNmapInstallation:
    """Tests for the nmap installation functions."""

    @patch("autopwn_suite.utils.check_call")
    def test_check_nmap_already_installed(self, mock_check_call):
        """Verify that no installation is attempted if nmap is found."""
        mock_check_call.return_value = 0  # Simulate nmap -h succeeding
        mock_log = MagicMock()
        check_nmap(mock_log)
        mock_check_call.assert_called_once_with(["nmap", "-h"], stdout=DEVNULL, stderr=DEVNULL, env=None)

    @patch("autopwn_suite.utils.install_nmap_linux")
    @patch("autopwn_suite.utils.system", return_value="linux")
    @patch("builtins.input", return_value="y")
    @patch("autopwn_suite.utils.check_call")
    def test_check_nmap_install_on_linux(self, mock_check_call, mock_input, mock_system, mock_install_linux):
        """Verify that installation is triggered on Linux if nmap is not found."""
        # The first call for 'nmap -h' fails, the rest succeed.
        mock_check_call.side_effect = [FileNotFoundError, 0]
        mock_log = MagicMock()

        check_nmap(mock_log)

        mock_log.logger.assert_any_call("warning", "Nmap is not installed.")
        mock_install_linux.assert_called_once_with(mock_log)

    @pytest.mark.parametrize("answer", ["n", "N", "no", "NO", " n ", "No\t"])
    @patch("autopwn_suite.utils.install_nmap_linux")
    @patch("autopwn_suite.utils.system", return_value="Linux")
    @patch("autopwn_suite.utils.check_call", side_effect=FileNotFoundError)
    def test_check_nmap_declining_the_install_offer_runs_no_installer(
        self, mock_check_call, mock_system, mock_install_linux, answer, monkeypatch
    ):
        """Any spelling of "no" must refuse the sudo install instead of running it."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        with patch("builtins.input", return_value=answer), pytest.raises(SystemExit) as exit_:
            check_nmap(MagicMock())
        mock_install_linux.assert_not_called()
        assert exit_.value.code == 1, "a scan that cannot start must not report success to cron or CI"

    @patch("autopwn_suite.utils.install_nmap_linux")
    @patch("autopwn_suite.utils.system", return_value="Linux")
    @patch("autopwn_suite.utils.check_call", side_effect=FileNotFoundError)
    def test_check_nmap_asks_again_after_an_unrecognized_answer(
        self, mock_check_call, mock_system, mock_install_linux, monkeypatch
    ):
        """An answer that is neither yes nor no must not be taken as permission for sudo."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        with patch("builtins.input", side_effect=["nope", "no"]) as prompt, pytest.raises(SystemExit):
            check_nmap(MagicMock())
        assert prompt.call_count == 2
        mock_install_linux.assert_not_called()

    @patch("autopwn_suite.utils.check_call")
    @pytest.mark.parametrize(
        "distro_name, expected_command",
        [
            ("ubuntu", ["/usr/bin/sudo", "apt-get", "install", "nmap", "-y"]),
            ("arch", ["/usr/bin/sudo", "pacman", "-S", "nmap", "--noconfirm"]),
            ("fedora", ["/usr/bin/sudo", "dnf", "install", "nmap", "-y"]),
            ("centos", ["/usr/bin/sudo", "yum", "install", "nmap", "-y"]),
            ("opensuse", ["/usr/bin/sudo", "zypper", "--non-interactive", "install", "nmap"]),
        ]
    )
    def test_install_nmap_linux_distros(self, mock_check_call, distro_name, expected_command):
        """Verify the correct install command is used for various Linux distros."""
        with patch("autopwn_suite.utils.distro", create=True) as mock_distro:
            mock_distro.id.return_value = distro_name
            mock_log = MagicMock()
            from autopwn_suite.utils import install_nmap_linux
            install_nmap_linux(mock_log)
            mock_check_call.assert_called_once_with(expected_command, stderr=DEVNULL, env=None)

    def test_zypper_global_option_precedes_subcommand(self):
        """zypper only accepts --non-interactive before the subcommand."""
        import inspect

        import autopwn_suite.utils as u
        src = inspect.getsource(u.install_nmap_linux)
        assert "\"zypper\", \"install\", \"nmap\", \"--non-interactive\"" not in src
        assert src.count("\"zypper\", \"--non-interactive\", \"install\", \"nmap\"") == 2

    @pytest.mark.parametrize("distro_name", ["ubuntu", "arch", "fedora", "centos", "opensuse"])
    @patch("autopwn_suite.utils.check_call")
    def test_install_nmap_linux_gives_the_package_manager_the_standalone_binary_environment(
            self, mock_check_call, distro_name):
        """The package manager must not load the libraries the standalone binary unpacked."""
        restored = {"LD_LIBRARY_PATH": "/usr/lib/original"}
        with patch("autopwn_suite.utils.distro", create=True) as mock_distro, \
                patch("autopwn_suite.utils.child_environment", return_value=restored):
            mock_distro.id.return_value = distro_name
            from autopwn_suite.utils import install_nmap_linux
            install_nmap_linux(MagicMock())
        assert mock_check_call.call_args.kwargs["env"] is restored

    @patch("autopwn_suite.utils.check_call")
    @patch("builtins.input", return_value="1") # User selects 'apt-get'
    def test_install_nmap_linux_interactive_fallback(self, mock_input, mock_check_call, monkeypatch):
        """Verify interactive fallback for unrecognized distros."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        # Mock distro.id() to return an unknown distro
        with patch("autopwn_suite.utils.distro", create=True) as mock_distro:
            # First call is unknown, second (recursive) call is the user's choice
            mock_distro.id.side_effect = ["unknown_distro", "ubuntu"]
            # The function will now call check_call once with the selected package manager

            from autopwn_suite.utils import install_nmap_linux
            mock_log = MagicMock()
            install_nmap_linux(mock_log)

            # Verify it called the apt-get command after user input
            mock_check_call.assert_called_once_with(
                ["/usr/bin/sudo", "apt-get", "install", "nmap", "-y"], stderr=DEVNULL, env=None
            )

    @patch("autopwn_suite.utils.check_call", side_effect=FileNotFoundError("/usr/bin/sudo"))
    def test_install_nmap_linux_without_sudo_stops_instead_of_a_traceback(self, mock_check_call, monkeypatch):
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        log = MagicMock()
        with (
            patch("autopwn_suite.utils.distro", create=True) as mock_distro,
            patch("builtins.input", side_effect=AssertionError("prompted")),
            pytest.raises(SystemExit) as exit_,
        ):
            mock_distro.id.return_value = "ubuntu"
            from autopwn_suite.utils import install_nmap_linux
            install_nmap_linux(log)
        assert exit_.value.code == 1
        assert "sudo" in log.logger.call_args.args[1]

    @patch("autopwn_suite.utils.check_call")
    def test_install_nmap_linux_in_automatic_mode_never_waits_for_input(self, mock_check_call, monkeypatch):
        """-y means nobody is there to answer the package manager question."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", True)
        log = MagicMock()
        with (
            patch("autopwn_suite.utils.distro", create=True) as mock_distro,
            patch("builtins.input", side_effect=AssertionError("prompted")),
            pytest.raises(SystemExit) as exit_,
        ):
            mock_distro.id.return_value = "unknown_distro"
            from autopwn_suite.utils import install_nmap_linux
            install_nmap_linux(log)
        assert exit_.value.code == 1
        mock_check_call.assert_not_called()
        log.logger.assert_called_once_with("error", "Couldn't install nmap (Linux)")

    @pytest.mark.parametrize("answer, failure", [("1", CalledProcessError(1, "apt-get")), ("1", FileNotFoundError("sudo")), ("0", None), ("9", None)])
    @patch("autopwn_suite.utils.check_call")
    def test_install_nmap_linux_stops_when_the_chosen_fallback_does_not_install(self, mock_check_call, answer, failure, monkeypatch):
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        mock_check_call.side_effect = failure
        log = MagicMock()
        with (
            patch("autopwn_suite.utils.distro", create=True) as mock_distro,
            patch("builtins.input", return_value=answer),
            pytest.raises(SystemExit) as exit_,
        ):
            mock_distro.id.return_value = "unknown_distro"
            from autopwn_suite.utils import install_nmap_linux
            install_nmap_linux(log)
        assert exit_.value.code == 1
        log.logger.assert_called_with("error", "Couldn't install nmap (Linux)")

    @patch("autopwn_suite.utils.check_call")
    def test_install_nmap_windows(self, mock_check_call):
        """Verify the correct install command is used for Windows."""
        mock_log = MagicMock()
        from autopwn_suite.utils import install_nmap_windows
        with pytest.raises(SystemExit):  # The function exits after logging
            install_nmap_windows(mock_log)
        mock_check_call.assert_called_once_with(
            ["C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\powershell.exe", "winget", "install", "nmap", "--silent"], stderr=DEVNULL
        )

    @patch("autopwn_suite.utils.check_call", side_effect=CalledProcessError(1, "winget"))
    def test_install_nmap_windows_failure_exits_with_a_failure_status(self, mock_check_call):
        from autopwn_suite.utils import install_nmap_windows
        with pytest.raises(SystemExit) as exit_:
            install_nmap_windows(MagicMock())
        assert exit_.value.code == 1

    @pytest.mark.skipif(sys.platform != "darwin", reason="macOS specific test")
    @patch("autopwn_suite.utils.check_call")
    def test_install_nmap_mac(self, mock_check_call):
        """Verify the correct install command is used for macOS."""
        mock_log = MagicMock()
        from autopwn_suite.utils import install_nmap_mac
        install_nmap_mac(mock_log)
        mock_check_call.assert_called_once_with(["brew", "install", "nmap"], stderr=DEVNULL)

    @patch("autopwn_suite.utils.check_call")
    def test_install_nmap_mac_runs_homebrew_as_the_user(self, mock_check_call):
        """Homebrew refuses to run as root, so `sudo brew` can never install Nmap."""
        from autopwn_suite.utils import install_nmap_mac
        install_nmap_mac(MagicMock())
        assert mock_check_call.call_args.args[0] == ["brew", "install", "nmap"]

    @pytest.mark.parametrize("failure", [CalledProcessError(1, "brew"), FileNotFoundError("brew")])
    def test_install_nmap_mac_failure_stops_the_scan(self, failure):
        from autopwn_suite.utils import install_nmap_mac
        log = MagicMock()
        with patch("autopwn_suite.utils.check_call", side_effect=failure), pytest.raises(SystemExit) as exit_:
            install_nmap_mac(log)
        assert exit_.value.code == 1
        log.logger.assert_called_once_with("error", "Couldn't install nmap! (Mac)")


@pytest.mark.unit
class TestGetHostsToScan:
    """Tests for the GetHostsToScan function."""

    def test_get_hosts_no_hosts_found(self, mock_console):
        """Verify it raises SystemExit if no hosts are provided."""
        with pytest.raises(SystemExit):
            GetHostsToScan([], mock_console)

    def test_get_hosts_automatic_mode(self, mock_console, monkeypatch):
        """Verify it returns all hosts in automatic mode without asking for input."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", True)
        hosts = ["192.168.1.1", "192.168.1.2"]

        with patch("builtins.input") as mock_input:
            result = GetHostsToScan(hosts, mock_console)
            assert result == hosts
            mock_input.assert_not_called()

    @patch("builtins.input", return_value="all")
    def test_get_hosts_interactive_all(self, mock_input, mock_console, monkeypatch):
        """Verify it returns all hosts when the user enters 'all'."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        hosts = ["192.168.1.1", "192.168.1.2"]
        result = GetHostsToScan(hosts, mock_console)
        assert result == hosts

    @patch("builtins.input", return_value="0")
    def test_get_hosts_interactive_by_index(self, mock_input, mock_console, monkeypatch):
        """Verify it returns a single host when selected by index."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        hosts = ["192.168.1.1", "192.168.1.2"]
        result = GetHostsToScan(hosts, mock_console)
        assert result == ["192.168.1.1"]

    @patch("builtins.input", return_value="exit")
    def test_get_hosts_interactive_exit(self, mock_input, mock_console, monkeypatch):
        """Verify it raises SystemExit when the user enters 'exit'."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        hosts = ["192.168.1.1"]
        with pytest.raises(SystemExit):
            GetHostsToScan(hosts, mock_console)


@pytest.mark.unit
class TestInitArgsAPI:
    """Tests for the InitArgsAPI function."""

    @patch("autopwn_suite.utils.read_file_any_encoding")
    def test_api_key_from_args(self, mock_read_file):
        """Verify API key is taken directly from args if provided."""
        args = argparse.Namespace(api="key_from_args")
        api_key = InitArgsAPI(args, MagicMock())
        assert api_key == "key_from_args"
        mock_read_file.assert_not_called()

    @patch("autopwn_suite.utils.read_file_any_encoding", return_value="key_from_file")
    def test_api_key_from_file(self, mock_read_file):
        """Verify API key is read from api.txt if not in args."""
        args = argparse.Namespace(api=None)
        api_key = InitArgsAPI(args, MagicMock())
        assert api_key == "key_from_file"
        mock_read_file.assert_called_once_with("api.txt")

    @patch("autopwn_suite.utils.read_file_any_encoding", side_effect=FileNotFoundError)
    def test_api_key_file_not_found(self, mock_read_file):
        """Verify a warning is logged if api.txt is not found."""
        args = argparse.Namespace(api=None)
        mock_log = MagicMock()
        api_key = InitArgsAPI(args, mock_log)
        assert api_key is None
        mock_log.logger.assert_called_with("warning", "No API key specified and no api.txt file found. Vulnerability detection is going to be slower! You can get your own NIST API key from https://nvd.nist.gov/developers/request-an-api-key")

    @patch("autopwn_suite.utils.read_file_any_encoding", side_effect=PermissionError)
    def test_api_key_file_permission_error(self, mock_read_file):
        """Verify an error is logged if reading api.txt fails with PermissionError."""
        args = argparse.Namespace(api=None)
        mock_log = MagicMock()
        api_key = InitArgsAPI(args, mock_log)
        assert api_key is None
        mock_log.logger.assert_called_with("error", "Permission denied while trying to read api.txt!")


@pytest.mark.unit
class TestInitArgsMode:
    """Tests for the InitArgsMode function."""

    def test_init_args_mode_normal(self):
        """Verify Normal mode is selected by default."""
        args = argparse.Namespace(mode="normal")
        mode = InitArgsMode(args, MagicMock())
        assert mode == ScanMode.Normal

    def test_init_args_mode_noise(self):
        """Verify Noise mode is selected correctly."""
        args = argparse.Namespace(mode="noise")
        mode = InitArgsMode(args, MagicMock())
        assert mode == ScanMode.Noise

    @patch("autopwn_suite.utils.is_root", return_value=True)
    def test_init_args_mode_evade_as_root(self, mock_is_root):
        """Verify Evade mode is selected when root."""
        args = argparse.Namespace(mode="evade")
        mode = InitArgsMode(args, MagicMock())
        assert mode == ScanMode.Evade

    @patch("autopwn_suite.utils.is_root", return_value=False)
    def test_init_args_mode_evade_as_non_root(self, mock_is_root):
        """Verify Evade mode falls back to Normal when not root."""
        args = argparse.Namespace(mode="evade")
        mock_log = MagicMock()
        mode = InitArgsMode(args, mock_log)
        assert mode == ScanMode.Normal
        mock_log.logger.assert_called_with("error", "You must be root to use evasion mode! Switching back to normal mode ...")


@pytest.mark.unit
class TestReadFileAnyEncoding:
    """Tests for the read_file_any_encoding function."""

    def test_read_utf8_file(self, temp_file):
        """Verify it correctly reads a standard UTF-8 file."""
        content = "hello world"
        file_path = temp_file("test.txt", content)
        result = read_file_any_encoding(str(file_path))
        assert result == content

    @pytest.mark.parametrize("content", [b"\xef\xbb\xbfkey\r\n", b"\xef\xbb\xbfkey\n", b"\xef\xbb\xbf  key  \r\n", b"  key \t\r\n"])
    def test_a_byte_order_mark_and_surrounding_whitespace_are_not_part_of_the_key(self, temp_dir, content):
        """A BOM breaks the apiKey header (latin-1 encode error) and silently disables online NVD lookups."""
        file_path = temp_dir / "api.txt"
        file_path.write_bytes(content)
        assert read_file_any_encoding(str(file_path)) == "key"

    def test_read_utf16_file(self, temp_dir):
        """Verify it falls back to and correctly reads a UTF-16 file."""
        content = "hello world"
        file_path = temp_dir / "test_utf16.txt"
        file_path.write_text(content, encoding="utf-16")
        result = read_file_any_encoding(str(file_path))
        assert result == content

    def test_read_latin1_file(self, temp_dir):
        """Verify it falls back to and correctly reads a Latin-1 file."""
        content = "hællø wørld"  # Characters valid in Latin-1
        file_path = temp_dir / "test_latin1.txt"
        # Write with an encoding that will fail UTF-8 and UTF-16
        file_path.write_text(content, encoding="latin-1")
        result = read_file_any_encoding(str(file_path))
        assert result == content

    def test_read_with_replacement(self, temp_dir):
        """Verify it falls back to replacing errors if all encodings fail."""
        # Create a file with a byte sequence invalid in UTF-8, UTF-16, and Latin-1
        invalid_bytes = b"\x81\x82"
        file_path = temp_dir / "test_invalid.txt"
        file_path.write_bytes(invalid_bytes)
        result = read_file_any_encoding(str(file_path))
        assert "" in result  # Check for the replacement character


@pytest.mark.unit
class TestCheckConnection:
    """Tests for the CheckConnection function."""

    @patch("autopwn_suite.utils.get")
    def test_check_connection_success(self, mock_get):
        """Verify it returns True on a successful connection."""
        mock_log = MagicMock()
        result = CheckConnection(mock_log)
        assert result is True
        mock_log.logger.assert_not_called()

    @patch("autopwn_suite.utils.get", side_effect=Exception("Test network error"))
    def test_check_connection_failure(self, mock_get):
        """Verify it returns False and logs errors on a failed connection."""
        mock_log = MagicMock()
        result = CheckConnection(mock_log)
        assert result is False
        mock_log.logger.assert_any_call("error", "Connection failed.")

        # Check that the exception itself was logged by inspecting the call arguments
        last_call_args, _ = mock_log.logger.call_args
        assert last_call_args[0] == "error"
        assert isinstance(last_call_args[1], Exception)
        assert str(last_call_args[1]) == "Test network error"


@pytest.mark.unit
class TestInitReportInteractive:
    """Tests for the interactive parts of the InitReport function."""

    @patch("builtins.input", side_effect=["user@example.com", "password", "to@example.com", "smtp.example.com", "465"])
    def test_init_report_email_interactive(self, mock_input, monkeypatch):
        """Verify email report object is created from user input."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        args = argparse.Namespace(report="email", report_email=None, report_email_password=None, report_email_to=None, report_email_from=None, report_email_server=None, report_email_server_port=None)

        method, report_obj = InitReport(args, MagicMock())

        assert method == ReportType.EMAIL
        assert report_obj.email == "user@example.com"
        assert report_obj.password == "password"
        assert report_obj.email_to == "to@example.com"

    @patch("builtins.input", return_value="https://example.com/webhook")
    def test_init_report_webhook_interactive(self, mock_input, monkeypatch):
        """Verify webhook URL is taken from user input."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        args = argparse.Namespace(report="webhook", report_webhook=None)

        method, webhook_url = InitReport(args, MagicMock())

        assert method == ReportType.WEBHOOK
        assert webhook_url == "https://example.com/webhook"


@pytest.mark.unit
class TestConfirmation:
    """Tests for the Confirmation function."""

    def test_confirmation_automatic_mode(self, monkeypatch):
        """Verify it returns True in automatic mode without asking for input."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", True)
        with patch("builtins.input") as mock_input:
            result = Confirmation("Test message")
            assert result is True
            mock_input.assert_not_called()

    @pytest.mark.parametrize("user_input, expected_result", [
        ("y", True), ("Y", True), ("", True), ("yes", True),
        ("n", False), ("N", False),
    ])
    @patch("builtins.input")
    def test_confirmation_interactive_mode(self, mock_input, monkeypatch, user_input, expected_result):
        """Verify it returns the correct boolean based on user input."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        mock_input.return_value = user_input
        result = Confirmation("Test message")
        assert result is expected_result
        mock_input.assert_called_once_with("Test message")

    @pytest.mark.parametrize("user_input, expected_result", [
        ("no", False), ("NO", False), ("No", False), (" n ", False), ("\tno\t", False),
        (" y ", True), ("YES", True), (" yes ", True), ("  ", True),
    ])
    @patch("builtins.input")
    def test_confirmation_accepts_words_case_and_surrounding_space(
        self, mock_input, monkeypatch, user_input, expected_result
    ):
        """"no" must decline and padding must not change the answer."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        mock_input.return_value = user_input
        assert Confirmation("Test message") is expected_result
        mock_input.assert_called_once_with("Test message")

    @pytest.mark.parametrize("unrecognized", ["nope", "0", "never", "yep", "maybe"])
    @pytest.mark.parametrize("final, expected_result", [("n", False), ("y", True), ("", True)])
    @patch("builtins.input")
    def test_confirmation_asks_again_after_an_unrecognized_answer(
        self, mock_input, monkeypatch, unrecognized, final, expected_result
    ):
        """An answer that is neither yes nor no is never taken as consent; the question is repeated."""
        monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)
        mock_input.side_effect = [unrecognized, final]
        assert Confirmation("Test message") is expected_result
        assert mock_input.call_count == 2


@pytest.mark.unit
@pytest.mark.parametrize("targetarg,shown", [
    ("https://app.test/?nick=hunter2&session=abc", "https://app.test/?nick=REDACTED&session=REDACTED"),
    ("HTTP://user:pw@app.test:8080/x?nick=hunter2#token=abc", "HTTP://app.test:8080/x?nick=REDACTED"),
    ("app.test:8080?nick=hunter2", "app.test:8080?nick=REDACTED"),
    (["192.0.2.1", "app.test/?nick=hunter2"], "['192.0.2.1', 'app.test/?nick=REDACTED']"),
    ("192.0.2.0/24", "192.0.2.0/24"),
])
@patch("autopwn_suite.utils.get_terminal_width", return_value=80)
def test_param_print_redacts_the_target_it_echoes(mock_width, targetarg, shown, mock_console):
    """The summary goes to the recorded console, so the saved and emailed reports would carry a URL query secret."""
    args = argparse.Namespace(output=None, output_folder="outputs", skip_discovery=False, host_file=None, host_timeout=240,
                              speed=3, nmap_flags="", report=None, yes_please=False)
    InitAutomation(args)
    ParamPrint(args, targetarg, ScanType.ARP, ScanMode.Normal, None, mock_console, MagicMock())
    output = mock_console.print.call_args[0][0]
    assert f"Target : {shown}\n" in output
    assert "hunter2" not in output


@pytest.mark.unit
@pytest.mark.parametrize("target,name", [
    ("https://app.test/?nick=hunter2&session=abc", "https___app.test__nick_REDACTED_session_REDACTED"),
    ("app.test:8080?nick=hunter2", "app.test_8080_nick_REDACTED"),
    ("192.0.2.0/24", "192.0.2.0_24"),
    ("192.168.*.*", "192.168._._"),
])
def test_a_generated_report_name_does_not_carry_the_query_values_of_a_url_target(target, name):
    from autopwn_suite.utils import _report_name
    assert _report_name(target) == name


@pytest.mark.unit
@pytest.mark.parametrize("breaker", ["'", '"', "<", ">", "\u00a0", "\u2028", "\u3000", " ", "\t"])
@pytest.mark.parametrize("template,shown,name", [
    ("https://app.test/?nick=ZQ1{b}ZQ2&token=ZQ3", "https://app.test/?nick=REDACTED&token=REDACTED", "https___app.test__nick_REDACTED_token_REDACTED"),
    ("app.test:8080?nick=ZQ1{b}ZQ2&token=ZQ3", "app.test:8080?nick=REDACTED&token=REDACTED", "app.test_8080_nick_REDACTED_token_REDACTED"),
    ("https://us{b}er:ZQ1{b}ZQ2@app.test/x?q=ZQ3", "https://app.test/x?q=REDACTED", "https___app.test_x_q_REDACTED"),
])
@patch("autopwn_suite.utils.get_terminal_width", return_value=80)
def test_a_breaker_character_in_a_typed_target_leaves_no_later_value_in_the_summary_and_the_report_name(
        mock_width, template, shown, name, breaker, mock_console):
    """The target is echoed as one string: a quote, an angle bracket or any space inside it does not end it early."""
    from autopwn_suite.utils import _report_name
    target = template.format(b=breaker)
    args = argparse.Namespace(output=None, output_folder="outputs", skip_discovery=False, host_file=None, host_timeout=240,
                              speed=3, nmap_flags="", report=None, yes_please=False)
    InitAutomation(args)
    ParamPrint(args, target, ScanType.ARP, ScanMode.Normal, None, mock_console, MagicMock())
    output = mock_console.print.call_args[0][0]
    assert f"Target : {shown}\n" in output and "ZQ" not in output
    assert _report_name(target) == name
