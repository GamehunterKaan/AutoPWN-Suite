# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Language resolution and gettext bootstrap, without touching real locale files."""
import ast
import builtins
import copy
import pickle
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from autopwn_suite import i18n


def test_peek_lang_flag_finds_space_separated_value():
    assert i18n.peek_lang_flag(["--target", "1.2.3.4", "--lang", "tr"]) == "tr"


def test_peek_lang_flag_finds_equals_form():
    assert i18n.peek_lang_flag(["--language=tr", "-v"]) == "tr"


def test_peek_lang_flag_returns_none_when_absent():
    assert i18n.peek_lang_flag(["--target", "1.2.3.4"]) is None


def test_peek_lang_flag_ignores_a_dangling_flag_with_no_value():
    assert i18n.peek_lang_flag(["--lang"]) is None


def test_resolve_language_defaults_to_english_when_nothing_set(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("AUTOPWN_LANG", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.delenv("LANG", raising=False)
    assert i18n.resolve_language(None) == "en"


def test_resolve_language_remembers_an_explicit_choice(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    assert i18n.resolve_language("tr") == "tr"
    monkeypatch.delenv("AUTOPWN_LANG", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.delenv("LANG", raising=False)
    assert i18n.resolve_language(None) == "tr"


def test_resolve_language_creates_a_missing_data_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path / "not" / "yet" / "created"))
    assert i18n.resolve_language("tr") == "tr"
    monkeypatch.delenv("AUTOPWN_LANG", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.delenv("LANG", raising=False)
    assert i18n.resolve_language(None) == "tr"


def test_resolve_language_explicit_choice_overrides_a_saved_one(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    i18n.resolve_language("tr")
    assert i18n.resolve_language("en") == "en"
    monkeypatch.delenv("AUTOPWN_LANG", raising=False)
    assert i18n.resolve_language(None) == "en"


def test_resolve_language_rejects_unsupported_explicit_choice(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    assert i18n.resolve_language("de") == "en"


def test_an_unsupported_explicit_choice_does_not_overwrite_the_remembered_language(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    i18n.resolve_language("tr")
    assert i18n.resolve_language("de") == "en"
    assert (tmp_path / i18n.LANGUAGE_FILE_NAME).read_text(encoding="utf-8") == "tr"


def test_an_unreadable_language_file_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    for name in ("AUTOPWN_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / i18n.LANGUAGE_FILE_NAME).write_bytes(b"\xff\xfe\x00tr")
    assert i18n.resolve_language(None) == "en"


def test_resolve_language_env_var_takes_precedence_over_saved_choice(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    i18n.resolve_language("tr")
    monkeypatch.setenv("AUTOPWN_LANG", "en")
    assert i18n.resolve_language(None) == "en"


def test_resolve_language_detects_system_locale(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("AUTOPWN_LANG", raising=False)
    monkeypatch.setenv("LANG", "tr_TR.UTF-8")
    assert i18n.resolve_language(None) == "tr"


def test_install_falls_back_to_identity_when_mo_is_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    lang = i18n.install("en")
    assert lang == "en"
    assert builtins._("hello") == "hello"


def test_the_default_translator_exists_for_a_module_imported_on_its_own():
    code = (
        "import builtins\n"
        "from autopwn_suite import update_checker\n"
        "assert hasattr(builtins, '_') and builtins._('x') == 'x'\n"
        "try:\n"
        "    update_checker.check_release('v', 'owner/name', None)\n"
        "except Exception as error:\n"
        "    assert not isinstance(error, NameError), error\n"
    )
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


def test_a_remembered_choice_wins_over_the_system_locale(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("AUTOPWN_LANG", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    i18n.resolve_language("tr")
    assert i18n.resolve_language(None) == "tr"


def test_use_changes_the_language_of_its_own_thread_only(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(builtins, "_", builtins._)
    monkeypatch.setattr(builtins, "ngettext", builtins.ngettext)
    i18n.install("tr")

    def translated(*choices):
        texts = []
        for choice in choices:
            i18n.use(choice)
            texts.append((i18n.current(), builtins._("Scan Report")))
        return texts

    with ThreadPoolExecutor(1) as pool:  # a thread of its own, so that no choice reaches another test
        assert pool.submit(translated, "en", "tr", "xx", None, ["en"]).result() == [
            ("en", "Scan Report"), ("tr", "Tarama Raporu"), (None, "Tarama Raporu"), (None, "Tarama Raporu"),
            (None, "Tarama Raporu")]
        pool.submit(i18n.use, "en").result()
        assert builtins._("Scan Report") == "Tarama Raporu"


def test_a_message_can_be_shown_again_in_another_language():
    line = i18n.N_("[-] CVE search error ({keyword}): {detail}").format(
        keyword="nginx {x}", detail=i18n.N_("lookup failed ({error_type}).").format(error_type="Timeout"))
    assert line == "[-] CVE search error (nginx {x}): lookup failed (Timeout)."
    assert i18n.in_language(line, "tr") == "[-] CVE arama hatası (nginx {x}): sorgu başarısız oldu (Timeout)."
    assert i18n.in_language(line, "en") == line
    assert i18n.in_language(i18n.N_("[-] No hosts found."), "tr") == "[-] Host bulunamadı."
    for unsupported in (None, "xx", "", "en/../tr", ["tr"]):
        assert i18n.in_language(line, unsupported) is line
    assert i18n.in_language("plain text", "tr") == "plain text"
    assert i18n.in_language(copy.deepcopy(line), "tr") == i18n.in_language(pickle.loads(pickle.dumps(line)), "tr") == i18n.in_language(line, "tr")


def test_cleaning_a_message_cleans_the_values_every_other_language_is_made_from():
    line = i18n.N_("[-] CVE search error ({keyword}): {detail}").format(
        keyword="bad\x1b[2J", detail=i18n.N_("Links on {url} that are longer than {limit} characters, or beyond {total:,} characters in all, were not followed; "
                                             "coverage is incomplete.").format(url=ValueError("x\x1b"), limit=10, total=20000))
    shown = i18n.cleaned(line, lambda text: text.replace("\x1b", ""))
    assert "\x1b" not in shown and "20,000" in shown
    turkish = i18n.in_language(shown, "tr")
    assert "\x1b" not in turkish and "bad[2J" in turkish and "20,000" in turkish
    assert i18n.cleaned("a\x1b", lambda text: text.replace("\x1b", "")) == "a"


def test_every_translation_has_the_placeholders_of_its_message():
    """A line of the output is formatted when it is read, so one wrong placeholder would fail the whole history."""
    for message, translation in i18n._translation("tr")._catalog.items():
        message = message[0] if isinstance(message, tuple) else message
        if message:
            assert sorted(re.findall(r"\{[^{}]*\}", message)) == sorted(re.findall(r"\{[^{}]*\}", translation)), message


# Lines that hold only scanned data; lineTone in app.js reads the second one.
DATA_LINES = ("    ├─ ", "    └─ ")


def test_every_line_of_the_scan_output_has_a_turkish_text():
    """The dashboard shows its output in the language of the page, which works only for lines made from a catalog message."""
    package = Path(i18n.__file__).parent
    catalog = i18n._translation("tr")._catalog
    message_at = {"logger": 1, "_log": 1, "_coverage_note": 1, "_scheduler_note": 1, "issue": 0}
    lines = 0
    for path in [package / name for name in ("web_ui.py", "scanner.py", "nist_search.py", "random_user_agent.py")] + sorted((package / "web").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "attr", getattr(node.func, "id", None))
            if name in ("_", "N_") and isinstance(node.args[0], ast.Constant):
                assert catalog.get(node.args[0].value), f"{path.name}:{node.lineno} has no Turkish text"
            elif name in message_at and len(node.args) > message_at[name]:
                lines += 1
                text = node.args[message_at[name]]
                if isinstance(text, ast.Call) and isinstance(text.func, ast.Attribute):
                    text = text.func.value  # what .format() or .rstrip() is called on
                if isinstance(text, ast.JoinedStr):
                    text = text.values[0]
                assert not isinstance(text, ast.BinOp | ast.Constant) or str(getattr(text, "value", "")).startswith(DATA_LINES), \
                    f"{path.name}:{node.lineno} is not a catalog message"
    assert lines > 60
