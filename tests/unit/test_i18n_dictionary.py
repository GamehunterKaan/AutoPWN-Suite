# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""The dashboard dictionary has the same keys in both languages, and every key the pages use exists in it."""

import ast
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "autopwn_suite" / "web_ui_static"
PAIR = re.compile(r"'([\w.]+)':\s*'((?:[^'\\]|\\.)*)'")


def _dictionary():
    source = (STATIC / "i18n.js").read_text(encoding="utf-8")
    start_en, start_tr = source.index("    en: {"), source.index("    tr: {")
    end_tr = source.index("    },\n  };", start_tr)
    return dict(PAIR.findall(source[start_en:start_tr])), dict(PAIR.findall(source[start_tr:end_tr]))


def test_both_languages_have_the_same_keys_and_no_empty_text():
    english, turkish = _dictionary()
    assert english and set(english) == set(turkish), sorted(set(english) ^ set(turkish))
    assert all(english.values()) and all(turkish.values())


def test_placeholders_match_between_languages():
    english, turkish = _dictionary()
    brace = re.compile(r"\{(\w+)\}")
    assert {key: (brace.findall(english[key]), brace.findall(turkish[key])) for key in english
            if set(brace.findall(english[key])) != set(brace.findall(turkish[key]))} == {}


def test_every_key_the_pages_use_is_in_the_dictionary():
    english, _turkish = _dictionary()
    used = set()
    for name in ("app.js", "web_security.js", "auth.js"):
        used |= set(re.findall(r"\bt\('([\w.]+)'[,)]", (STATIC / name).read_text(encoding="utf-8")))
    for name in ("index.html", "login.html"):
        used |= set(re.findall(r'data-i18n(?:-[a-z-]+)?="([\w.]+)"', (STATIC / name).read_text(encoding="utf-8")))
    missing = sorted(key for key in used if key not in english)
    assert not missing, missing


CODE = re.compile(r"[a-z]+(?:_[a-z0-9]+)+")


def _codes_in(*nodes):
    return {node.value for root in nodes for node in ast.walk(root)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and CODE.fullmatch(node.value)}


def _server_error_codes():
    """Every code the dashboard's error answers can carry, read from the source. An answer without a code, or with
    one from a place this function does not know, is an error."""
    trees = {name: ast.parse((STATIC.parent / name).read_text(encoding="utf-8")) for name in ("web_ui.py", "web_auth.py")}
    nodes = [node for tree in trees.values() for node in ast.walk(tree)]
    functions = {node.name: node for node in nodes if isinstance(node, ast.FunctionDef)}
    tables = {node.targets[0].id: node.value for node in nodes
              if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Dict)}

    def returned(name):
        return _codes_in(*(node.value for node in ast.walk(functions[name]) if isinstance(node, ast.Return) and node.value))

    def keys(name):
        return _codes_in(*tables[name].keys)

    def calls(name):
        return [node for node in nodes if isinstance(node, ast.Call) and getattr(node.func, "id", "") == name]

    hold, update = returned("_update_hold"), keys("_APP_UPDATE_ERRORS") | returned("_app_update_error")
    known = {"hold[0]": hold, "held.args[0]": hold, "refused": returned("_start_database_update"), "problems[0]": keys("_SETTINGS_ERRORS"),
             "code": update, "error.code": _codes_in(*(call.args[1] for call in calls("InvalidAccount")))}
    codes = update | keys("_DATABASE_UPDATE_ERRORS") | returned("_refusal_body") | _codes_in(*(call.args[2] for call in calls("_refusal_body")))
    for call in calls("jsonify"):
        for body in (argument for argument in call.args if isinstance(argument, ast.Dict)):
            fields = {key.value: value for key, value in zip(body.keys, body.values, strict=True) if isinstance(key, ast.Constant)}
            if "error" not in fields and not (isinstance(fields.get("ok"), ast.Constant) and fields["ok"].value is False):
                continue
            assert "code" in fields, f"line {body.lineno}: an error without a code reaches the page in English"
            codes |= {fields["code"].value} if isinstance(fields["code"], ast.Constant) else known[ast.unparse(fields["code"])]
    return codes


def test_every_error_code_the_server_sends_has_a_text_in_both_languages():
    # #189: the page falls back on the server's English text for a code it does not know.
    english, turkish = _dictionary()
    codes = _server_error_codes()
    assert {"invalid_target", "login_incorrect", "invalid_username", "update_in_progress", "db_update_offline", "nmap_options_refused",
            "invalid_language", "update_failed", "scan_not_running", "db_download_failed"} <= codes
    assert sorted(code for code in codes if f"err.{code}" not in english or f"err.{code}" not in turkish) == []


def test_the_sign_in_page_has_a_text_for_every_code_its_requests_can_get():
    source = (STATIC.parent / "web_auth.py").read_text(encoding="utf-8")
    gate = source[source.index("def install_auth"):source.index("def dashboard_session(")]
    codes = set(re.findall(r'"code": "(\w+)"', gate)) - {"csrf_invalid", "auth_required"}  # for signed-in pages
    login = (STATIC / "login.js").read_text(encoding="utf-8")
    assert "login_incorrect" in codes
    assert {code: login.count(f"'err.{code}':") for code in codes} == dict.fromkeys(codes, 2)
