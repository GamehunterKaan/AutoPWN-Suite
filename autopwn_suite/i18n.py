# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Resolve and install the active interface language (gettext)."""

import builtins
import gettext
import os
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path

from autopwn_suite.paths import data_dir

DOMAIN = "autopwn"
LOCALE_DIR = Path(__file__).resolve().parent / "locales"
SUPPORTED_LANGUAGES = ("en", "tr")
DEFAULT_LANGUAGE = "en"
LANGUAGE_FILE_NAME = "language.txt"
# The language that use() chose for the current thread; None means the installed one.
_language = ContextVar("autopwn_language", default=None)


def _language_file():
    return data_dir() / LANGUAGE_FILE_NAME


def _load_saved_language():
    try:
        value = _language_file().read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return None
    return value if value in SUPPORTED_LANGUAGES else None


def _save_language(lang):
    try:
        path = _language_file()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(lang, encoding="utf-8")
    except OSError:
        pass


def _detect_system_language():
    # Deliberately only consults these env vars, not locale.getlocale(): that
    # reflects the process's locale state as captured at interpreter startup
    # and does not track later changes to os.environ (breaking test isolation
    # and giving stale results after a real env change within the process).
    lang_code = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG")
    if not lang_code:
        return None
    primary = lang_code.split("_")[0].split(".")[0].lower()
    return primary if primary in SUPPORTED_LANGUAGES else None


def resolve_language(explicit=None):
    """Resolve the effective language: an explicit CLI choice wins and is
    remembered; otherwise fall back to AUTOPWN_LANG, then the last remembered
    choice, then the system locale, then "en"."""
    if explicit is not None:
        if explicit not in SUPPORTED_LANGUAGES:
            return DEFAULT_LANGUAGE
        _save_language(explicit)
        return explicit
    env_lang = os.environ.get("AUTOPWN_LANG")
    if env_lang in SUPPORTED_LANGUAGES:
        return env_lang
    return _load_saved_language() or _detect_system_language() or DEFAULT_LANGUAGE


def peek_lang_flag(argv):
    """Find a --lang/--language value in argv without a full argparse pass,
    so the language is known before cli() builds (and localizes) the parser."""
    for index, token in enumerate(argv):
        for prefix in ("--lang=", "--language="):
            if token.startswith(prefix):
                return token[len(prefix):]
        if token in ("--lang", "--language") and index + 1 < len(argv):
            return argv[index + 1]
    return None


class Message(str):
    """A catalog message that remembers its English text and its values, so in_language() can show it again in another
    language. To everything else it is a string; a copy made with str() or an f-string is only that."""
    msgid = values = None

    def format(self, **values):
        return _message(super().format(**values), self.msgid, values)


def _message(text, msgid, values=None):
    message = Message(text)
    message.msgid, message.values = msgid, values
    return message


def N_(message):
    """Mark a catalog message and keep it in English: for text that code reads or that is translated later."""
    return _message(message, message)


def in_language(text, lang):
    """`text` in `lang` when it is a Message and `lang` is supported, otherwise as it is."""
    if lang not in SUPPORTED_LANGUAGES or not isinstance(text, Message):
        return text
    translated = _translation(lang).gettext(text.msgid)
    if text.values is None:
        return translated
    return translated.format(**{name: in_language(value, lang) for name, value in text.values.items()})


def cleaned(text, clean):
    """`text` after `clean` (a function that redacts or escapes a string). A Message stays one: its values are cleaned
    too, since every other language is made from them."""
    if not isinstance(text, Message):
        return clean(text)
    values = text.values and {name: value if isinstance(value, int) else cleaned(value if isinstance(value, Message) else str(value), clean)
                              for name, value in text.values.items()}
    return _message(clean(str(text)), text.msgid, values)


@lru_cache(maxsize=None)
def _translation(lang):
    return gettext.translation(DOMAIN, localedir=str(LOCALE_DIR), languages=[lang], fallback=True)


def _install(installed):
    def active():
        lang = _language.get()
        return _translation(lang) if lang else installed

    builtins._ = lambda message: _message(active().gettext(message), message)
    builtins.ngettext = lambda one, many, count: active().ngettext(one, many, count)


def install(explicit=None):
    """Resolve the active language and install `_`/`ngettext` into builtins."""
    lang = resolve_language(explicit)
    _install(_translation(lang))
    return lang


def use(lang):
    """Translate into `lang` in the current thread only, or into the installed language for any value that is not
    supported. The dashboard answers requests and runs scans in the language of the browser that asked for them."""
    _language.set(lang if lang in SUPPORTED_LANGUAGES else None)


def current():
    """The language that use() chose for this thread, or None. A new thread starts without one."""
    return _language.get()


# Zero-config default so `_()` always resolves to something, even for code
# paths that import modules without ever calling install() (tests, api.py
# used as a library).
_install(gettext.NullTranslations())
