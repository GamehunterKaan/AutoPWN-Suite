# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""
Guard tests for the web UI static assets.

These exist to prevent XSS regressions from creeping back into app.js after
CodeQL alerts #4 (js/incomplete-html-attribute-sanitization) and
#5 (js/xss-through-dom) were fixed.
"""
import re
from pathlib import Path

import pytest
from bs4 import BeautifulSoup

STATIC = Path(__file__).resolve().parents[2] / "autopwn_suite" / "web_ui_static"
APP_JS = STATIC / "app.js"


@pytest.fixture(scope="module")
def app_js() -> str:
    return APP_JS.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def index_page() -> BeautifulSoup:
    return BeautifulSoup((STATIC / "index.html").read_text(encoding="utf-8"), "html.parser")


@pytest.mark.unit
def test_esc_function_escapes_all_five_chars(app_js: str) -> None:
    """esc() must escape &, <, >, ", and '."""
    match = re.search(r"function esc\([^)]*\)\s*\{[^}]*\}", app_js)
    assert match, "esc() function not found in app.js"
    body = match.group(0)
    for char in ("&", "<", ">", '"', "'"):
        assert char in body, f"esc() is missing an escape for {char!r}"


@pytest.mark.unit
def test_no_inline_handlers_with_template_injection(app_js: str) -> None:
    """Inline event handlers with ${...} injection are HTML-decoded then JS-parsed,
    so HTML-escaping cannot protect them. Use data-action + delegated listener."""
    bad = re.findall(r'on\w+="[^"]*\$\{', app_js)
    assert not bad, f"inline event handlers with template injection: {bad}"


@pytest.mark.unit
def test_the_page_font_comes_from_the_dashboard_itself(index_page: BeautifulSoup) -> None:
    css = (STATIC / "styles.css").read_text(encoding="utf-8")
    sources = re.findall(r"@font-face\{font-family:'JetBrains Mono';font-weight:(\d+);[^}]*url\((/fonts/[^)]+)\)", css)
    assert [weight for weight, _path in sources] == ["400", "700"]
    assert index_page.select_one("link[rel=preload][as=font]")["href"] == sources[0][1]
    for _weight, path in sources:
        assert (STATIC / path[1:]).read_bytes()[:4] == b"wOF2"
    assert "SIL Open Font License" in (STATIC / "fonts" / "OFL.txt").read_text(encoding="utf-8")


def css_rule(selector: str) -> str:
    """The declarations of the first rule whose selector list is exactly `selector`."""
    css = re.sub(r"/\*.*?\*/", "", (STATIC / "styles.css").read_text(encoding="utf-8"), flags=re.S)
    match = re.search(r"(?:^|\})\s*" + re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"no {selector} rule in styles.css"
    return match.group(1)


def media_block(query: str) -> str:
    """The body of the `@media(query){...}` block in styles.css, nested braces included."""
    css = (STATIC / "styles.css").read_text(encoding="utf-8")
    start = css.index("@media(" + query + "){") + len("@media(" + query + "){")
    depth = 1
    for position in range(start, len(css)):
        depth += {"{": 1, "}": -1}.get(css[position], 0)
        if not depth:
            return css[start:position]
    raise AssertionError(f"unterminated @media({query}) block")


@pytest.mark.unit
def test_host_detail_stays_reachable_on_a_narrow_viewport() -> None:
    """The panes collapse to one column below 760 px; the detail panes move under the main area instead of
    disappearing, which made selecting a host look like it did nothing."""
    narrow = media_block("max-width:760px")
    assert not re.search(r"#right\{[^}]*display:none", narrow)
    assert "#app{grid-template-rows:auto auto minmax(300px,auto) 44px}" in narrow
    assert "#right{flex-direction:column" in narrow
    # The Web Security tab has no host detail and keeps hiding the panel at every width.
    assert re.search(r"#app\.web-focus #right\{display:none\}", (STATIC / "styles.css").read_text(encoding="utf-8"))


@pytest.mark.unit
def test_a_long_target_wraps_in_the_pane_title_on_a_phone() -> None:
    """The title shares its line with the buttons of the pane, which left a phone room for about 17 signs of the target."""
    phone = media_block("max-width:480px")
    title = re.search(r"#p-scan>\.ph>h2\{([^}]*)\}", phone)
    assert title and "white-space:normal" in title.group(1) and "word-break:break-all" in title.group(1)
    header = re.search(r"#p-scan>\.ph\{([^}]*)\}", phone)
    assert header and "position:relative" in header.group(1) and "flex-wrap:wrap" in header.group(1)  # it takes the room


@pytest.mark.unit
def test_scan_parts_keep_the_layout(index_page: BeautifulSoup) -> None:
    """A scan is shown in parts so its buttons can stay in place while progress changes: the buttons sit in the
    pane's border, outside the part that every update rewrites, and a list row keeps its note under its target."""
    pane = index_page.select_one("#p-scan")
    assert pane.select_one(".x #scan-actions") and pane.select_one("#scan-body #scan-top")
    assert not pane.select_one("#scan-top #scan-actions, #scan-actions #scan-top")
    assert "grid-template-columns:30px" in css_rule(".scan-row")
    assert "grid-column:2" in css_rule(".scan-row>span:last-child")


@pytest.mark.unit
def test_the_page_never_scrolls_on_a_desktop_and_every_scrollbar_is_themed() -> None:
    """The frame fills the window and the panes scroll inside it. A scrollbar anywhere, the sign-in page included,
    is thin and in the page's colours."""
    page_rule = css_rule("html,body").replace(" ", "")
    assert "overflow:hidden" in page_rule and "height:100%" in page_rule
    assert "height:100dvh" in css_rule("#app")
    assert re.search(r"overflow:hidden auto", css_rule(".pb"))
    for name in ("styles.css", "login.css"):
        css = (STATIC / name).read_text(encoding="utf-8")
        assert "::-webkit-scrollbar{width:8px;height:8px}" in css, name
        assert re.search(r"::-webkit-scrollbar-thumb\{background:(var\(--text3\)|#3d6070)", css), name
        # scrollbar-color switches the rules above off in Chromium, so it is only for browsers without them.
        assert css.count("scrollbar-color") == 1 and "@supports not selector(::-webkit-scrollbar){*{scrollbar-width:thin;scrollbar-color:" in css, name


@pytest.mark.unit
def test_the_sign_in_page_needs_no_inline_style() -> None:
    """Its content security policy allows styles from login.css only."""
    login = BeautifulSoup((STATIC / "login.html").read_text(encoding="utf-8"), "html.parser")
    assert not login.select("[style], style") and not login.select("script:not([src])")
    assert not [tag for tag in login.find_all(True) if any(name.startswith("on") for name in tag.attrs)]


@pytest.mark.unit
def test_the_faded_toast_never_intercepts_clicks() -> None:
    """The toast stays in the page (it is a live region) and only fades to opacity 0, so it must not
    receive pointer events or it blocks the corner of the page it sits over."""
    rule = css_rule(".toast")
    assert "pointer-events:none" in rule.replace(" ", "")
    assert re.search(r"opacity:\s*0", rule), "a toast that has not shown anything must start transparent"


@pytest.mark.unit
def test_toast_is_a_polite_live_region_that_exists_before_its_first_message(app_js: str, index_page: BeautifulSoup) -> None:
    """Assistive technology only announces changes to a live region that was already in the page, so the
    toast element ships in index.html with its role and toast() fills it instead of creating one."""
    toast = index_page.select_one("#toast-el")
    assert toast is not None, "index.html has no pre-created #toast-el"
    assert toast.get("role") == "status"
    assert toast.get("aria-live") == "polite"
    assert toast.get("aria-atomic") == "true"
    assert "toast" in toast.get("class", [])
    assert not toast.get_text(strip=True)
    body = re.search(r"function toast\(.*?\n\}", app_js, re.S)
    assert body, "toast() not found in app.js"
    assert "createElement" not in body.group(0), "toast() must not create its own, unannounced element"


@pytest.mark.unit
def test_the_dashboard_has_no_free_text_nmap_options_field(app_js: str, index_page: BeautifulSoup) -> None:
    """The dashboard builds the Nmap arguments from structured controls; no form lets a person type Nmap options,
    and no request body from the page carries them (the server refuses them as well)."""
    for ident in ("f-nmap", "f-nmap-custom", "pf-nmap"):
        assert index_page.find(id=ident) is None, ident
    page = str(index_page)
    assert "Extra Nmap" not in page and "--script" not in page
    assert not re.search(r"nmap_flags\s*:", app_js), "a request body from app.js carries nmap_flags"
    assert not re.search(r"""['"](?:f-nmap|f-nmap-custom|pf-nmap)['"]""", app_js)
    # The only text boxes of the scan form and profile form besides names/target are the port list and the hosts to exclude.
    assert [i["id"] for i in index_page.select("#adv-body input[type=text]")] == ["f-ports"]
    assert [i["id"] for i in index_page.select("#scan-form input[type=text]")] == ["f-target", "f-exclude", "f-ports"]
    assert [i["id"] for i in index_page.select("#profile-form input[type=text]")] == ["pf-name", "pf-desc", "pf-exclude", "pf-ports"]
    # The exclude fields sit outside the network-only blocks so Website-only scans and profiles keep them visible.
    assert index_page.select_one("#f-network-controls #f-exclude") is None
    assert index_page.select_one("#pf-network-controls #pf-exclude") is None
    # The structured controls are all still there.
    for ident in ("f-scantech", "f-ports", "f-vint", "f-os", "f-timeout", "f-mode", "f-speed",
                  "pf-scantech", "pf-ports", "pf-vint", "pf-os", "pf-timeout", "pf-mode", "pf-speed"):
        assert index_page.find(id=ident) is not None, ident


@pytest.mark.unit
@pytest.mark.parametrize("ident", ["f-speed", "pf-speed"])
def test_speed_selects_offer_every_nmap_timing_template_under_its_own_name(index_page: BeautifulSoup, ident: str) -> None:
    """The selected value goes to Nmap as `-T <value>`, so each option carries Nmap's name for that template
    (T0 paranoid ... T5 insane), and 0, which the server accepts, can be chosen and shown (#110)."""
    options = index_page.select(f"#{ident} option")
    assert [(o["value"], o.get("data-i18n"), o.get_text()) for o in options] == [
        ("0", "scan.speed_0", "0 – Paranoid"), ("1", "scan.speed_1", "1 – Sneaky"), ("2", "scan.speed_2", "2 – Polite"),
        ("3", "scan.speed_3", "3 – Normal"), ("4", "scan.speed_4", "4 – Aggressive"), ("5", "scan.speed_5", "5 – Insane")]
    assert [o["value"] for o in options if o.has_attr("selected")] == ["3"]
    # The page's English text and the English catalog entry are the same label.
    catalog = (STATIC / "i18n.js").read_text(encoding="utf-8")
    english = catalog[catalog.index("    en: {"):catalog.index("    tr: {")]
    for option in options:
        assert f"'{option['data-i18n']}': '{option.get_text()}'," in english, option["data-i18n"]


@pytest.mark.parametrize("form", ["f", "pf"])
def test_the_timeout_hint_is_outside_the_advanced_options_and_describes_speed_and_timeout(index_page: BeautifulSoup, form: str) -> None:
    hint = index_page.find(id=f"{form}-timeout-hint")
    assert hint["role"] == "status" and not hint.has_attr("hidden")
    assert hint.find(id=f"{form}-timeout-hint-text").has_attr("hidden")
    assert hint.find_parent(id="adv-body") is None
    for field in ("speed", "timeout"):
        assert index_page.find(id=f"{form}-{field}")["aria-describedby"] == hint["id"]
    for field, event in (("speed", "onchange"), ("ports", "oninput")):
        assert index_page.find(id=f"{form}-{field}")[event].startswith(f"adjustTimeout('{form}');")


@pytest.mark.unit
def test_a_pane_is_not_the_container_of_its_own_width_rules() -> None:
    """Chrome gives a pane that is a size container the height it had before its content came, which squashed the
    exposure pane after signing in. The scrolling list inside it is the container instead."""
    assert "container-type" not in css_rule(".p")
    assert css_rule(".pb:has(>.rh),#term") == "container-type:inline-size"


@pytest.mark.unit
def test_nothing_shows_above_the_header_row_of_a_scrolled_list() -> None:
    assert "padding-top:0" in css_rule(".pb:has(>.rh)")
    assert "margin:0 -6px" in css_rule(".rh") and "margin:0 -6px" in css_rule(".tr")  # as wide as the rows it covers


@pytest.mark.unit
def test_the_user_name_and_sign_out_wrap_together(index_page: BeautifulSoup) -> None:
    assert index_page.find(id="auth-username").parent is index_page.find(id="auth-logout").parent
    assert index_page.find(id="auth-username").parent.name == "span"
