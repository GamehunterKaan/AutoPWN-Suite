# Accessibility

This document states what accessibility support the web dashboard and the project
documentation actually provide, lists known gaps, and sets requirements for
contributors. It is based on a manual review of the dashboard source in
`autopwn_suite/web_ui_static/` on 2026-12-29. **The project makes no claim of conformance
with WCAG 2.x or any other accessibility standard**, and no automated or assistive-
technology audit has been performed. The CLI, Python API and REST API need no visual
interface and are usable from a terminal or screen reader as text.

## Scope

| Surface | Notes |
| --- | --- |
| CLI (`autopwn-suite`) | Text output through `rich`. Colors are used for emphasis; the text itself carries the meaning. Scan results can be exported as JSON/HTML/text reports. |
| Web dashboard (`index.html`, `app.js`, `web_security.js`, `styles.css`) | Single-page application: tabs along the top, each with numbered panes that scroll on their own, and a status bar. Dark theme only. |
| Sign-in page (`login.html`, `login.css`, `login.js`) | A small separate form page. |
| Documentation (`README.md`, `docs/*.md`, `.github/*.md`) | Markdown rendered by GitHub, which provides headings, links and responsive layout. |

## What is present today

Only features that exist in the source are listed.

- Both HTML pages declare `lang="en"` (`i18n.js` updates it to the active language), a document `<title>` and a
  responsive viewport. Changing the language in Settings loads the dashboard again with the focus back on the language list.
- The dashboard uses landmark elements (`<header>`, `<nav>`, `<main>`, `<aside>`, `<footer>`), one `<h1>` and an
  `<h2>` for each pane, which also names it; the sign-in page uses `<main>` and `<h1>`. The first link of the page
  skips to the main content.
- The tabs, list rows, sort headers, filters and pane actions are native `<button>`, `<a>` and form elements. The
  open tab has `aria-current`, a chosen row or filter `aria-pressed`. A row keeps its element, and with it the
  keyboard focus, while its text is updated.
- Keyboard shortcuts for the panes: `1` to `9` move to a pane, `z` enlarges it, `/` filters a list, `n` goes to the
  target field, `Esc` goes back and `?` lists them. In a text field only `Esc` (leaves the field) and `Enter` (starts the
  scan in the target field, saves in the form of a profile or schedule) act, and **Use shortcuts** in that
  list switches all of them but `Esc` off, for people who use speech input; the **keys** button at the bottom opens the
  list then.
- Every scan-form field has a `<label>`; the speed is a group of radio buttons.
- The sign-in form associates `<label for>` with both inputs, sets `autocomplete`
  attributes and announces status messages with `role="status" aria-live="polite"`.
  The Account form in Settings, the local-database status and the update status use the same pattern; the
  update channel selector and the checkboxes for automatic checks, automatic database updates and offline mode have a
  `<label>`; saving the database checkbox returns focus to it, and the notices that a restart is needed and that dependencies changed use `role="alert"`. The mark on the Settings tab is a dot with the hidden text "Update", so it is read with the tab's name; it shows for an available or applied app update and for a local database that needs an update or is older than 7 days, whose reason is part of the database status text.
- The list of shortcuts and the resume settings use the native `<dialog>` element
  opened with `showModal()`, which provides focus containment and Escape-to-close
  in browsers. Dialogs are labelled through `aria-labelledby`.
- Scan progress bars expose `role="progressbar"` with `aria-valuemin`, `aria-valuemax`,
  `aria-valuenow`, `aria-valuetext` and an `aria-label`. Live progress updates leave the
  buttons of a scan (Stop, Resume, PDF, JSON) in place, so keyboard focus on one of them
  survives an update. When the button or row that has the focus goes away, as Stop does at the end of a scan, the
  focus moves to its pane.
- The end of a scan is announced through a polite live region, with its number of hosts and CVEs, also when the same
  scan ends again with the same result.
  Its progress and the terminal lines are not, so that they do not interrupt; the output is a `role="log"` region
  that can be focused and scrolled with the keyboard.
- Toast messages (confirmations and errors) are announced through a polite live region
  (`role="status"`, `aria-live="polite"`) that is in `index.html` before the first message. A dialog covers it, so the
  resume settings show and announce their errors in the dialog itself.
- A value that the scan form or the form of a profile or schedule refuses is reported at its field: the message stands
  below it as `role="alert"`, the field has `aria-invalid` and `aria-describedby` and gets the focus, and all of it goes
  once the value changes. A field under **All options** is brought into view. An error that belongs to no single field
  is a toast.
- Every interactive element shows a `:focus-visible` outline (2 px, accent color, about 10:1; in
  forced-colors mode the system's own color).
- Text on the dashboard backgrounds is at least 4.7:1: about 14:1 for the main text color, 5.8:1 to 6.8:1 for
  secondary text (`--text2`) and 4.7:1 or more for the severity colors. The border of the form fields (`--line`) is
  3.2:1 or more; the filter fields above a list and the lists to choose from in the scan form have none. The dimmest color (`--text3`) is used for scrollbars only.
- State does not depend on color: a scan or host has `[*]`, `[+]`, `[!]` or `[ ]` in front of it, and its row says the
  same in words; the severity of a CVE is written out or, in the vulnerability table, given as a score with hidden text;
  a port with CVEs is underlined in the color of the worst one, which its tooltip and hidden text name;
  a checked box shows `[x]`.
- Layout adapts to 1240 px and 760 px widths and to low windows. A desktop window has no page scrollbar. At 1240 px and
  below the host panes move under the main area; at 760 px and below, or in a low window, the page scrolls (selecting
  a host scrolls it into view). The viewport zoom is not
  disabled.
- With `prefers-reduced-motion` nothing blinks, slides or fades. In forced-colors mode the severity blocks and
  progress bars keep their colors, and the current pane, the open tab and a chosen row have an outline.
- A `.sr-only` utility class exists for visually hidden text.
- The form fields in Settings and in the web controls have a `<label>` (the unit of a schedule's interval has an
  `aria-label`); boolean options are checkboxes.

## Known gaps and issues

These are real limitations of the current dashboard. They are tracked here until
fixed; the fixes are planned in [ROADMAP.md](ROADMAP.md) (Q1 2027) and accepted from
contributors at any time.

| Priority | Gap | Where | Planned fix |
| --- | --- | --- | --- |
| Medium | Keyboard focus order across the panes was checked by a script in Edge, not by people who depend on the keyboard. | `index.html` | Test it with keyboard users and record the results here. |
| Medium | Links with `target="_blank"` do not warn that they open a new window. | `index.html`, `app.js`, `web_security.js` | Say so in the link's accessible name. |
| Low | The dashboard is dark-theme only and does not honor `prefers-color-scheme` or `prefers-contrast`. | `styles.css` | Add a light theme and respect high-contrast preferences. |
| Low | Exported PDF/HTML reports are generated from page markup and have not been checked for document structure or tagging. They name their language. | `app.js` print/export functions | Review report markup for headings and table headers. |
| Low | Numeric and date values use the browser locale via `toLocaleString()` in the dashboard but are not marked up with machine-readable `<time>` elements. | `app.js` | Optional improvement. |
| Not assessed | Screen-reader behavior (NVDA, JAWS, VoiceOver, Orca), browser zoom to 200%/400%, and the dashboard with Windows High Contrast have not been tested. | all | Test with at least one screen reader and at 200% zoom and record the results here. |

## Contributor checklist for UI changes

Every dashboard change should meet these requirements, and reviewers check them
([CONTRIBUTING.md](../.github/CONTRIBUTING.md)):

- [ ] Every control is a native interactive element (`<button>`, `<a href>`,
      `<input>`, `<select>`) or has the correct ARIA role, name, state and keyboard
      handling. Never attach `onclick` to a `<div>` without these.
- [ ] Every form field has a programmatic name (`<label for>` or `aria-labelledby`),
      and validation errors are associated with the field and announced.
- [ ] A visible `:focus-visible` indicator is present on every interactive element
      and is not removed with `outline:none` unless a replacement with at least 3:1
      contrast is provided.
- [ ] Text contrast is at least 4.5:1 (3:1 for large text and UI component
      boundaries). Check new colors before adding them.
- [ ] Information is not conveyed by color alone; add text or an icon with an
      accessible name.
- [ ] Dynamic changes (progress, errors, completion) are announced with
      `role="status"`/`aria-live="polite"` or `role="alert"` for urgent errors.
- [ ] Dialogs use `<dialog>` or an equivalent that traps and restores focus and closes
      with Escape; headings keep a logical order.
- [ ] The interface works with keyboard only, at 200% zoom and in a narrow viewport,
      and honors `prefers-reduced-motion` for new animations.
- [ ] Images and icons have text alternatives or are hidden from assistive technology
      when decorative.
- [ ] User-facing strings remain plain and concise, go through the dashboard dictionary or `_()`, and follow the
      [internationalization guidance](INTERNATIONALIZATION.md).

Fixing a gap listed above is a good first contribution. Reference this document in the
pull request and update the table when a gap is closed.

## Documentation accessibility

- Documentation is Markdown with descriptive link text, ordered headings and tables
  that have header rows; avoid "click here" links in new text.
- Diagrams (for example the Mermaid chart in [ARCHITECTURE.md](ARCHITECTURE.md)) are
  accompanied by a numbered prose description of the same flow.
- Screenshots in the README are illustrations; new screenshots should be described
  in nearby text, and instructions must not depend only on an image.
- Use plain language and spell out acronyms on first use. Write commands in fenced
  code blocks.

## Reporting accessibility problems

Report accessibility barriers as ordinary
[GitHub issues](https://github.com/GamehunterKaan/AutoPWN-Suite/issues/new/choose),
including the page or tab, browser, assistive technology (if any) and what could not
be done. Barriers that block use of the dashboard for people who rely on assistive
technology are treated as bugs, subject to the volunteer-maintenance limits in
[SUPPORT.md](../SUPPORT.md). Because the CLI and API are available, those can serve as
alternatives for scanning while the dashboard gaps are addressed.
