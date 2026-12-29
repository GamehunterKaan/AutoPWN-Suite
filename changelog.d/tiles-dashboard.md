### Functional changes

- The web dashboard and its sign-in page have a new design. Each tab is divided into numbered panes that scroll on their
  own, so the page fills the window and has no scrollbar of its own on a desktop. Every pane but the list of Settings
  sections can be enlarged, except on a phone, where each has the full width.
- The Active scans tab shows one scan at a time with all of its hosts, also the ones that wait their turn, next to its
  output, the selected host and a summary of severities and open ports. An older scan keeps showing the hosts as it saw
  them.
- Hosts, vulnerabilities, web findings and the terminal can be filtered by text, and hosts also by port or severity. The host
  table can be sorted. A host can be scanned again with the settings of the scan that found it, and the settings of the
  scan form can be saved as a profile.
- A service whose product and version give nothing to search for is now shown as "not checked" instead of as free of CVEs.
- The dashboard can be used from the keyboard: `1` to `9` go to a pane, `z` enlarges it, `/` filters, `n` goes to
  the target field and `?` lists the shortcuts and can turn them off. Tabs, scan rows and host rows can be reached with Tab,
  every scan-form field has a label, muted text has more contrast, and animations respect the reduced-motion setting.
- Dates on the dashboard follow its language. The Web security tab no longer counts reproduced findings and running web
  scans; a reproduced finding is still marked in the list, and running scans are under coverage.
- The output of a scan is in the language of the dashboard that shows it, and changing the language also changes the lines
  that are already there. It was a mix of English and the language the server was started in. `/api/log` follows the
  `X-App-Language` header and `/api/events` a `lang` parameter; an entry names the host it starts in `host`, and the start or the
  switching off of a schedule in `event`. The dashboard stays on the Language section when the language is changed.
- The notifications of a scan are in the language of the dashboard that started it or saved its schedule. A `language` set
  through the settings API still decides for them.
- A Turkish dashboard no longer shows English text for a refused target, a sign-in or account error, a scan that did not
  start, a failed database download or refused Nmap options, and its PDF reports are in Turkish. Every JSON error of the
  dashboard API now has a `code`, and a failed database update has an `error_code` (#189).
- The Scan filter of the Vulnerabilities tab offers every scan that found CVEs and shows all that it found. It offered only
  the latest scan of each host, so a second scan with fewer ports hid the CVEs of the first.
- A new schedule that runs at an interval first runs when one interval has passed; it started its first scan within a minute.
  The interval also starts anew when the schedule is switched on again or its interval is changed. Settings shows when the first run is due.
- The output of a scan says when it was stopped, and how a scan with web checks alone ended. Its times are in the time zone of the
  browser instead of UTC. `Enter` saves a profile or a schedule.
- The web findings of a host are listed by severity, and a list of web findings shows the evidence of each and, with more than
  one scan, its age.
- The dashboard brings its own font, JetBrains Mono (SIL Open Font License 1.1), and shows the project logo.
  The sign-in page uses the font only where it is installed.
- `GET /api/scans/<scan_id>/hosts` returns the hosts of one scan. In `GET /api/scans`, `waiting` lists the targets that
  a running scan has not reached yet. Each port of a host has `searched`: whether its CVEs could be looked up.

### Security changes

- No security impact: the new route is read-only and requires sign-in like the others, the waiting targets are redacted
  like the target of a scan, and scanned text is still escaped before it reaches the page. The font is served by the dashboard itself, after sign-in,
  and the language header and parameter are checked against the supported languages. The values in a line of the scan output are
  redacted and cleaned of control characters before the line is stored, in every language.
  The new error codes name the reason that the error text already gave, so a refused sign-in reveals nothing more.
