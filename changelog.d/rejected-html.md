### Functional changes

- A page that the HTML parser refuses no longer ends the web checks. The crawler, the content checks, the host-header
  probes and the reflected XSS check note that the page was not fully analysed and go on, so the scan is reported as
  partial. Which pages are refused depends on the versions of Python and Beautiful Soup. With the locked Beautiful Soup
  4.13.4 they include `<![DATA[ x ]]>` on Python 3.11.9, a page that ends with `&#0f` on 3.14.4, and a character
  reference of 5,000 digits on both.

### Security changes

- AUTOPWN-SA-2026-025: a scanned site could end a CLI scan early with a page that the HTML parser refuses: the scan stopped with a
  traceback, later targets were not scanned and no report was saved. In the dashboard the remaining web checks of that
  endpoint were lost, and it was marked partial. The effect is on availability only.
