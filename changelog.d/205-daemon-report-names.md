### Functional changes

- With a scan interval (the daemon), a generated report name has the time as well as the date,
  `YYYY-MM-DD_HH-MM-SS_<target>`, so a scan no longer replaces the report of an earlier scan of the same day. A single
  run keeps its name, and so does a path given with `--output`. Old reports are not deleted (#205).

### Security changes

- No security impact: the reports are written to the same directory with the same permissions as before (#205).
