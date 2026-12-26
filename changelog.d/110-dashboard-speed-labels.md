### Functional changes

- The dashboard's speed lists name each value as Nmap does: 0 paranoid, 1 sneaky, 2 polite, 3 normal, 4 aggressive,
  5 insane. They called 1 "Paranoid" and 2 "Sneaky", while the scan ran `-T1` (sneaky) and `-T2` (polite) (#110).
- Speed 0 can be chosen for a scan and for a profile. A profile created through the API with speed 0 showed an empty
  speed in the dashboard, and saving it or starting a scan from it returned 400 (#110).

### Security changes

- No security impact: the scan ran the selected number before and after; only its label and the missing 0 change (#110).
