### Functional changes

- Web checks of an HTTPS target with certificate verification read the CA bundle once instead of for every request. A
  verified request now costs about as much as an unverified one (#174).

### Security changes

- Which certificates are accepted does not change. Unverified requests never use the kept CA store, and a CA file that
  changed is read again (#174).
