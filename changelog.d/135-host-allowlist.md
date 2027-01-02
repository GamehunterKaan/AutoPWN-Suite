### Functional changes

- The dashboard refuses a request whose `Host` is not `localhost`, an IP address, the `--web-host` name or a name in the
  new `AUTOPWN_WEB_ALLOWED_HOSTS`. Behind a proxy (`AUTOPWN_WEB_SECURE_COOKIE=1`) nothing changes until names are listed (#135).

### Security changes

- A web page can no longer reach the public sign-in endpoint through a name that it points to the dashboard's address
  (DNS rebinding) (#135).
