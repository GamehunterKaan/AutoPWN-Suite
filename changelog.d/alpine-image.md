### Functional changes

- The Docker image is built on Alpine Linux instead of Debian and comes with Nmap 7.992 instead of 7.95. An image that
  is built on it and installs packages has to use `apk` instead of `apt-get`. The image no longer contains pip.
  It also corrects a bug of Nmap 7.992 that kept most version detection scripts from running (nmap/nmap#3557).
- `scripts/update_base_image.py` pins the base image and the exact version of every Alpine package in it, and
  `scripts/collect_changelog.py` now runs it for each release. A pull request that changes the image or the version
  builds the image twice, compares the bytes and scans it.

### Security changes

- The image of 2.13.0 contained packages with known vulnerabilities, three of them rated critical. The review found none
  that AutoPWN Suite exposes. The new image has the fixed versions, among them Nmap 7.992, whose fixes stop a hostile
  target from hanging or crashing some scans.
- A release now stops when a package in its image, not only a Python package, has a known vulnerability. Alpine deletes
  replaced package versions, so an older release's image cannot be rebuilt from its source once one of them is gone.
