### Functional changes

- The Windows binary of a stable release is published without an Authenticode signature until SignPath has imported the
  project's certificate, as in 2.11.0 and earlier, so Windows SmartScreen can warn about it. The release notes say so. A
  prerelease's Windows binary still gets SignPath's test signature.

### Security changes

- Verify the Windows binary with the Sigstore-signed `SHA256SUMS`, as before. Only a reviewed switch
  (`STABLE_RELEASES_SIGNED`) lets a stable release through unsigned: a signing request that fails still stops the release.
