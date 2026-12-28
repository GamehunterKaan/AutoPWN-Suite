### Functional changes

- The Docker images of new releases carry the labels `org.opencontainers.image.revision` (the source commit) and
  `org.opencontainers.image.version`. The signature backfill needs them and refused every image since v2.7.0, which had
  none. The images already published stay as they are and cannot be backfilled (#179).

### Security changes

- Signatures can be added later to a new release whose own signing failed. The check that ties an image to its reviewed
  commit is unchanged (#179).
