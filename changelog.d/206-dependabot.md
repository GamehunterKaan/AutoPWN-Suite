### Functional changes

- CI: Dependabot proposes weekly updates of the pinned GitHub Actions and of the fuzzing base image (#206).

### Security changes

- Pinned actions no longer stay at an old version until somebody looks. An action's update waits until its release is a
  week old. A weekly read-only workflow, `pinned-inputs.yml`, fails once the Debian snapshot and base image of the
  container or the interpreter of the standalone binaries were pinned more than 90 days ago, because Dependabot does not
  cover them (#206).
