# Change notes

Each pull request adds its own file here instead of editing [CHANGELOG.md](../CHANGELOG.md), so that merging one
pull request does not put the others in conflict. Name the file after the issue or the branch, for example
`199-no-systemd.md`, and give it both sections:

```markdown
### Functional changes

- What changes for a user, with the issue number (#199).

### Security changes

- The security effect, or "No security impact" and why (#199).
```

`tests/unit/test_collect_changelog.py` checks the format. At a release, `scripts/collect_changelog.py` moves the
notes into `CHANGELOG.md` and deletes the files.
