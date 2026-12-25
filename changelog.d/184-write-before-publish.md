### Functional changes

- Creating, editing or deleting a profile or schedule in the dashboard takes effect only after it was saved. When the
  save failed, the request returned an error but the change stayed active until a restart: trying again created a
  duplicate, and a schedule that was reported as failed still ran. A schedule that could not be turned off or deleted
  because the save failed therefore stays active (#184).
- On Windows, saving settings, profiles or schedules tries again for half a second when another program, such as a virus
  scanner, holds the file (#184).

### Security changes

- A schedule whose creation, edit or deletion was reported as failed no longer differs from the saved one, so the
  dashboard does not start scans that its owner was told were not scheduled (#184).
