### Functional changes

- The dashboard's webhook can send its message in the format of a Slack or Microsoft Teams incoming webhook. The
  default stays the JSON event of earlier releases (#147).

### Security changes

- With a signing secret (in Settings, or a file named by `AUTOPWN_WEBHOOK_SECRET_FILE`), each webhook delivery carries
  the time and an HMAC-SHA256 of the time and the body, so the receiver can refuse a forged or replayed request. The
  secret is masked in the settings answer like the SMTP password (#147).
