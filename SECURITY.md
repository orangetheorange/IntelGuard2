# Security policy

## Responsible use

IntelGuard2 is a defensive tool. Only scan systems you own or have explicit written permission to test.
IntelGuard2 refuses public targets unless you assert authorization (`--authorized`, the UI checkbox) or list
them in a scope file. Active checks (SQL-injection detection) are off by default, detect only, and never
extract data.

## Running the service safely

- Create the administrator account before exposing the web service beyond `localhost`
  (the first visitor becomes admin), and keep registration on "approval" or "closed".
- Serve it behind HTTPS (a reverse proxy) and set `INTELGUARD_SECURE_COOKIE=1`.
- The Docker image runs as an unprivileged user and stores data only in `/data`.

## Reporting a vulnerability in IntelGuard2

Please open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue.
