# Security policy

## Responsible use

Vigil is a defensive tool. Only scan systems you own or have explicit written permission to test.
Vigil refuses public targets unless you assert authorization (`--authorized`, the UI checkbox) or list
them in a scope file. Active checks (SQL-injection detection) are off by default, detect only, and never
extract data.

## Running the service safely

- Set `VIGIL_TOKEN` before exposing the web service beyond `localhost`.
- Serve it behind HTTPS (a reverse proxy) and set `VIGIL_SECURE_COOKIE=1`.
- The Docker image runs as an unprivileged user and stores data only in `/data`.

## Reporting a vulnerability in Vigil

Please open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue.
