# Security policy

Tapis is a security tool: it reads MCP tool-list files that may come from untrusted servers. Reports about Tapis itself are especially welcome.

## Reporting a problem

Please open a GitHub issue in this repository describing the problem and how to reproduce it. If a report involves a real tool list that contains sensitive material, please reduce it to a small made-up example first; do not paste secrets, credentials or private tool definitions into an issue.

## Responsible disclosure

If you find a way to make Tapis execute code, read files it was not asked to read, send data anywhere, or misreport a dangerous tool list as clean, please report it promptly via a GitHub issue and give the maintainer a reasonable chance to fix it before publishing details. Fixes for confirmed issues will be released as a new version and noted in the repository.

## Scope

This policy covers the Tapis command-line tool (`bin/tapis.js`) and the GitHub Action in this repository. Tapis runs offline and only reads the files named on its command line; it never contacts the servers whose tool lists it audits.
