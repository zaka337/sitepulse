# Changelog

## Unreleased

- The two MCP tools describe themselves in more detail: what each one does and does not do, what the parameters mean (including which address forms are accepted), and what every field of the result means. No change to the checks or the scores.

## 0.2.0

- New check (36 in all): **Post-quantum key exchange** (`sec-pq-kex`, security, weight 2). It opens one TLS 1.3 connection, sends the first message a browser sends (offering the hybrid group X25519MLKEM768 first, in a hello of a browser's size, about 2 KB), reads which group the server picks in its first reply, and closes the connection. A pass is X25519MLKEM768; a warning is TLS 1.3 with a classic group, no TLS 1.3, or a server that cannot cope with the larger hello; it is skipped (never failed) when the server cannot be asked. No new dependency. The probe goes through the same guard as every other request (guarded lookup at connect time, public addresses only, port 443 unless allowed, never an IP address, time and size limits) and is only made when the check is wanted.
- Scores can move slightly: the checks now weigh 120 points together (was 118), because the new check is worth 2. A site's score can change by up to about two points; a skipped check still counts for nothing.
- Fixed: the Content-Security-Policy advice named every possible problem, whichever one was found (a site with only `'unsafe-inline'` was told to remove `'unsafe-eval'`). Each problem now has its own advice, and only the ones found are shown.

## 0.1.0

First release.

- 35 checks in five categories (security, SEO, performance, accessibility, links), scored 0 to 100 with a letter grade, each finding with a suggested fix.
- Command line (`sitepulse <url>`) with text, Markdown and JSON output, `--only`, `--max-links`, `--timeout`, `--fail-under` for CI.
- MCP server (`sitepulse mcp` or `sitepulse-mcp`) with two read-only tools, `scan_website` and `list_checks`.
- Library API (`scan`, `formatText`, `formatMarkdown`, `topIssues`, ...).
- Safe fetching: private, local and reserved addresses refused by default (including disguised forms), checked again at connection time and on every redirect; size, time and redirect limits; no cookies or credentials sent.
