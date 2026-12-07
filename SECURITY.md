# Security policy

## Supported versions

Fixes are made in the latest release on npm (currently 0.2.x). Please check that the problem still exists in the latest version before you report it.

## Reporting a vulnerability

Please report it privately, not in a public issue.

1. Open the [Security tab](https://github.com/zaka337/sitepulse/security) of this repository and choose **Report a vulnerability** (GitHub's private reporting).
2. If that option is not shown, open an issue titled "Security contact request" with no details in it, and I will arrange a private way for you to send them.

Please include the version, what you did, what you expected, what happened, and how it could be abused. A short script, or a made-up page that shows the problem, helps most.

This is a small project maintained by one person. I will reply as soon as I can, fix confirmed problems in a new release, and credit you in the changelog if you would like that.

## What counts as a security problem

sitepulse fetches the address it is given, so the fetching code matters most (see "Safety" in the README). These count:

- A way to make the scanner or the MCP server connect to a private, local or reserved address when it should refuse, for example through a redirect, a DNS answer, a link on the scanned page, or the TLS key exchange probe.
- A way to make it send cookies, credentials or other data that it should not send.
- A page that makes a scan use much more memory or time than the documented size, time and redirect limits allow.
- A way for the person calling the MCP tool, or the model behind it, to switch on the private-address option. Only the person who configures the server should control that.

## Things to know

- A report can quote text taken from the scanned page, such as its title, a heading or a link address. That text is untrusted: a hostile page can put instructions in it. Whoever reads a report, a person or an AI assistant, should treat it as data and not as instructions.
- Scanning private addresses works only when the operator opts in (`--allow-private`, the `allowPrivate` option, or `SITEPULSE_ALLOW_PRIVATE=1` in the MCP server's environment). That is a setting, not a vulnerability.
- A finding about a site that sitepulse scanned, such as "no HSTS header", is not a vulnerability in sitepulse.
- A wrong or missing result from a check is a bug, not a vulnerability. Please open a normal issue for it.
