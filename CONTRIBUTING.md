# Contributing to sitepulse

Thank you for your interest. sitepulse is a small project maintained by one person, so I may take a few days to reply, but every issue and pull request gets read. Disagreeing about a check is welcome; please keep it respectful.

## Ways to help

- **Try it on a site you know.** If a check gave a wrong result, or its advice does not fit what you see on your site, open a [bug report](https://github.com/zaka337/sitepulse/issues/new?template=bug_report.yml). Reports from real sites are the most useful thing you can send.
- **Suggest a check.** Use the [new check form](https://github.com/zaka337/sitepulse/issues/new?template=new_check.yml). A good idea is one small question that a static scan can answer: something in the HTML, the response headers, robots.txt, the sitemap or the TLS handshake.
- **Send a fix or a new check.** For a small fix, go straight to a pull request. For anything bigger, or anything that changes what the scanner fetches, open an issue first so we can agree on the approach before you spend time on it.
- **Improve the wording.** The messages and fixes in a report are the product. If one is unclear, too long or wrong, a pull request that rewrites it is welcome.

## Setting up

You need Node.js 20 or later.

```bash
git clone https://github.com/zaka337/sitepulse.git
cd sitepulse
npm install
npm run check      # type-check, run the tests, build
```

`npm test` runs only the tests. It builds the project first, because the command line and MCP tests run the built files. The tests start a real local web server and never use the internet. CI runs `npm run check` on Linux and Windows, with Node.js 20 and 22.

## How the code is organised

- `src/checks/*.ts`: the checks, one file per category. A check is a pure function of what was fetched, so it is tested with a made-up page and no network.
- `src/net/guard.ts` and `src/net/fetcher.ts`: the safe HTTP client. `src/net/pqprobe.ts` is the TLS key exchange probe.
- `src/scan.ts`: fetches what the checks need, in parallel, under a time budget. `src/score.ts` and `src/report.ts` turn the results into a score and a report.
- `src/cli.ts` and `src/mcp.ts`: the command line and the MCP server.
- `test/`: the tests, which run against a local fixture server and the built files in `dist/`.

## Adding a check

1. Open the file for the check's category in `src/checks/` and add an entry to the exported array. A check has:
   - `id`: short and unique, starting with the category prefix (`sec-`, `seo-`, `perf-`, `a11y-` or `links-`), for example `seo-title`.
   - `category`, `title` and `description`. The description says what the check looks at and why it matters. It is shown by `sitepulse --list-checks` and by the MCP tool `list_checks`.
   - `weight`: how much the check counts towards the score, from 1 to 10 (HTTPS is 10, a favicon is 1).
   - `needs`: only if the check uses an extra request that the scanner already makes (robots.txt, the sitemap, the `http://` version of the address, the favicon, a sample of links, the TLS probe).
   - `run(ctx)`: returns `pass`, `warn`, `fail` or `skip`, with a message. `warn` and `fail` also give a fix, in plain words, specific to the problem found. Use `skip` when the check does not apply to the page (no forms, so nothing to label); a skipped check is left out of the score.
2. Add tests to `test/checks.test.ts` with made-up pages: one that passes, and one for each way the check can warn or fail.
3. Update the check table under "What it checks" in the README (the counts per category too), and add a line under a new `## Unreleased` heading at the top of `CHANGELOG.md`.
4. Run `npm run check`.

A check that needs something the scanner does not fetch yet (another address, another kind of connection) changes what the tool sends to other people's servers, so please open an issue first.

## Ground rules

- **Safety comes first.** Everything that makes a request goes through `src/net`. Do not add another way to fetch, and do not loosen a refusal (private and local addresses, schemes, ports, redirects, size and time limits). A change in `src/net` needs an attack-style test, like the ones in `test/guard.test.ts` and `test/fetcher.test.ts`.
- **Read-only and polite.** No crawling, no cookies, no running the page's JavaScript, and nothing sent anywhere except the requests to the site being scanned.
- **Few dependencies.** The package has three runtime dependencies and `test/package.test.ts` pins that list. A new one needs a strong reason.
- **Plain messages.** One specific problem and one specific fix, in words that a site owner who is not an expert can follow.
- **CI must pass** on Linux and Windows, with Node.js 20 and 22.

## Pull requests

- Keep one change in each pull request, and say in the description what it does and why. Link the issue if there is one.
- Include tests for the behaviour you changed.
- Write commit messages with a short first line that says what changed.

## Security problems

Please do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contribution is released under the project's [MIT license](LICENSE).
