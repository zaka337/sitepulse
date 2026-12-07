#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import pkg from "../package.json" with { type: "json" };
import { CHECKS } from "./checks/index.js";
import { formatMarkdown } from "./report.js";
import { scan } from "./scan.js";
import { CATEGORIES, ScanError } from "./types.js";

/* The MCP server: lets an AI assistant (Claude, Cursor, VS Code Copilot, ...) check a website's health as a tool call.
   It runs on your machine over stdio. Two tools, both read-only:
     scan_website  - run the checks against a URL and get the report
     list_checks   - describe what is checked
   Addresses on private networks are refused unless SITEPULSE_ALLOW_PRIVATE=1 is set in the server's environment, so an
   assistant that is tricked by a hostile web page cannot be steered into probing your internal network. */

const allowPrivate = process.env["SITEPULSE_ALLOW_PRIVATE"] === "1";

const server = new McpServer(
  { name: "sitepulse", version: pkg.version },
  {
    instructions:
      "Use scan_website to check the health of a public website: security headers, SEO basics, performance hints, accessibility basics and broken links. " +
      "It returns a score, a grade and each finding with how to fix it. It needs no browser and changes nothing on the site. " +
      "Use list_checks to see exactly what is checked. Findings are automatic checks, not a full audit: say so when you summarise them.",
  },
);

const issueShape = z.object({
  id: z.string().describe("The check's id, as listed by list_checks"),
  category: z.enum(CATEGORIES).describe("The category the check belongs to"),
  title: z.string().describe("What the check looks at, in a few words"),
  status: z.enum(["warn", "fail"]).describe("warn means worth a look, fail means a problem"),
  message: z.string().describe("What was found on this page"),
  fix: z.string().optional().describe("What to change, in plain words"),
  details: z.array(z.string()).optional().describe("Examples or extra facts, for example the first few links that were broken"),
});

server.registerTool(
  "scan_website",
  {
    title: "Scan a website",
    description:
      `Scan one web page and return a health score from 0 to 100, a letter grade, and each problem found with a suggested fix. Runs ${CHECKS.length} read-only checks: ` +
      "security (HTTPS, HSTS, Content-Security-Policy and other headers, cookies, post-quantum key exchange), SEO (title, description, headings, robots.txt, sitemap), " +
      "performance (response time, compression, page size), accessibility (alt text, form labels, heading order) and a sample of the page's links. " +
      "Makes a few requests to the site (the page, robots.txt, the sitemap, some links, one TLS connection), changes nothing, and does not run JavaScript, so a page built in the browser is seen as its empty shell. " +
      "Stops after about 15 seconds. Refuses local and private network addresses, with an error that says why. An unreachable site is not an error: it comes back as a score of 0. " +
      "These are automatic checks, not a full audit; list_checks shows exactly what is checked.",
    inputSchema: {
      url: z
        .string()
        .min(1)
        .describe("The page to scan: a full address such as https://example.com/pricing, or just a host name such as example.com (https is assumed). Only http and https on ports 80 and 443; addresses with a user name or password are refused."),
      categories: z
        .array(z.enum(CATEGORIES))
        .optional()
        .describe("Run only these categories. Leave it out to run them all. A category that was not run has a null score."),
      maxLinks: z.number().int().min(0).max(30).optional().describe("How many links on the page to test, from 0 to 30 (default 12). 0 turns the link check off."),
    },
    outputSchema: {
      finalUrl: z.string().describe("The address that was scanned, after redirects"),
      score: z.number().describe("Health score from 0 to 100: points earned out of points possible"),
      grade: z.string().describe("Letter grade: A from 90, B from 80, C from 70, D from 55, otherwise F"),
      summary: z
        .object({ pass: z.number(), warn: z.number(), fail: z.number(), skip: z.number() })
        .describe("How many checks passed, warned, failed, or were skipped because they did not apply or could not run"),
      categoryScores: z.record(z.string(), z.number().nullable()).describe("Score from 0 to 100 for each category, or null when the category was not run or none of its checks applied"),
      issues: z.array(issueShape).describe("Only the checks that warned or failed, each with what was found and how to fix it"),
      notes: z.array(z.string()).describe("Remarks about the scan itself, for example that only the first part of a very large page was read"),
    },
    annotations: { title: "Scan a website", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  async ({ url, categories, maxLinks }) => {
    try {
      const report = await scan(url, { categories, maxLinks, allowPrivate });
      const issues = report.results
        .filter((r): r is typeof r & { status: "warn" | "fail" } => r.status === "warn" || r.status === "fail")
        .map((r) => ({ id: r.id, category: r.category, title: r.title, status: r.status, message: r.message, fix: r.fix, details: r.details }));
      return {
        content: [{ type: "text" as const, text: formatMarkdown(report) }],
        structuredContent: {
          finalUrl: report.finalUrl,
          score: report.score,
          grade: report.grade,
          summary: report.summary,
          categoryScores: Object.fromEntries(CATEGORIES.map((c) => [c, report.categories[c].score])),
          issues,
          notes: report.notes,
        },
      };
    } catch (e) {
      const message = e instanceof ScanError ? e.message : `The scan failed: ${e instanceof Error ? e.message : String(e)}`;
      return { isError: true, content: [{ type: "text" as const, text: message }] };
    }
  },
);

server.registerTool(
  "list_checks",
  {
    title: "List the checks",
    description:
      "List every check that scan_website runs, one per line: its id, category, weight in the score (a higher weight moves the score more), title, and what it looks at. " +
      "Takes no arguments and makes no requests. Use it to explain a finding, or to see what a scan covers before running one.",
    inputSchema: {},
    annotations: { title: "List the checks", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async () => ({
    content: [{ type: "text" as const, text: CHECKS.map((c) => `- ${c.id} (${c.category}, weight ${c.weight}): ${c.title}. ${c.description}`).join("\n") }],
  }),
);

const transport = new StdioServerTransport();
await server.connect(transport);
process.stderr.write(`sitepulse MCP server ${pkg.version} ready${allowPrivate ? " (private addresses allowed)" : ""}\n`);
