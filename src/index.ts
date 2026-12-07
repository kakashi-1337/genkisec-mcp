import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";

const UA = { "User-Agent": "mcp-bugbounty-worker/1.0" };

function createServer() {
  const server = new McpServer({
    name: "mcp-bugbounty-http",
    version: "1.0.0",
  });

  // 1. Lookup CVE details + Trickest PoCs + CISA KEV status
  server.tool(
    "lookup_cve",
    "Get CVE details from NVD, public PoCs (Exploit-DB/GitHub via Trickest), and check if actively exploited in CISA KEV.",
    { cve: z.string().describe("CVE ID, e.g. CVE-2024-3094") },
    async ({ cve }) => {
      const id = cve.trim().toUpperCase();
      const year = id.split("-")[1];

      const [nvdRes, trickestRes, kevRes] = await Promise.all([
        fetch(`https://nist.gov{encodeURIComponent(id)}`, { headers: UA }),
        year
          ? fetch(`https://githubusercontent.com{year}/${id}.md`, { headers: UA })
          : Promise.resolve(null),
        fetch("https://cisa.gov", { headers: UA }),
      ]);

      let output = `# ${id}\n\n`;

      if (kevRes.ok) {
        const kevData: any = await kevRes.json();
        const hit = kevData?.vulnerabilities?.find((v: any) => v.cveID === id);
        if (hit) {
          output += `🚨 **CISA KEV ALERT (Actively Exploited):** ${hit.vulnerabilityName} | Due: ${hit.dueDate} | Ransomware: ${hit.knownRansomwareCampaignUse}\n\n`;
        }
      }

      if (nvdRes.ok) {
        const nvdData: any = await nvdRes.json();
        const vuln = nvdData?.vulnerabilities?.[0]?.cve;
        if (vuln) {
          const desc = vuln.descriptions?.find((d: any) => d.lang === "en")?.value || "No description";
          const cvss =
            vuln.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
            vuln.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
            "N/A";
          output += `**CVSS Score:** ${cvss}\n**Published:** ${vuln.published}\n**Description:** ${desc}\n\n`;
        }
      }

      if (trickestRes && trickestRes.ok) {
        const md = await trickestRes.text();
        output += `## Public PoCs & Exploit-DB References\n${md}\n`;
      } else {
        output += `No Trickest PoC markdown found for ${id}.\n`;
      }

      return { content: [{ type: "text", text: output }] };
    }
  );

  // 2. Query OSV.dev (Package & Version Vulnerability Lookup)
  server.tool(
    "query_osv",
    "Query Google OSV database by package name, ecosystem, and optional version.",
    {
      packageName: z.string().describe("Package name, e.g. 'next', 'express', 'lodash', 'requests'"),
      ecosystem: z
        .string()
        .optional()
        .describe("Optional ecosystem: npm, PyPI, Go, Maven, Packagist, RubyGems, crates.io"),
      version: z.string().optional().describe("Optional specific version, e.g. '14.1.0'"),
    },
    async ({ packageName, ecosystem, version }) => {
      const body: any = {
        package: {
          name: packageName,
          ...(ecosystem ? { ecosystem } : {}),
        },
        ...(version ? { version } : {}),
      };

      const res = await fetch("https://osv.dev", {
        method: "POST",
        headers: { ...UA, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

      if (!res.ok) {
        return { content: [{ type: "text", text: `OSV API error: HTTP ${res.status}` }], isError: true };
      }

      const data: any = await res.json();
      const vulns = (data.vulns || []).slice(0, 15).map((v: any) => ({
        id: v.id,
        aliases: v.aliases,
        summary: v.summary,
        published: v.published,
        references: (v.references || []).slice(0, 3).map((r: any) => r.url),
      }));

      return {
        content: [{ type: "text", text: vulns.length ? JSON.stringify(vulns, null, 2) : "No OSV vulnerabilities found." }],
      };
    }
  );

  // 3. Search GitHub Security Advisories (GHSA)
  server.tool(
    "search_ghsa",
    "Search GitHub Security Advisories by keyword, software, or CVE.",
    {
      query: z.string().describe("Search term, e.g. 'wordpress', 'graphql', 'oauth'"),
      severity: z.enum(["low", "medium", "high", "critical"]).optional(),
      limit: z.number().min(1).max(20).default(10),
    },
    async ({ query, severity, limit }) => {
      const params = new URLSearchParams({ q: query, per_page: String(limit) });
      if (severity) params.set("severity", severity);

      const res = await fetch(`https://github.com{params.toString()}`, {
        headers: { ...UA, Accept: "application/vnd.github+json" },
      });

      if (!res.ok) {
        return { content: [{ type: "text", text: `GitHub Advisory API error: HTTP ${res.status}` }], isError: true };
      }

      const advisories: any[] = await res.json();
      const results = advisories.map((a) => ({
        ghsa_id: a.ghsa_id,
        cve_id: a.cve_id,
        severity: a.severity,
        cvss: a.cvss?.score,
        summary: a.summary,
        published_at: a.published_at,
        url: a.html_url,
      }));

      return { content: [{ type: "text", text: JSON.stringify(results, null, 2) }] };
    }
  );

  // 4. Fetch raw Exploit-DB code from GitLab mirror
  server.tool(
    "get_exploitdb_raw",
    "Fetch raw exploit code from Exploit-DB GitLab mirror (e.g. 'exploits/php/webapps/51234.py').",
    {
      filePath: z.string().describe("Relative path in Exploit-DB repo, e.g. 'exploits/php/webapps/51234.py'"),
    },
    async ({ filePath }) => {
      const cleanPath = filePath.startsWith("exploits/") ? filePath : `exploits/${filePath.replace(/^\/+/, "")}`;
      const rawUrl = `https://gitlab.com{cleanPath}`;
      const res = await fetch(rawUrl, { headers: UA });

      if (!res.ok) {
        return { content: [{ type: "text", text: `Failed to fetch ${rawUrl} (HTTP ${res.status})` }], isError: true };
      }

      const code = await res.text();
      return { content: [{ type: "text", text: `Source: ${rawUrl}\n\n\`\`\`\n${code}\n\`\`\`` }] };
    }
  );

  return server;
}

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, mcp-session-id, mcp-protocol-version",
};

export default {
  async fetch(request: Request): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    const url = new URL(request.url);

    if (url.pathname === "/" || url.pathname === "/health") {
      return Response.json({ status: "ok", endpoint: "/mcp", transport: "streamable-http" }, { headers: CORS });
    }

    if (url.pathname === "/mcp") {
      const server = createServer();
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });

      await server.connect(transport);
      const res = await transport.handleRequest(request);
      const headers = new Headers(res.headers);
      Object.entries(CORS).forEach(([k, v]) => headers.set(k, v));

      return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
    }

    return new Response("Not Found. Use /mcp", { status: 404, headers: CORS });
  },
};
