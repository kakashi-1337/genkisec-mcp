import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";

const UA = { "User-Agent": "mcp-bugbounty-worker/1.0" };

function createServer() {
  const server = new McpServer({
    name: "mcp-bugbounty-http",
    version: "1.0.0",
  });

  // 1. Lookup CVE details + public PoCs / Exploit-DB links via HTTP
  server.tool(
    "lookup_cve",
    "Get CVE details, CVSS score, and public PoCs (Exploit-DB, GitHub, HackerOne) via direct HTTP.",
    { cve: z.string().describe("CVE ID, e.g. CVE-2024-3094") },
    async ({ cve }) => {
      const id = cve.trim().toUpperCase();
      const year = id.split("-")[1];

      const [nvdRes, trickestRes] = await Promise.all([
        fetch(`https://nist.gov{encodeURIComponent(id)}`, { headers: UA }),
        year
          ? fetch(`https://githubusercontent.com{year}/${id}.md`, { headers: UA })
          : Promise.resolve(null),
      ]);

      let output = `# ${id}\n\n`;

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
        output += `## Public PoCs & References (Trickest / Exploit-DB)\n${md}\n`;
      } else {
        output += `No indexed PoC markdown found in Trickest for ${id}.\n`;
      }

      return { content: [{ type: "text", text: output }] };
    }
  );

  // 2. Search CVEs & Advisories by product/keyword via HTTP
  server.tool(
    "search_vulns",
    "Search CVEs and security advisories by software, plugin, or keyword.",
    {
      query: z.string().describe("Keyword, e.g. 'wordpress', 'fortinet', 'next.js'"),
      limit: z.number().min(1).max(20).default(10),
    },
    async ({ query, limit }) => {
      const res = await fetch(
        `https://github.com{encodeURIComponent(query)}&per_page=${limit}`,
        { headers: { ...UA, Accept: "application/vnd.github+json" } }
      );

      if (!res.ok) {
        const nvdFallback = await fetch(
          `https://nist.gov{encodeURIComponent(query)}&resultsPerPage=${limit}`,
          { headers: UA }
        );
        const data: any = await nvdFallback.json();
        const items = (data?.vulnerabilities || []).map((v: any) => ({
          cve: v.cve.id,
          published: v.cve.published,
          description: v.cve.descriptions?.[0]?.value,
        }));
        return { content: [{ type: "text", text: JSON.stringify(items, null, 2) }] };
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

  // 3. Fetch raw Exploit-DB code directly from GitLab mirror via HTTP
  server.tool(
    "get_exploitdb_raw",
    "Fetch raw exploit code directly from Exploit-DB GitLab mirror using its file path (e.g. 'exploits/php/webapps/51234.py').",
    {
      filePath: z
        .string()
        .describe("Exploit-DB relative path, e.g. 'exploits/linux/local/50000.c' or 'php/webapps/51234.py'"),
    },
    async ({ filePath }) => {
      const cleanPath = filePath.startsWith("exploits/") ? filePath : `exploits/${filePath.replace(/^\/+/, "")}`;
      const rawUrl = `https://gitlab.com{cleanPath}`;
      const res = await fetch(rawUrl, { headers: UA });

      if (!res.ok) {
        return {
          content: [{ type: "text", text: `Failed to fetch ${rawUrl} (HTTP ${res.status})` }],
          isError: true,
        };
      }

      const code = await res.text();
      return {
        content: [{ type: "text", text: `Source: ${rawUrl}\n\n\`\`\`\n${code}\n\`\`\`` }],
      };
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
