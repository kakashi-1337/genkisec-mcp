import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";

const HTTPS = "https://";
const UA = { "User-Agent": "genkisec-mcp-worker/1.0" };
const BROWSER_HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
};

function createServer() {
  const server = new McpServer({
    name: "genkisec-mcp",
    version: "1.0.0",
  });

  // 1. NVD + CISA KEV + FIRST EPSS + Trickest CVE PoCs
  server.tool(
    "lookup_cve",
    "Get CVE details from NVD, EPSS exploit probability, CISA KEV status, and public PoCs from Trickest/Exploit-DB.",
    { cve: z.string().describe("CVE ID, e.g. CVE-2026-76825") },
    async ({ cve }) => {
      const id = cve.trim().toUpperCase();
      const year = id.split("-")[1];

      const nvdUrl = `${HTTPS}services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`;
      const epssUrl = `${HTTPS}api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}`;
      const trickestUrl = `${HTTPS}githubusercontent.com{year}/${id}.md`;
      const kevUrl = `${HTTPS}www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`;

      const [nvdRes, epssRes, trickestRes, kevRes] = await Promise.all([
        fetch(nvdUrl, { headers: UA }),
        fetch(epssUrl, { headers: UA }),
        year ? fetch(trickestUrl, { headers: UA }) : Promise.resolve(null),
        fetch(kevUrl, { headers: UA }),
      ]);

      let output = `# ${id}\n\n`;

      if (kevRes.ok) {
        const kevData: any = await kevRes.json();
        const hit = kevData?.vulnerabilities?.find((v: any) => v.cveID === id);
        if (hit) {
          output += `🚨 **CISA KEV (Actively Exploited):** ${hit.vulnerabilityName} | Due: ${hit.dueDate} | Ransomware: ${hit.knownRansomwareCampaignUse}\n\n`;
        }
      }

      if (epssRes.ok) {
        const epssData: any = await epssRes.json();
        const item = epssData?.data?.[0];
        if (item) {
          const pct = (parseFloat(item.epss) * 100).toFixed(2);
          const percentile = (parseFloat(item.percentile) * 100).toFixed(1);
          output += `**EPSS Exploit Probability:** ${pct}% (Percentile: ${percentile}%)\n`;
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

  // 2. Snyk Public Vulnerability DB (2-Step HTML Search -> SNYK-* Details)
  server.tool(
    "search_snyk_vuln",
    "Search Snyk Vulnerability DB via web search URL, extract SNYK-* advisory links, and fetch exact fix versions & details.",
    {
      query: z.string().describe("CVE ID (e.g. 'CVE-2026-76825') or package name (e.g. 'open-webui')"),
      fetchDetailsCount: z.number().min(1).max(5).default(2).describe("Number of top SNYK advisories to open"),
    },
    async ({ query, fetchDetailsCount }) => {
      const searchUrl = `${HTTPS}security.snyk.io/vuln?search=${encodeURIComponent(query.trim())}`;
      const searchRes = await fetch(searchUrl, { headers: BROWSER_HEADERS });

      if (!searchRes.ok) {
        return {
          content: [{ type: "text", text: `Snyk search failed (HTTP ${searchRes.status}). URL: ${searchUrl}` }],
          isError: true,
        };
      }

      const html = await searchRes.text();
      const matches = [...html.matchAll(/href=["'](\/vuln\/SNYK-[A-Z0-9-]+)["']/gi)].map((m) => m[1]);
      const uniquePaths = [...new Set(matches)];

      if (uniquePaths.length === 0) {
        return {
          content: [{ type: "text", text: `No SNYK advisories found for "${query}". Search URL: ${searchUrl}` }],
        };
      }

      const fullLinks = uniquePaths.map((p) => `${HTTPS}security.snyk.io${p}`);

      const detailedResults = await Promise.all(
        fullLinks.slice(0, fetchDetailsCount).map(async (vulnUrl) => {
          const detailRes = await fetch(vulnUrl, { headers: BROWSER_HEADERS });
          if (!detailRes.ok) return { url: vulnUrl, error: `HTTP ${detailRes.status}` };

          const detailHtml = await detailRes.text();
          const plainText = detailHtml
            .replace(/<script[\s\S]*?<\/script>/gi, " ")
            .replace(/<style[\s\S]*?<\/style>/gi, " ")
            .replace(/<[^>]+>/g, " ")
            .replace(/\s+/g, " ")
            .trim();

          const fixMatch = plainText.match(/How to fix\?\s*(.*?)(?:Overview|NVD Description|Details|References)/i);
          const descMatch = plainText.match(
            /(?:Overview|NVD Description)\s*(.*?)(?:References|PoC|Credits|Similar vulnerabilities)/i
          );
          const cwes = [...new Set([...plainText.matchAll(/CWE-\d+/g)].map((m) => m[0]))];

          return {
            url: vulnUrl,
            howToFix: fixMatch ? fixMatch[1].trim().slice(0, 300) : "Check page for fix version",
            cwes,
            description: descMatch ? descMatch[1].trim().slice(0, 800) : plainText.slice(0, 800),
          };
        })
      );

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                query,
                searchUrl,
                totalMatchedAdvisories: fullLinks.length,
                allSnykLinks: fullLinks.slice(0, 15),
                topAdvisoryDetails: detailedResults,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  // 3. Google OSV.dev Package & Version Lookup
  server.tool(
    "query_osv",
    "Query Google OSV database by package name, ecosystem, and optional version.",
    {
      packageName: z.string().describe("Package name, e.g. 'open-webui', 'next', 'axios'"),
      ecosystem: z.string().optional().describe("Optional: npm, PyPI, Go, Maven, Packagist, RubyGems, crates.io"),
      version: z.string().optional().describe("Optional specific version"),
    },
    async ({ packageName, ecosystem, version }) => {
      const osvUrl = `${HTTPS}api.osv.dev/v1/query`;
      const body: any = {
        package: { name: packageName, ...(ecosystem ? { ecosystem } : {}) },
        ...(version ? { version } : {}),
      };

      const res = await fetch(osvUrl, {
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

  // 4. GitHub Security Advisories (GHSA)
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

      const ghsaUrl = `${HTTPS}github.com{params.toString()}`;
      const res = await fetch(ghsaUrl, {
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

  // 5. ProjectDiscovery Nuclei Templates Search
  server.tool(
    "search_nuclei_templates",
    "Search public Nuclei YAML detection templates by CVE ID or software keyword.",
    {
      query: z.string().describe("CVE ID or software keyword, e.g. 'CVE-2024-3094' or 'grafana'"),
      fetchYaml: z.boolean().default(false).describe("Set true to fetch the raw YAML content of the top match"),
    },
    async ({ query, fetchYaml }) => {
      const searchCodeUrl = `${HTTPS}github.com{encodeURIComponent(query)}+repo:projectdiscovery/nuclei-templates&per_page=10`;
      const res = await fetch(searchCodeUrl, {
        headers: { ...UA, Accept: "application/vnd.github+json" },
      });

      if (!res.ok) {
        return {
          content: [{ type: "text", text: `GitHub Code Search rate-limited or failed (HTTP ${res.status})` }],
          isError: true,
        };
      }

      const data: any = await res.json();
      const items = (data.items || []).map((i: any) => ({
        name: i.name,
        path: i.path,
        raw_url: `${HTTPS}githubusercontent.com{i.path}`,
      }));

      if (fetchYaml && items.length > 0) {
        const yamlRes = await fetch(items[0].raw_url, { headers: UA });
        const yamlText = yamlRes.ok ? await yamlRes.text() : "Failed to load raw YAML";
        return {
          content: [{ type: "text", text: `Top Match: ${items[0].path}\n\n\`\`\`yaml\n${yamlText}\n\`\`\`` }],
        };
      }

      return { content: [{ type: "text", text: JSON.stringify(items, null, 2) }] };
    }
  );
  // 7. Search Public Exploits (Sploitus Aggregator + GitHub PoC Repositories)
  server.tool(
    "search_exploits",
    "Search public exploits and PoCs across Exploit-DB, Metasploit, PacketStorm, and GitHub repositories.",
    {
      query: z.string().describe("CVE ID or software/keyword, e.g. 'CVE-2024-3094', 'wordpress', 'open-webui'"),
      limit: z.number().min(1).max(15).default(8).describe("Max results per source"),
    },
    async ({ query, limit }) => {
      const q = query.trim();

      // Source 1: Sploitus Exploit Aggregator (safe URL construction)
      const sploitusOrigin = `${HTTPS}sploitus.com`;
      const sploitusApi = `${sploitusOrigin}/api/exploits`;
      const sploitusPromise = fetch(sploitusApi, {
        method: "POST",
        headers: {
          ...BROWSER_HEADERS,
          "Content-Type": "application/json",
          Origin: sploitusOrigin,
          Referer: `${sploitusOrigin}/`,
        },
        body: JSON.stringify({
          type: "exploits",
          sort: "default",
          query: q,
          title: false,
          offset: 0,
        }),
      })
        .then(async (r) => {
          if (!r.ok) return { error: `HTTP ${r.status}`, exploits: [] };
          const data: any = await r.json();
          const items = (data.exploits || []).slice(0, limit).map((e: any) => ({
            title: e.title,
            score: e.score,
            type: e.type,
            published: e.published,
            href: e.href,
            sourcePreview: e.source ? String(e.source).slice(0, 400) : undefined,
          }));
          return { total: data.exploits_total ?? items.length, exploits: items };
        })
        .catch((err) => ({ error: String(err), exploits: [] }));

      // Source 2: GitHub Public PoC & Exploit Repositories (safe URL construction)
      const ghQuery = `${q} (exploit OR poc OR vulnerability)`;
      const ghApi = new URL("/search/repositories", `${HTTPS}github.com`);
      ghApi.searchParams.set("q", ghQuery);
      ghApi.searchParams.set("sort", "updated");
      ghApi.searchParams.set("per_page", String(limit));

      const ghPromise = fetch(ghApi.toString(), {
        headers: { ...UA, Accept: "application/vnd.github+json" },
      })
        .then(async (r) => {
          if (!r.ok) return { error: `HTTP ${r.status}`, repos: [] };
          const data: any = await r.json();
          const repos = (data.items || []).map((repo: any) => ({
            name: repo.full_name,
            stars: repo.stargazers_count,
            updated_at: repo.updated_at,
            description: repo.description,
            url: repo.html_url,
          }));
          return { total: data.total_count ?? repos.length, repos };
        })
        .catch((err) => ({ error: String(err), repos: [] }));

      const [sploitus, githubPocs] = await Promise.all([sploitusPromise, ghPromise]);

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                query: q,
                exploitDbAndMetasploit: sploitus,
                githubPocRepos: githubPocs,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  // 6. Exploit-DB Raw Code via GitLab Mirror
  server.tool(
    "get_exploitdb_raw",
    "Fetch raw exploit code from Exploit-DB GitLab mirror (e.g. 'exploits/php/webapps/51234.py').",
    {
      filePath: z.string().describe("Relative path in Exploit-DB repo, e.g. 'exploits/php/webapps/51234.py'"),
    },
    async ({ filePath }) => {
      const cleanPath = filePath.startsWith("exploits/") ? filePath : `exploits/${filePath.replace(/^\/+/, "")}`;
      const rawUrl = `${HTTPS}gitlab.com{cleanPath}`;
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
      return Response.json(
        { status: "ok", server: "genkisec-mcp", endpoint: "/mcp", transport: "streamable-http" },
        { headers: CORS }
      );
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
