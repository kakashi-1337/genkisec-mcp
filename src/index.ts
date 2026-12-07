import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";

// ---------------------------------------------------------------------------
// Env bindings (set via `wrangler secret put NAME`) -- lahat optional
//   GITHUB_TOKEN -> para sa mas mataas na GitHub API rate limit at code search
//   NVD_API_KEY  -> para sa mas mataas na NVD rate limit
// ---------------------------------------------------------------------------
export interface Env {
  GITHUB_TOKEN?: string;
  NVD_API_KEY?: string;
}

const UA = { "User-Agent": "genkitechlabs-mcp-worker/1.0" };
const BROWSER_HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
};

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const GHSA_RE = /^GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/;

const GH_API = "https://api.github.com";
const GH_RAW = "https://raw.githubusercontent.com";

async function safeFetch(url: string, init: RequestInit = {}, timeoutMs = 15000): Promise<Response | null> {
  try {
    return await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  } catch {
    return null;
  }
}

async function safeJson<T = any>(res: Response | null): Promise<T | null> {
  if (!res || !res.ok) return null;
  try {
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

const text = (t: string, isError = false) => ({
  content: [{ type: "text" as const, text: t }],
  isError,
});

function ghHeaders(env: Env): Record<string, string> {
  return {
    ...UA,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    ...(env.GITHUB_TOKEN ? { Authorization: `Bearer ${env.GITHUB_TOKEN}` } : {}),
  };
}

function createServer(env: Env) {
  const server = new McpServer({
    name: "genkisec-mcp",
    version: "1.0.0",
  });

  // 1. NVD + CISA KEV + FIRST EPSS + Trickest CVE PoCs
  server.tool(
    "lookup_cve",
    "Get CVE details from NVD, EPSS exploit probability, CISA KEV status, and public PoCs from Trickest/Exploit-DB.",
    { cve: z.string().describe("CVE ID, e.g. CVE-2024-3094") },
    async ({ cve }) => {
      const id = cve.trim().toUpperCase();
      if (!CVE_RE.test(id)) return text(`Invalid CVE ID: "${cve}". Expected format CVE-YYYY-NNNN.`, true);
      const year = id.split("-")[1];

      const nvdUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`;
      const epssUrl = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}`;
      const trickestUrl = `${GH_RAW}/trickest/cve/main/${year}/${id}.md`;
      const kevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

      const [nvdRes, epssRes, trickestRes, kevRes] = await Promise.all([
        safeFetch(nvdUrl, { headers: { ...UA, ...(env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {}) } }),
        safeFetch(epssUrl, { headers: UA }),
        safeFetch(trickestUrl, { headers: UA }),
        safeFetch(kevUrl, { headers: UA }, 25000),
      ]);

      let output = `# ${id}\n\n`;

      const kevData = await safeJson<any>(kevRes);
      const kevHit = kevData?.vulnerabilities?.find((v: any) => v.cveID === id);
      if (kevHit) {
        output += `🚨 **CISA KEV (Actively Exploited):** ${kevHit.vulnerabilityName} | Due: ${kevHit.dueDate} | Ransomware: ${kevHit.knownRansomwareCampaignUse}\n\n`;
      } else if (kevData) {
        output += `CISA KEV: not listed.\n\n`;
      }

      const epssData = await safeJson<any>(epssRes);
      const epssItem = epssData?.data?.[0];
      if (epssItem) {
        const pct = (parseFloat(epssItem.epss) * 100).toFixed(2);
        const percentile = (parseFloat(epssItem.percentile) * 100).toFixed(1);
        output += `**EPSS Exploit Probability:** ${pct}% (Percentile: ${percentile}%)\n\n`;
      }

      const nvdData = await safeJson<any>(nvdRes);
      const vuln = nvdData?.vulnerabilities?.[0]?.cve;
      if (vuln) {
        const desc = vuln.descriptions?.find((d: any) => d.lang === "en")?.value || "No description";
        const m = vuln.metrics;
        const cvss =
          m?.cvssMetricV40?.[0]?.cvssData?.baseScore ??
          m?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
          m?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
          "N/A";
        const severity =
          m?.cvssMetricV40?.[0]?.cvssData?.baseSeverity ??
          m?.cvssMetricV31?.[0]?.cvssData?.baseSeverity ??
          m?.cvssMetricV30?.[0]?.cvssData?.baseSeverity ??
          "";
        output += `**CVSS Score:** ${cvss} ${severity}\n**Published:** ${vuln.published}\n**Description:** ${desc}\n\n`;
      } else {
        output += `NVD: no data (${nvdRes ? `HTTP ${nvdRes.status}` : "request failed"}). Baka rate-limited — mag-set ng NVD_API_KEY.\n\n`;
      }

      if (trickestRes && trickestRes.ok) {
        const md = await trickestRes.text();
        output += `## Public PoCs & Exploit-DB References\n${md.slice(0, 6000)}\n`;
      } else {
        output += `No Trickest PoC markdown found for ${id}.\n`;
      }

      return text(output);
    }
  );

  // 2. Snyk Public Vulnerability DB (2-Step HTML Search -> SNYK-* Details)
  server.tool(
    "search_snyk_vuln",
    "Search Snyk Vulnerability DB via web search URL, extract SNYK-* advisory links, and fetch exact fix versions & details.",
    {
      query: z.string().describe("CVE ID (e.g. 'CVE-2024-3094') or package name (e.g. 'open-webui')"),
      fetchDetailsCount: z.number().min(1).max(5).default(2).describe("Number of top SNYK advisories to open"),
    },
    async ({ query, fetchDetailsCount }) => {
      const searchUrl = `https://security.snyk.io/vuln?search=${encodeURIComponent(query.trim())}`;
      const searchRes = await safeFetch(searchUrl, { headers: BROWSER_HEADERS });

      if (!searchRes || !searchRes.ok) {
        return text(
          `Snyk search failed (${searchRes ? `HTTP ${searchRes.status}` : "request failed"}). URL: ${searchUrl}`,
          true
        );
      }

      const html = await searchRes.text();
      const matches = [...html.matchAll(/href=["'](\/vuln\/SNYK-[A-Za-z0-9-]+)["']/gi)].map((m) => m[1]);
      const uniquePaths = [...new Set(matches)];

      if (uniquePaths.length === 0) {
        return text(`No SNYK advisories found for "${query}". Search URL: ${searchUrl}`);
      }

      const fullLinks = uniquePaths.map((p) => `https://security.snyk.io${p}`);

      const detailedResults = await Promise.all(
        fullLinks.slice(0, fetchDetailsCount).map(async (vulnUrl) => {
          const detailRes = await safeFetch(vulnUrl, { headers: BROWSER_HEADERS });
          if (!detailRes || !detailRes.ok) {
            return { url: vulnUrl, error: detailRes ? `HTTP ${detailRes.status}` : "request failed" };
          }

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

      return text(
        JSON.stringify(
          {
            query,
            searchUrl,
            totalMatchedAdvisories: fullLinks.length,
            allSnykLinks: fullLinks.slice(0, 15),
            topAdvisoryDetails: detailedResults,
          },
          null,
          2
        )
      );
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
      const body: Record<string, unknown> = {
        package: { name: packageName, ...(ecosystem ? { ecosystem } : {}) },
        ...(version ? { version } : {}),
      };

      const res = await safeFetch("https://api.osv.dev/v1/query", {
        method: "POST",
        headers: { ...UA, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

      if (!res || !res.ok) {
        return text(`OSV API error: ${res ? `HTTP ${res.status}` : "request failed"}`, true);
      }

      const data = await safeJson<any>(res);
      const vulns = (data?.vulns || []).slice(0, 15).map((v: any) => ({
        id: v.id,
        aliases: v.aliases,
        summary: v.summary,
        published: v.published,
        references: (v.references || []).slice(0, 3).map((r: any) => r.url),
      }));

      return text(vulns.length ? JSON.stringify(vulns, null, 2) : "No OSV vulnerabilities found.");
    }
  );

  // 4. GitHub Security Advisories (GHSA) -- REST: GET /advisories
  server.tool(
    "search_ghsa",
    "Search GitHub Security Advisories by CVE ID, GHSA ID, or affected package name.",
    {
      query: z.string().describe("CVE ID, GHSA ID, or package name, e.g. 'CVE-2024-3094', 'GHSA-xxxx-xxxx-xxxx', 'lodash'"),
      severity: z.enum(["low", "medium", "high", "critical"]).optional(),
      ecosystem: z
        .enum(["actions", "composer", "erlang", "go", "maven", "npm", "nuget", "other", "pip", "pub", "rubygems", "rust", "swift"])
        .optional()
        .describe("Optional ecosystem filter"),
      limit: z.number().min(1).max(20).default(10),
    },
    async ({ query, severity, ecosystem, limit }) => {
      const q = query.trim();
      const upper = q.toUpperCase();
      const params = new URLSearchParams({ per_page: String(limit) });

      if (CVE_RE.test(upper)) params.set("cve_id", upper);
      else if (GHSA_RE.test(upper)) params.set("ghsa_id", upper);
      else params.set("affects", q);

      if (severity) params.set("severity", severity);
      if (ecosystem) params.set("ecosystem", ecosystem);

      const res = await safeFetch(`${GH_API}/advisories?${params.toString()}`, { headers: ghHeaders(env) });

      if (!res || !res.ok) {
        return text(`GitHub Advisory API error: ${res ? `HTTP ${res.status}` : "request failed"}`, true);
      }

      const advisories = (await safeJson<any[]>(res)) ?? [];
      const results = advisories.map((a) => ({
        ghsa_id: a.ghsa_id,
        cve_id: a.cve_id,
        severity: a.severity,
        cvss: a.cvss?.score,
        summary: a.summary,
        published_at: a.published_at,
        url: a.html_url,
      }));

      return text(results.length ? JSON.stringify(results, null, 2) : "No GitHub advisories found.");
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
      const q = query.trim();
      const rawBase = `${GH_RAW}/projectdiscovery/nuclei-templates/main`;

      // Fast path: kung CVE ID, subukan agad ang direct path (walang auth/rate-limit na kailangan)
      const upper = q.toUpperCase();
      if (CVE_RE.test(upper)) {
        const year = upper.split("-")[1];
        for (const dir of ["http", "network", "javascript"]) {
          const path = `${dir}/cves/${year}/${upper}.yaml`;
          const r = await safeFetch(`${rawBase}/${path}`, { headers: UA });
          if (r && r.ok) {
            const yaml = await r.text();
            return text(
              fetchYaml
                ? `Template: ${path}\n\n\`\`\`yaml\n${yaml}\n\`\`\``
                : JSON.stringify([{ name: `${upper}.yaml`, path, raw_url: `${rawBase}/${path}` }], null, 2)
            );
          }
        }
      }

      // Code search fallback: kailangan ng GITHUB_TOKEN sa GitHub Search API
      if (!env.GITHUB_TOKEN) {
        return text(
          `Walang direct template para sa "${q}", at kailangan ng GITHUB_TOKEN ang GitHub code search. ` +
            `Mag-set: wrangler secret put GITHUB_TOKEN`,
          true
        );
      }

      const searchUrl = `${GH_API}/search/code?q=${encodeURIComponent(`${q} repo:projectdiscovery/nuclei-templates`)}&per_page=10`;
      const res = await safeFetch(searchUrl, { headers: ghHeaders(env) });

      if (!res || !res.ok) {
        return text(
          `GitHub Code Search rate-limited or failed (${res ? `HTTP ${res.status}` : "request failed"})`,
          true
        );
      }

      const data = await safeJson<any>(res);
      const items = (data?.items || []).map((i: any) => ({
        name: i.name,
        path: i.path,
        raw_url: `${rawBase}/${i.path}`,
      }));

      if (fetchYaml && items.length > 0) {
        const yamlRes = await safeFetch(items[0].raw_url, { headers: UA });
        const yamlText = yamlRes && yamlRes.ok ? await yamlRes.text() : "Failed to load raw YAML";
        return text(`Top Match: ${items[0].path}\n\n\`\`\`yaml\n${yamlText}\n\`\`\``);
      }

      return text(items.length ? JSON.stringify(items, null, 2) : `No nuclei templates found for "${q}".`);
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
      const trimmed = filePath.trim().replace(/^\/+/, "");
      if (trimmed.includes("..")) return text("Invalid path.", true);

      const cleanPath = trimmed.startsWith("exploits/") ? trimmed : `exploits/${trimmed}`;
      const rawUrl = `https://gitlab.com/exploit-database/exploitdb/-/raw/main/${cleanPath}`;
      const res = await safeFetch(rawUrl, { headers: UA });

      if (!res || !res.ok) {
        return text(`Failed to fetch ${rawUrl} (${res ? `HTTP ${res.status}` : "request failed"})`, true);
      }

      const code = await res.text();
      const MAX = 40000;
      const body = code.length > MAX ? `${code.slice(0, MAX)}\n\n... [truncated ${code.length - MAX} chars]` : code;
      return text(`Source: ${rawUrl}\n\n\`\`\`\n${body}\n\`\`\``);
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

      // Source 1: Sploitus Exploit Aggregator
      const sploitusOrigin = "https://sploitus.com";
      const sploitusPromise = safeFetch(`${sploitusOrigin}/search`, {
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
      }).then(async (r) => {
        if (!r || !r.ok) return { error: r ? `HTTP ${r.status}` : "request failed", exploits: [] as any[] };
        const data = await safeJson<any>(r);
        const items = (data?.exploits || []).slice(0, limit).map((e: any) => ({
          title: e.title,
          score: e.score,
          type: e.type,
          published: e.published,
          href: e.href,
          sourcePreview: e.source ? String(e.source).slice(0, 400) : undefined,
        }));
        return { total: data?.exploits_total ?? items.length, exploits: items };
      });

      // Source 2: GitHub Public PoC & Exploit Repositories
      const ghQuery = `${q} (exploit OR poc OR vulnerability)`;
      const ghUrl = `${GH_API}/search/repositories?q=${encodeURIComponent(ghQuery)}&sort=updated&per_page=${limit}`;

      const ghPromise = safeFetch(ghUrl, { headers: ghHeaders(env) }).then(async (r) => {
        if (!r || !r.ok) return { error: r ? `HTTP ${r.status}` : "request failed", repos: [] as any[] };
        const data = await safeJson<any>(r);
        const repos = (data?.items || []).map((repo: any) => ({
          name: repo.full_name,
          stars: repo.stargazers_count,
          updated_at: repo.updated_at,
          description: repo.description,
          url: repo.html_url,
        }));
        return { total: data?.total_count ?? repos.length, repos };
      });

      const [sploitus, githubPocs] = await Promise.all([sploitusPromise, ghPromise]);

      return text(
        JSON.stringify(
          {
            query: q,
            exploitDbAndMetasploit: sploitus,
            githubPocRepos: githubPocs,
          },
          null,
          2
        )
      );
    }
  );

  return server;
}

// ---------------------------------------------------------------------------
// Cloudflare Worker entrypoint (stateless, walang auth token requirement)
// ---------------------------------------------------------------------------
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const server = createServer(env);
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined, // stateless mode
      enableJsonResponse: true,
    });

    await server.connect(transport);
    return transport.handleRequest(request);
  },
};
