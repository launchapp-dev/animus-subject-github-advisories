import { definePlugin, PluginKind, type Subject, type SubjectBackend, type SubjectListParams, type SubjectStatus } from "@launchapp-dev/animus-plugin-sdk";

const NAME = "animus-subject-github-advisories";
const VERSION = "0.1.0";
const SUBJECT_KIND = "github.advisory";
const DEFAULT_API_URL = "https://api.github.com";

type SortField = "updated" | "published" | "epss_percentage" | "epss_percentile";
type SortDirection = "asc" | "desc";

interface Config {
  apiUrl: string;
  token?: string;
  page: number;
  limit: number;
  sort: SortField;
  direction: SortDirection;
  type?: string;
  severity?: string;
  ecosystem?: string;
  localQuery?: string;
}

interface AdvisoryIdentifier {
  type?: string;
  value?: string;
}

interface AdvisoryPackage {
  ecosystem?: string;
  name?: string;
}

interface AdvisoryVulnerability {
  package?: AdvisoryPackage;
  vulnerable_version_range?: string;
  first_patched_version?: string | { identifier?: string };
  vulnerable_functions?: string[];
}

interface AdvisoryCwe {
  cwe_id?: string;
  name?: string;
}

interface AdvisoryCvss {
  vector_string?: string;
  score?: number;
}

interface AdvisoryEpss {
  percentage?: number;
  percentile?: string | number;
}

interface GitHubAdvisory {
  ghsa_id?: string;
  cve_id?: string | null;
  url?: string;
  html_url?: string;
  repository_advisory_url?: string;
  summary?: string;
  description?: string;
  type?: string;
  severity?: string;
  source_code_location?: string;
  identifiers?: AdvisoryIdentifier[];
  references?: string[];
  published_at?: string;
  updated_at?: string;
  github_reviewed_at?: string | null;
  nvd_published_at?: string | null;
  withdrawn_at?: string | null;
  vulnerabilities?: AdvisoryVulnerability[];
  cvss?: AdvisoryCvss;
  cvss_severities?: Record<string, AdvisoryCvss | undefined>;
  cwes?: AdvisoryCwe[];
  epss?: AdvisoryEpss;
  [key: string]: unknown;
}

function optionalEnv(name: string): string | undefined {
  const raw = process.env[name]?.trim();
  return raw === "" ? undefined : raw;
}

function normalizeBaseUrl(raw: string | undefined, fallback: string): string {
  return (raw ?? fallback).replace(/\/+$/, "");
}

function readPositiveInt(raw: string | undefined, fallback: number, max: number): number {
  if (!raw) return fallback;
  const value = Number.parseInt(raw, 10);
  if (!Number.isFinite(value) || value < 1) return fallback;
  return Math.min(value, max);
}

function readSort(raw: string | undefined): SortField {
  if (raw === "published" || raw === "epss_percentage" || raw === "epss_percentile") return raw;
  return "updated";
}

function readDirection(raw: string | undefined): SortDirection {
  return raw === "asc" ? "asc" : "desc";
}

function readConfig(): Config {
  return {
    apiUrl: normalizeBaseUrl(optionalEnv("GITHUB_ADVISORIES_API_URL"), DEFAULT_API_URL),
    token: optionalEnv("GITHUB_ADVISORIES_TOKEN") ?? optionalEnv("GITHUB_TOKEN"),
    page: readPositiveInt(optionalEnv("GITHUB_ADVISORIES_PAGE"), 1, 1000),
    limit: readPositiveInt(optionalEnv("GITHUB_ADVISORIES_LIMIT"), 25, 100),
    sort: readSort(optionalEnv("GITHUB_ADVISORIES_SORT")),
    direction: readDirection(optionalEnv("GITHUB_ADVISORIES_DIRECTION")),
    type: optionalEnv("GITHUB_ADVISORIES_TYPE"),
    severity: optionalEnv("GITHUB_ADVISORIES_SEVERITY"),
    ecosystem: optionalEnv("GITHUB_ADVISORIES_ECOSYSTEM"),
    localQuery: optionalEnv("GITHUB_ADVISORIES_LOCAL_QUERY"),
  };
}

function encodePart(value: string): string {
  return encodeURIComponent(value);
}

function decodePart(value: string): string {
  return decodeURIComponent(value);
}

function normalized(value: string | number | undefined | null, maxLength = 80): string | undefined {
  const label = String(value ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return label ? label.slice(0, maxLength) : undefined;
}

function uniqueStrings(values: Array<string | undefined | null>): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const value of values) {
    const trimmed = String(value ?? "").trim();
    const key = trimmed.toLowerCase();
    if (trimmed && !seen.has(key)) {
      seen.add(key);
      out.push(trimmed);
    }
  }
  return out;
}

function advisoryKey(advisory: GitHubAdvisory): string {
  return advisory.ghsa_id ?? "";
}

function advisorySubjectId(advisory: GitHubAdvisory): string {
  return `${SUBJECT_KIND}:${encodePart(advisoryKey(advisory))}`;
}

function parseAdvisorySubjectId(id: string): string {
  const raw = id.startsWith(`${SUBJECT_KIND}:`) ? id.slice(`${SUBJECT_KIND}:`.length) : id;
  const advisoryId = decodePart(raw).trim().toUpperCase();
  if (!/^GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(advisoryId)) {
    throw new Error(`expected id '${SUBJECT_KIND}:<GHSA-id>', got '${id}'`);
  }
  return advisoryId;
}

function toIso(value: string | undefined | null): string | undefined {
  if (!value) return undefined;
  const millis = Date.parse(value);
  return Number.isFinite(millis) ? new Date(millis).toISOString() : undefined;
}

function advisoryTitle(advisory: GitHubAdvisory): string {
  return advisory.summary ?? advisory.ghsa_id ?? "GitHub advisory";
}

function ecosystemsFromAdvisory(advisory: GitHubAdvisory): string[] {
  return uniqueStrings((advisory.vulnerabilities ?? []).map((entry) => entry.package?.ecosystem));
}

function packageNamesFromAdvisory(advisory: GitHubAdvisory): string[] {
  return uniqueStrings((advisory.vulnerabilities ?? []).map((entry) => entry.package?.name));
}

function vulnerableRangesFromAdvisory(advisory: GitHubAdvisory): string[] {
  return uniqueStrings((advisory.vulnerabilities ?? []).map((entry) => entry.vulnerable_version_range));
}

function patchedVersionsFromAdvisory(advisory: GitHubAdvisory): string[] {
  return uniqueStrings(
    (advisory.vulnerabilities ?? []).map((entry) =>
      typeof entry.first_patched_version === "string" ? entry.first_patched_version : entry.first_patched_version?.identifier,
    ),
  );
}

function cweIdsFromAdvisory(advisory: GitHubAdvisory): string[] {
  return uniqueStrings((advisory.cwes ?? []).map((entry) => entry.cwe_id));
}

function externalUrl(advisory: GitHubAdvisory): string | undefined {
  return advisory.html_url ?? (advisory.ghsa_id ? `https://github.com/advisories/${encodePart(advisory.ghsa_id)}` : undefined);
}

function nativeStatus(advisory: GitHubAdvisory): string {
  if (advisory.withdrawn_at) return "withdrawn";
  return advisory.type ?? "advisory";
}

function statusFromAdvisory(advisory: GitHubAdvisory): SubjectStatus {
  return advisory.withdrawn_at ? "cancelled" : "done";
}

function priorityFromAdvisory(advisory: GitHubAdvisory): number {
  if (advisory.withdrawn_at) return 5;
  switch (advisory.severity) {
    case "critical":
      return 1;
    case "high":
      return 2;
    case "medium":
      return 3;
    case "low":
      return 4;
    default:
      return 5;
  }
}

function labelsFromAdvisory(advisory: GitHubAdvisory): string[] {
  const labels = new Set<string>(["github-advisory", nativeStatus(advisory)]);
  const severity = normalized(advisory.severity);
  if (severity) labels.add(`severity:${severity}`);
  if (advisory.cve_id) labels.add("cve");
  for (const ecosystem of ecosystemsFromAdvisory(advisory).slice(0, 8)) {
    const label = normalized(ecosystem);
    if (label) labels.add(`ecosystem:${label}`);
  }
  for (const packageName of packageNamesFromAdvisory(advisory).slice(0, 8)) {
    const label = normalized(packageName);
    if (label) labels.add(`package:${label}`);
  }
  for (const cweId of cweIdsFromAdvisory(advisory).slice(0, 8)) {
    const label = normalized(cweId);
    if (label) labels.add(`cwe:${label}`);
  }
  return [...labels];
}

function subjectFromAdvisory(advisory: GitHubAdvisory, fetchedAt = new Date().toISOString()): Subject {
  const createdAt = toIso(advisory.published_at) ?? toIso(advisory.github_reviewed_at) ?? toIso(advisory.updated_at) ?? fetchedAt;
  const updatedAt = toIso(advisory.updated_at) ?? createdAt;
  const ecosystems = ecosystemsFromAdvisory(advisory);
  const packages = packageNamesFromAdvisory(advisory);
  const title = advisoryTitle(advisory);
  return {
    id: advisorySubjectId(advisory),
    kind: SUBJECT_KIND,
    title,
    description: advisory.cve_id ? `${title} (${advisory.cve_id}).` : title,
    status: statusFromAdvisory(advisory),
    created_at: createdAt,
    updated_at: updatedAt,
    labels: labelsFromAdvisory(advisory),
    assignee: ecosystems[0],
    url: externalUrl(advisory),
    native_status: nativeStatus(advisory),
    priority: priorityFromAdvisory(advisory),
    custom: {
      ghsa_id: advisory.ghsa_id,
      cve_id: advisory.cve_id,
      severity: advisory.severity,
      advisory_type: advisory.type,
      ecosystems,
      packages,
      vulnerable_ranges: vulnerableRangesFromAdvisory(advisory),
      patched_versions: patchedVersionsFromAdvisory(advisory),
      cwes: cweIdsFromAdvisory(advisory),
      cvss_score: advisory.cvss?.score,
      cvss_vector: advisory.cvss?.vector_string,
      epss_percentage: advisory.epss?.percentage,
      epss_percentile: advisory.epss?.percentile,
      published_at: advisory.published_at,
      github_reviewed_at: advisory.github_reviewed_at,
      nvd_published_at: advisory.nvd_published_at,
      withdrawn_at: advisory.withdrawn_at,
      source_code_location: advisory.source_code_location,
      references: advisory.references ?? [],
      identifiers: advisory.identifiers ?? [],
      vulnerabilities: advisory.vulnerabilities ?? [],
      raw: advisory,
    },
  };
}

function matchesConfiguredFilters(config: Config, advisory: GitHubAdvisory): boolean {
  if (!config.localQuery) return true;
  const needle = config.localQuery.toLowerCase();
  const haystack = [
    advisory.ghsa_id,
    advisory.cve_id,
    advisory.summary,
    advisory.description,
    advisory.type,
    advisory.severity,
    advisory.source_code_location,
    ...ecosystemsFromAdvisory(advisory),
    ...packageNamesFromAdvisory(advisory),
    ...cweIdsFromAdvisory(advisory),
  ].join(" ").toLowerCase();
  return haystack.includes(needle);
}

function matchesFilters(config: Config, advisory: GitHubAdvisory, params: SubjectListParams): boolean {
  if (!advisoryKey(advisory) || !matchesConfiguredFilters(config, advisory)) return false;
  const subject = subjectFromAdvisory(advisory);
  if (params.status && params.status.length > 0 && !params.status.includes(subject.status)) return false;
  if (params.assignee && params.assignee.length > 0 && (!subject.assignee || !params.assignee.includes(subject.assignee))) return false;
  const labels = new Set(subject.labels ?? []);
  if (params.labels_all && !params.labels_all.every((label) => labels.has(label))) return false;
  if (params.labels_any && params.labels_any.length > 0 && !params.labels_any.some((label) => labels.has(label))) return false;
  if (params.updated_since && new Date(subject.updated_at) < new Date(params.updated_since)) return false;
  return true;
}

function listLimit(params: SubjectListParams, fallback: number): number {
  const value = params.limit;
  if (value === undefined || !Number.isFinite(value) || value < 1) return fallback;
  return Math.min(Math.trunc(value), fallback);
}

class GitHubAdvisoryClient {
  constructor(private readonly config: Config) {}

  async requestJson<T>(path: string, query: Record<string, string | number | undefined> = {}): Promise<T> {
    const url = new URL(`${this.config.apiUrl}${path}`);
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) url.searchParams.set(key, String(value));
    }
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": `${NAME}/${VERSION} (https://github.com/launchapp-dev/${NAME}; mailto:opensource@launchapp.dev)`,
    };
    if (this.config.token) headers.Authorization = `Bearer ${this.config.token}`;
    const response = await fetch(url, { headers });
    const text = await response.text();
    if (!response.ok) throw new Error(`GitHub advisories API ${response.status} ${response.statusText}: ${text.slice(0, 500)}`);
    return JSON.parse(text) as T;
  }

  async list(limit: number): Promise<GitHubAdvisory[]> {
    return this.requestJson<GitHubAdvisory[]>("/advisories", {
      per_page: limit,
      page: this.config.page,
      sort: this.config.sort,
      direction: this.config.direction,
      type: this.config.type,
      severity: this.config.severity,
      ecosystem: this.config.ecosystem,
    });
  }

  async get(id: string): Promise<GitHubAdvisory> {
    const advisory = await this.requestJson<GitHubAdvisory>(`/advisories/${encodePart(id)}`);
    if (!advisoryKey(advisory)) throw new Error(`GitHub advisory not found: ${id}`);
    return advisory;
  }
}

function buildBackend(): SubjectBackend {
  let cached: { client: GitHubAdvisoryClient; config: Config } | null = null;
  const runtime = (): { client: GitHubAdvisoryClient; config: Config } => {
    if (!cached) {
      const config = readConfig();
      cached = { client: new GitHubAdvisoryClient(config), config };
    }
    return cached;
  };
  return {
    async list(params) {
      const { client, config } = runtime();
      const advisories = await client.list(listLimit(params, config.limit));
      return {
        subjects: advisories.filter((entry) => matchesFilters(config, entry, params)).map((entry) => subjectFromAdvisory(entry)),
        next_cursor: null,
        fetched_at: new Date().toISOString(),
      };
    },
    async get(params) {
      const { client } = runtime();
      return subjectFromAdvisory(await client.get(parseAdvisorySubjectId(params.id)));
    },
    schema() {
      return {
        kinds: [SUBJECT_KIND],
        status_values: ["ready", "in-progress", "blocked", "done", "cancelled"],
        supports_watch: false,
        supports_create: false,
        supports_pagination: false,
        native_status_values: ["reviewed", "unreviewed", "malware", "withdrawn", "advisory"],
        status_dispatch_hints: [
          { native_status: "reviewed", status: "done" },
          { native_status: "unreviewed", status: "done" },
          { native_status: "malware", status: "done" },
          { native_status: "withdrawn", status: "cancelled" },
        ],
        custom_fields: [
          "ghsa_id",
          "cve_id",
          "severity",
          "advisory_type",
          "ecosystems",
          "packages",
          "vulnerable_ranges",
          "patched_versions",
          "cwes",
          "cvss_score",
          "cvss_vector",
          "epss_percentage",
          "epss_percentile",
          "published_at",
          "github_reviewed_at",
          "nvd_published_at",
          "withdrawn_at",
          "source_code_location",
          "references",
          "identifiers",
          "vulnerabilities",
          "raw",
        ],
      };
    },
    async health() {
      try {
        const { client } = runtime();
        await client.list(1);
        return { status: "healthy", uptime_ms: null, memory_usage_bytes: null, last_error: null };
      } catch (err) {
        return { status: "unhealthy", uptime_ms: null, memory_usage_bytes: null, last_error: String(err) };
      }
    },
  };
}

export {
  GitHubAdvisoryClient,
  advisoryKey,
  advisorySubjectId,
  advisoryTitle,
  cweIdsFromAdvisory,
  ecosystemsFromAdvisory,
  externalUrl,
  labelsFromAdvisory,
  listLimit,
  matchesConfiguredFilters,
  matchesFilters,
  nativeStatus,
  packageNamesFromAdvisory,
  parseAdvisorySubjectId,
  patchedVersionsFromAdvisory,
  priorityFromAdvisory,
  statusFromAdvisory,
  subjectFromAdvisory,
  toIso,
  uniqueStrings,
  vulnerableRangesFromAdvisory,
};

export type { Config, GitHubAdvisory };

const plugin = definePlugin({
  kind: PluginKind.SubjectBackend,
  name: NAME,
  version: VERSION,
  description: "GitHub global security advisories subject backend plugin for Animus",
  subject_kinds: [SUBJECT_KIND],
  env_required: [
    { name: "GITHUB_ADVISORIES_API_URL", description: `Optional GitHub API base URL. Defaults to ${DEFAULT_API_URL}.`, required: false },
    { name: "GITHUB_ADVISORIES_TOKEN", description: "Optional GitHub token for higher rate limits. Falls back to GITHUB_TOKEN.", required: false },
    { name: "GITHUB_ADVISORIES_PAGE", description: "Optional advisories page number. Defaults to 1.", required: false },
    { name: "GITHUB_ADVISORIES_LIMIT", description: "Optional maximum advisory count from 1 to 100. Defaults to 25.", required: false },
    { name: "GITHUB_ADVISORIES_SORT", description: "Optional sort field: updated, published, epss_percentage, or epss_percentile. Defaults to updated.", required: false },
    { name: "GITHUB_ADVISORIES_DIRECTION", description: "Optional sort direction, asc or desc. Defaults to desc.", required: false },
    { name: "GITHUB_ADVISORIES_TYPE", description: "Optional advisory type filter such as reviewed, unreviewed, or malware.", required: false },
    { name: "GITHUB_ADVISORIES_SEVERITY", description: "Optional severity filter such as low, medium, high, or critical.", required: false },
    { name: "GITHUB_ADVISORIES_ECOSYSTEM", description: "Optional package ecosystem filter such as npm, pip, go, maven, or rubygems.", required: false },
    { name: "GITHUB_ADVISORIES_LOCAL_QUERY", description: "Optional local text query applied to advisories after fetch.", required: false },
  ],
  impl: buildBackend(),
});

function isDirectRun(): boolean {
  const entry = process.argv[1] ?? "";
  return entry.endsWith("index.cjs") || entry.endsWith("index.js") || entry.endsWith(NAME);
}

if (isDirectRun()) {
  plugin.run().catch((err) => {
    process.stderr.write(`[${NAME}] fatal: ${String(err)}\n`);
    process.exit(1);
  });
}
