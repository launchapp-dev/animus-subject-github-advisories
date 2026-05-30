import { describe, expect, it } from "vitest";
import {
  advisoryKey,
  advisorySubjectId,
  advisoryTitle,
  cweIdsFromAdvisory,
  ecosystemsFromAdvisory,
  labelsFromAdvisory,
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
  type Config,
  type GitHubAdvisory,
} from "./index";

const config: Config = {
  apiUrl: "https://api.github.com",
  page: 1,
  limit: 25,
  sort: "updated",
  direction: "desc",
};

const advisory: GitHubAdvisory = {
  ghsa_id: "GHSA-c2m8-4gcg-v22g",
  cve_id: "CVE-2026-47416",
  html_url: "https://github.com/advisories/GHSA-c2m8-4gcg-v22g",
  summary: "praisonai-platform: Any workspace member can promote themselves to owner",
  description: "A missing authorization check allows workspace privilege escalation.",
  type: "reviewed",
  severity: "critical",
  source_code_location: "https://github.com/MervinPraison/PraisonAI",
  identifiers: [
    { type: "GHSA", value: "GHSA-c2m8-4gcg-v22g" },
    { type: "CVE", value: "CVE-2026-47416" },
  ],
  references: ["https://github.com/advisories/GHSA-c2m8-4gcg-v22g"],
  published_at: "2026-05-29T22:50:00Z",
  updated_at: "2026-05-29T23:01:59Z",
  github_reviewed_at: "2026-05-29T22:59:00Z",
  nvd_published_at: "2026-05-29T23:15:00Z",
  vulnerabilities: [
    {
      package: { ecosystem: "pip", name: "praisonai-platform" },
      vulnerable_version_range: "< 0.6.8",
      first_patched_version: { identifier: "0.6.8" },
    },
  ],
  cvss: { score: 9.8, vector_string: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  cwes: [{ cwe_id: "CWE-862", name: "Missing Authorization" }],
  epss: { percentage: 0.00045, percentile: "0.16001" },
};

describe("GitHub advisory helpers", () => {
  it("builds ids", () => {
    expect(advisoryKey(advisory)).toBe("GHSA-c2m8-4gcg-v22g");
    expect(advisorySubjectId(advisory)).toBe("github.advisory:GHSA-c2m8-4gcg-v22g");
    expect(parseAdvisorySubjectId("github.advisory:GHSA-c2m8-4gcg-v22g")).toBe("GHSA-C2M8-4GCG-V22G");
    expect(parseAdvisorySubjectId("ghsa-c2m8-4gcg-v22g")).toBe("GHSA-C2M8-4GCG-V22G");
    expect(() => parseAdvisorySubjectId("github.advisory:not-valid")).toThrow(/expected id/);
  });

  it("maps records to subjects", () => {
    const subject = subjectFromAdvisory(advisory, "2026-05-30T17:30:00Z");
    expect(subject.id).toBe("github.advisory:GHSA-c2m8-4gcg-v22g");
    expect(subject.kind).toBe("github.advisory");
    expect(subject.title).toBe(advisory.summary);
    expect(subject.status).toBe("done");
    expect(subject.native_status).toBe("reviewed");
    expect(subject.assignee).toBe("pip");
    expect(subject.priority).toBe(1);
    expect(subject.created_at).toBe("2026-05-29T22:50:00.000Z");
    expect(subject.updated_at).toBe("2026-05-29T23:01:59.000Z");
    expect(subject.url).toBe("https://github.com/advisories/GHSA-c2m8-4gcg-v22g");
    expect(subject.custom?.ghsa_id).toBe("GHSA-c2m8-4gcg-v22g");
    expect(subject.custom?.cve_id).toBe("CVE-2026-47416");
    expect(subject.custom?.ecosystems).toEqual(["pip"]);
    expect(subject.custom?.packages).toEqual(["praisonai-platform"]);
    expect(subject.custom?.cwes).toEqual(["CWE-862"]);
  });

  it("extracts advisory state", () => {
    expect(toIso("2026-05-29T23:01:59Z")).toBe("2026-05-29T23:01:59.000Z");
    expect(toIso(undefined)).toBeUndefined();
    expect(advisoryTitle(advisory)).toBe(advisory.summary);
    expect(ecosystemsFromAdvisory(advisory)).toEqual(["pip"]);
    expect(packageNamesFromAdvisory(advisory)).toEqual(["praisonai-platform"]);
    expect(vulnerableRangesFromAdvisory(advisory)).toEqual(["< 0.6.8"]);
    expect(patchedVersionsFromAdvisory(advisory)).toEqual(["0.6.8"]);
    expect(cweIdsFromAdvisory(advisory)).toEqual(["CWE-862"]);
    expect(uniqueStrings(["npm", "NPM", "", undefined, "pip"])).toEqual(["npm", "pip"]);
    expect(nativeStatus(advisory)).toBe("reviewed");
    expect(nativeStatus({ ...advisory, withdrawn_at: "2026-05-30T00:00:00Z" })).toBe("withdrawn");
    expect(statusFromAdvisory({ ...advisory, withdrawn_at: "2026-05-30T00:00:00Z" })).toBe("cancelled");
    expect(priorityFromAdvisory({ ...advisory, severity: "high" })).toBe(2);
    expect(priorityFromAdvisory({ ...advisory, severity: "medium" })).toBe(3);
    expect(priorityFromAdvisory({ ...advisory, severity: "low" })).toBe(4);
  });

  it("labels and filters records", () => {
    expect(labelsFromAdvisory(advisory)).toEqual(["github-advisory", "reviewed", "severity:critical", "cve", "ecosystem:pip", "package:praisonai-platform", "cwe:cwe-862"]);
    expect(matchesConfiguredFilters({ ...config, localQuery: "praisonai" }, advisory)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, localQuery: "maven" }, advisory)).toBe(false);
    expect(matchesFilters(config, advisory, { labels_all: ["github-advisory", "severity:critical"] })).toBe(true);
    expect(matchesFilters(config, advisory, { labels_any: ["ecosystem:npm", "ecosystem:pip"] })).toBe(true);
    expect(matchesFilters(config, advisory, { assignee: ["pip"] })).toBe(true);
    expect(matchesFilters(config, advisory, { status: ["cancelled"] })).toBe(false);
  });
});
