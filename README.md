# animus-subject-github-advisories

Animus subject backend for GitHub global security advisories.

The plugin queries GitHub's REST global advisories API, maps advisory records into `github.advisory` subjects, and supports advisory detail lookups by GHSA id plus local filtering by status, assignee, labels, search text, and update time.

## Configuration

All settings are optional.

| Environment variable | Description |
| --- | --- |
| `GITHUB_ADVISORIES_API_URL` | API base URL. Defaults to `https://api.github.com`. |
| `GITHUB_ADVISORIES_TOKEN` | GitHub token for higher rate limits. Falls back to `GITHUB_TOKEN`. |
| `GITHUB_ADVISORIES_PAGE` | Advisories page number. Defaults to `1`. |
| `GITHUB_ADVISORIES_LIMIT` | Maximum advisories to fetch, 1-100. Defaults to `25`. |
| `GITHUB_ADVISORIES_SORT` | Sort field: `updated`, `published`, `epss_percentage`, or `epss_percentile`. Defaults to `updated`. |
| `GITHUB_ADVISORIES_DIRECTION` | Sort direction, `asc` or `desc`. Defaults to `desc`. |
| `GITHUB_ADVISORIES_TYPE` | Advisory type filter such as `reviewed`, `unreviewed`, or `malware`. |
| `GITHUB_ADVISORIES_SEVERITY` | Severity filter such as `low`, `medium`, `high`, or `critical`. |
| `GITHUB_ADVISORIES_ECOSYSTEM` | Package ecosystem filter such as `npm`, `pip`, `go`, `maven`, or `rubygems`. |
| `GITHUB_ADVISORIES_LOCAL_QUERY` | Local text query applied after fetch. |

## Development

```bash
npm ci
npm run typecheck
npm test
npm run build
npm run manifest
```

## Install

```bash
animus plugin install launchapp-dev/animus-subject-github-advisories
```
