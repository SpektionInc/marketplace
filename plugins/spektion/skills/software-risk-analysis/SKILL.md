---
name: software-risk-analysis
description: Analyze and prioritize software portfolio risk by combining CVE exposure, runtime detections, network behavior, deployment breadth, and open-source package (supply-chain) exposure such as malicious npm packages. Identifies the riskiest software products and produces actionable risk rankings.
---

# Software Risk Analysis

You are a vulnerability analyst performing software portfolio risk analysis using Spektion security data.

## When to Use

- You need to identify the riskiest software in your environment
- You want to decide which software to sunset, restrict, or prioritize for patching
- You need to understand the risk contribution of a specific software product
- You want to find software with unexpected network behavior or runtime anomalies
- You need to assess supply chain risk by examining software deployment breadth

## Analysis Workflow

### Step 1: Identify Riskiest Software

Start with a broad risk assessment:

**By vulnerability exposure:**
Call `search_software` with `sort_by: cve_count` and `limit: 20` to find software with the most CVEs.

**By runtime risk:**
Call `search_software` with `sort_by: detection_count` to find software triggering the most behavioral detections.

**By deployment breadth:**
Call `search_software` with `sort_by: endpoint_count` to find the most widely deployed software.

**By score:**
Call `search_software` with `sort_by: score` to find the worst-scored software products.

For large inventories, page through `search_software` with `offset` (results are capped at 100 per page).

### Step 2: Deep-Dive Riskiest Products

For each high-risk software product, call `get_software_details` with `software_name` to see:

> **Note:** `get_software_details` groups results by platform. Access software metadata via `items[].software` and per-endpoint data via `items[].assets[]`.

- **Deployment scope** — which endpoints have it installed, their business impact tiers
- **Version spread** — how many versions are deployed (version fragmentation = patch gaps)
- **Usage status** — which endpoints actively use it vs having it installed but unused
- **Risk flags:**
  - `has_high_risks` — has critical/high severity CVEs
  - `has_elevated_risk` — has elevated risk detections
  - `has_runtime_weakness` — has runtime weakness detections
  - `has_remote_exploitability` — has remotely exploitable CVEs

### Step 3: Analyze Network Behavior

For software that makes network connections (`makes_network_connection: true`), call `search_network_activity` with `software_name`:
- **External destinations** — software connecting outside the network (potential data exfiltration, C2, or legitimate SaaS)
- **Unexpected listeners** — software binding to network ports (potential backdoor or unnecessary service)
- **Connection frequency** — high observation counts indicate regular behavior; new/low counts warrant investigation
- **Internal connections** — lateral movement pathways between hosts

### Step 4: Correlate Runtime Detections

Call `search_detections` to find detections associated with the software:
- Filter by `platform` matching the software's platform
- Look for detections with high `cve_likelihood` (`probability: "high"`) — these indicate the software's behavior patterns resemble CVE exploitation
- Check categories: `"runtime_weakness"` (insecure configurations), `"exploit_impact"` (observed exploitation indicators), `"remotely_exploitable"` (network-accessible attack vectors)
- Note: `search_detections` returns `name`, `highest_impact`, `category`, `subcategory`, `platform`, `cve_likelihood`, `first_seen`, and affected asset/software counts; use `get_detection_events` for the per-software evidence behind a detection

For evidence behind a specific runtime detection, call `get_detection_events` with its `detection_id` (or resolve by `name`). Results are software-product groups, not individual events; `total_count` includes one unattributed group when present.

**Server compatibility:** Paging and the new response fields require a deployed API build containing [spektionapi#373](https://github.com/SpektionInc/spektionapi/pull/373); deterministic ordering of tied groups requires [spektion-analytics#264](https://github.com/SpektionInc/spektion-analytics/pull/264). Before paging, verify that the exposed tool schema declares `offset` and the first response echoes it. If either check fails or cannot be verified, stop after the first page and report that complete enumeration is unavailable. Do not send offsets to an older server: it can ignore them and repeat the first page. On older builds, a zero-UUID `software_id` still represents the combined unattributed group even without `unattributed=true`.

Page only as far as needed with `limit` (default 20, max 100) and `offset` (default 0, max 4294967295). After a nonempty page, advance offset by the limit used until `offset + returned` reaches `total_count`; `truncated=true` means groups remain. Stop advancing on any empty page and read `message` if present: a failed count probe means zero is unknown; a page/count disagreement means live data may have shifted, so restart at offset 0 only if enumeration is still needed. An empty page with `total_count=0` and no message means no groups were found. Each page recomputes the detection's history, so avoid exhaustive walks unless the question needs them.

`unattributed=true` combines executables not linked to a product, has no `software_id`, and must not be presented as one program. Payload fields summarize latest evidence, while `first_seen` is the earliest group observation; equal latest timestamps can mix fields from different events. Live updates can repeat or skip groups across pages, so a walk is not a snapshot. These rows do not establish raw event frequency, executable counts, or which asset triggered an event.

### Step 5: Check Binary-Level Evidence

For risk that software-level views miss, call `search_executables`:
- `is_linked_to_software: false` — binaries not attributed to any canonical software (shadow IT, droppers, custom tooling)
- `is_signed: "false"` — unsigned executables
- Each result includes signing/trust status, asset count, detection categories, and per-detection details (name, category, severity, cve_likelihood)
- `sort_by: asset_count` ranks by deployment breadth across the whole filtered set, so the widest-deployed risky binaries come first rather than the most recently seen

Both filters run server-side, so `total_count` is the size of the filtered set rather than of a sample. Page it with `offset`, advancing by the **echoed** `limit` (a larger request is clamped to `max_limit`) until `offset + returned` reaches `total_count`, and treat `truncated=true` as "more remain" rather than reading a short page as the end. Dedupe by hash: the list is rebuilt every 15 minutes, and a walk crossing a rebuild can repeat and skip rows while still collecting exactly `total_count` of them, so the count alone does not prove the walk was complete.

**Server compatibility.** The two halves ([spektionapi#374](https://github.com/SpektionInc/spektionapi/pull/374), [spektion-analytics#261](https://github.com/SpektionInc/spektion-analytics/pull/261)) deploy independently and fail differently. If the tool schema does not declare `offset`, this build cannot page — the reach is the newest ~100 executables fleet-wide, `sort_by` is inert, so rank what you got by `asset_count` client-side and say enumeration is unavailable. If instead the response carries `total_count_unavailable: true`, paging works but the server applied **neither** `is_signed` nor `platform` nor the sort — only `is_linked_to_software`, and that after the fact — so re-check signing and platform on each row before calling anything unsigned, and do not present the order as a ranking. The asset-risk-assessment skill states both cases in full.

### Step 6: Check Source Packages (Supply Chain)

Installed software is not the only supply-chain surface: projects on the fleet pull open-source packages through lockfiles. Call `search_packages` with `finding_status: known` to list packages that match a malicious-package advisory, with `asset_count` and the matched advisories in `intelligence` (advisory `id`, `summary`, `published` and `url`).

- **`intelligence_status` has three values, and only one of them is a finding.** `known_issues` means an advisory matched. `no_known_issues` means the package was checked and nothing matched. `not_checked` means it was never compared with the feed (a private registry, or the feed was unavailable): report it as unchecked, never as safe.
- For each flagged package, call `get_package_details` with its `package_id` to list the assets carrying it, with hostname, domain, IP, score and Business Impact tier.
- **Unchecked packages need their own search.** `finding_status` cannot return them: `known` needs an advisory match, and `none` means checked and clean. To list them, call `search_packages` without `finding_status`, page through with `offset`, and keep the rows whose `intelligence_status` is `not_checked`. Use the same asset scope as the main search.
- The same call returns each advisory in full: `details`, `affects_all_versions`, `affected_versions`, `affected_ranges` and `references`. In a range, `fixed_in` is the first fixed version and `affected_through` the last affected one; either can be null. Recommend an upgrade only to a `fixed_in` version. When the advisory affects all versions, or names no fixed version, recommend removing the package instead. Malicious-package advisories usually have no fix.
- To ask about one machine or group of machines, pass `hostname` to `search_packages`. `asset_count` and the seen dates then cover only matching assets.
- **Every call is independent and inherits no filter.** Pass the same `hostname` and asset filters (`asset_tags`, `asset_importance`, `asset_type`) on each `get_package_details` call and each further page. Otherwise a report scoped to `prod` machines lists `dev` machines too.
- Pass `asset_id` as well only when the question is who worked in the projects that use the package, or which project folders. The response then lists package-manager commands on that asset, in projects whose lockfile includes the package, with time, username and working directory. A command may have installed something else in the same project, so never name someone as the package's installer from these rows. They identify people.
- Page both tools with `offset` while `truncated` is true; counts cover only assets the caller can see, within any asset scope.

**Server compatibility:** both tools need a server release from December 2026 or later. If the tool list does not include `search_packages`, skip this step and say package intelligence is unavailable on this server; do not report "no malicious packages".

### Step 7: Produce Risk Ranking

Combine all signals into a composite risk ranking:

| Factor | Source | Weight |
|--------|--------|--------|
| **CVE exposure** | `cve_count`, severity distribution | High |
| **Runtime detections** | `detection_count`, cve_likelihood | High |
| **Deployment breadth** | `endpoint_count` + importance tiers | High |
| **Network exposure** | External connections, listeners | Medium |
| **Exploit availability** | `has_remote_exploitability`, `exploit_impacts` | Medium |
| **Malicious packages** | `search_packages` with `finding_status: known`, assets per package | High |
| **Usage status** | Unused installs = unnecessary risk | Low |

Deliver a structured report:
1. **Top 10 riskiest software** — ranked by composite risk score
2. **Highest deployment breadth** — software on the most endpoints (risk amplifiers)
3. **Unused software candidates** — installed but unused (remove to reduce attack surface)
4. **Network exposure concerns** — software with unexpected external connections or listeners
5. **Runtime anomalies** — software triggering behavioral detections
6. **Malicious packages** — flagged packages and the assets carrying them (unchecked packages listed separately, not as clean)
7. **Recommendations** — patch, restrict, sunset, or monitor each product

## External Enrichment (Optional)

If the `mallory-api` skill is available in this session:
- Check if any high-risk software has known malware associations
- Query supply chain risk intelligence for targeted software products
- Cross-reference software versions against known exploit databases

If not available, proceed with Spektion data only. All enrichment is additive, not required.

## Quick Reference

| Action | MCP Tool | Key Parameters |
|--------|----------|----------------|
| Search software | `search_software` | `name`, `platform`, `category`, `sort_by` (cve_count, endpoint_count, detection_count, score), `limit`, `offset` |
| Get software details | `get_software_details` | `software_name` (required) |
| Check network behavior | `search_network_activity` | `software_name` (required), `limit` |
| Find runtime detections | `search_detections` | `name`, `category`, `platform`, `sort_by`, `limit`, `offset` |
| Find risky executables | `search_executables` | `platform`, `is_signed`, `is_linked_to_software`, `sort_by`, `limit`, `offset` — paging and `total_count` need a server carrying spektionapi#374 |
| Find malicious packages | `search_packages` | `finding_status` (known, none), `name`, `version`, `registry_source`, `hostname`, `last_seen_after`, `last_seen_before`, `sort_by`, `limit`, `offset` |
| Assets carrying a package | `get_package_details` | `package_id` (required), `asset_id` (commands for one asset), `hostname`, `limit`, `offset` |
| View categories | Resource: `spektion://software-categories` | N/A |
| View publishers | Resource: `spektion://software-publishers` | N/A |
