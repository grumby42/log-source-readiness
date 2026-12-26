# Log source readiness

A client-facing checklist of which logs to collect first, what each one unlocks, and how to confirm it is working.

It is written for small security teams and for incident responders and investigators.

For each log source the page shows:

- what to turn on, how to verify it, the effort and the cost
- what an investigator gets from it
- how many published detection rules depend on it, from Splunk Security Content and Sigma
- which known-exploited vulnerabilities (CISA KEV) have rules that need it
- the MITRE ATT&CK tactics, techniques and data components it covers

- the CIS Controls v8.1 safeguards and NIST CSF 2.0 subcategories it supports

Every row, investigation pack, named threat and CVE can list its published rules by name, each linked to the publisher's repository. An investigation lookup shows which log sources the published rules depend on for nine incident types and for every named threat, malware family and campaign that Splunk groups rules under. Pack definitions are in `config/packs.yml` and use only labels the rule authors applied (analytic story names or ATT&CK technique IDs). Framework mappings are in `config/frameworks.yml`.

A starter set marks the sources that need no new agents or sensors. Searching a CVE ID filters the checklist to the sources that matter for that vulnerability.

## What is here

| Path | Purpose |
|---|---|
| `docs/index.html` | The public page (GitHub Pages, served from `/docs`) |
| `docs/data.json` | Generated data the page reads |
| `docs/rules.json` | Rule names and paths per log source, loaded on demand so each rule can link to its publisher's repository |
| `docs/checklist.csv` | The same checklist as a spreadsheet-friendly file |
| `config/retention.yml` | Published retention minimums, with sources |
| `config/sources.yml` | The log source rows: guidance text and the pattern that matches source names |
| `scripts/build.py` | The generator |
| `.github/workflows/update.yml` | The scheduled update job |

## How it updates

A GitHub Actions job runs every Monday. It fetches the current Splunk Security Content and Sigma repositories, the CISA Known Exploited Vulnerabilities catalog and the MITRE ATT&CK dataset, recounts everything, and commits the result.

- **Run it now:** Actions > Update readiness data > Run workflow.
- **Daily updates during an active event:** set the repository variable `DAILY_UPDATES` to `true` (Settings > Secrets and variables > Actions > Variables). Set it back to `false` afterwards.

Every build is stamped with a build ID and a UTC timestamp, shown at the top of the page and in the first row of the CSV.

## Build locally

```
pip install pyyaml
git clone --depth 1 https://github.com/splunk/security_content.git /tmp/content
curl -fsSL -o /tmp/enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
git clone --depth 1 https://github.com/SigmaHQ/sigma.git /tmp/sigma
curl -fsSL -o /tmp/kev.json https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json
python scripts/build.py --content /tmp/content --attack /tmp/enterprise-attack.json --sigma /tmp/sigma --kev /tmp/kev.json --out docs
```

## Method and limits

- Splunk: only rules with status `production` are counted.
- Sigma: rules in `rules`, `rules-emerging-threats` and `rules-threat-hunting` are counted, matched to rows by log source and, for the Windows Security and System logs, by event ID. Sigma log sources that no row matches are listed under `sigma.unmapped` in `data.json`.
- A rule is tied to a CVE, a named threat or an incident type only where its author labelled it that way. Unlabelled rules can still be relevant, and a label is not proof of detection.
- Framework identifiers and titles were checked against the publishers' pages. Which row maps to which reference is this project's judgement. Use of the CIS Controls is subject to CIS's own licence terms.
- Known-exploited means the CVE named on a rule is in the CISA KEV catalog on the build date.
- The build stops without publishing if a source returns implausibly little data, and warns in the Actions log about malformed CVE IDs or retired ATT&CK technique IDs upstream.
- "Rules unlocked" is the number of rules that can run on a source. Many rules accept several sources, so rows overlap and must not be added together.
- ATT&CK tactics are derived from the technique IDs on each rule, using the ATT&CK version shown on the page.
- ATT&CK data components come from Splunk's own data source definitions.
- Counts show where published detection logic exists. They are not proof of coverage.
- Each row carries a verification record: whether its guidance was checked against vendor documentation, on what date, what was confirmed, what was not, and the source links. Rows without a record are written from general knowledge.
- Guidance text in `config/sources.yml` (settings, verification steps, effort, cost, investigator notes) is hand-written. Confirm it against current vendor documentation before changing production systems.
- Source names that no row matches are listed under `unmapped_sources` in `data.json`.

## Licence

Code and guidance text in this repository are released under the MIT licence. Third-party data keeps its own licence, as credited below.

## Credits

Rule metadata comes from [Splunk Security Content](https://github.com/splunk/security_content) (Apache-2.0) and [Sigma](https://github.com/SigmaHQ/sigma) (Detection Rule License 1.1). Rule names link to the publishers' repositories at the commit that was counted; no rule text is reproduced. Exploitation status comes from the [CISA KEV catalog](https://github.com/cisagov/kev-data). MITRE ATT&CK data comes from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data). ATT&CK is a registered trademark of The MITRE Corporation.

## Rule libraries

Rule counts come from three open libraries, each pinned to a commit on every build: Splunk Security Content (Apache-2.0), Sigma (Detection Rule License 1.1) and Microsoft Sentinel analytic rules (MIT). The page links to rules and reproduces no rule text. Sentinel rules are matched to a row by the table each rule declares (`config/sentinel.yml`); rules for tables this checklist does not rank are left uncounted.

## Other content files

- `config/compare.yml`: comparison with the Australian priority-logs guidance, and related resources.
- `config/tripwires.yml`: decoy techniques, each with its source and the rows it depends on.
- `config/sentinel.yml`: which Sentinel tables and event IDs map to which row.

The build also writes a change digest, a per-row list of the fields rules read most, and the ATT&CK techniques that no rule in any library is tagged with.
