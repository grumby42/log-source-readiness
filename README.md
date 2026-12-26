# Log source readiness

A client-facing checklist of which logs to collect first, what each one unlocks, and how to confirm it is working.

The page ranks log sources by how much published detection logic depends on them, and maps each source to MITRE ATT&CK tactics, techniques and data components.

## What is here

| Path | Purpose |
|---|---|
| `docs/index.html` | The public page (GitHub Pages, served from `/docs`) |
| `docs/data.json` | Generated data the page reads |
| `docs/checklist.csv` | The same checklist as a spreadsheet-friendly file |
| `config/sources.yml` | The log source rows: guidance text and the pattern that matches source names |
| `scripts/build.py` | The generator |
| `.github/workflows/update.yml` | The scheduled update job |

## How it updates

A GitHub Actions job runs every Monday. It fetches the current Splunk Security Content repository and the current MITRE ATT&CK dataset, recounts everything, and commits the result.

- **Run it now:** Actions > Update readiness data > Run workflow.
- **Daily updates during an active event:** set the repository variable `DAILY_UPDATES` to `true` (Settings > Secrets and variables > Actions > Variables). Set it back to `false` afterwards.

Every build is stamped with a build ID and a UTC timestamp, shown at the top of the page and in the first row of the CSV.

## Build locally

```
pip install pyyaml
git clone --depth 1 https://github.com/splunk/security_content.git /tmp/content
curl -fsSL -o /tmp/enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
python scripts/build.py --content /tmp/content --attack /tmp/enterprise-attack.json --out docs
```

## Method and limits

- Only rules with status `production` are counted.
- "Rules unlocked" is the number of rules that can run on a source. Many rules accept several sources, so rows overlap and must not be added together.
- ATT&CK tactics are derived from the technique IDs on each rule, using the ATT&CK version shown on the page.
- ATT&CK data components come from Splunk's own data source definitions.
- Counts show where published detection logic exists. They are not proof of coverage.
- Guidance text in `config/sources.yml` is hand-written. Confirm setting names against current vendor documentation before changing production systems.
- Source names that no row matches are listed under `unmapped_sources` in `data.json`.

## Licence

Code and guidance text in this repository are released under the MIT licence. Third-party data keeps its own licence, as credited below.

## Credits

Rule metadata comes from [Splunk Security Content](https://github.com/splunk/security_content) (Apache-2.0). No rule text is reproduced. MITRE ATT&CK data comes from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data). ATT&CK is a registered trademark of The MITRE Corporation.
