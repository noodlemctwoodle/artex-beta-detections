# ARTEX Beta Detections

Detections for [ARTEX](https://github.com/BaaRai/ARTEX), the self-hosted, LLM-driven penetration
testing platform that threat actors picked up in 2026, and for AI agents attacking web
applications in general.

These are **beta**. They were written and tuned against real ARTEX runs in a test environment
monitored by Microsoft Defender XDR and Microsoft Sentinel, and they're published early because
ARTEX is being used against real organisations now. Expect thresholds to move and rules to be
renamed. When they've settled they'll be merged into
[Sentinel-As-Code](https://github.com/noodlemctwoodle/Sentinel-As-Code), and this repository
will be archived.

The background, including what each rule caught, is in the ARTEX series on
[sentinel.blog](https://sentinel.blog).

## What's here

| Folder | What it is |
| --- | --- |
| `detections/sentinel/` | Microsoft Sentinel scheduled analytics rules |
| `detections/sentinel/web-app/` | Analytics rules for how an agent attacks a web application: traversal, injection, upload-folder scripts, brute force, ID walking, deep paging, 429 floods, retired APIs |
| `detections/sentinel/web-traps/` | Analytics rules for traps a website sets for AI agents: a canary path, a decoy API, a home-made human check |
| `detections/defender-xdr/` | Defender XDR custom detection rules |
| `detections/hunting/` | Hunting queries for Defender XDR advanced hunting and Sentinel |

Every file uses the same YAML schema as
[Sentinel-As-Code](https://github.com/noodlemctwoodle/Sentinel-As-Code), and passes its schema
tests:

- analytics rules follow the Sentinel analytics rule schema
  ([docs](https://github.com/noodlemctwoodle/Sentinel-As-Code/blob/main/Docs/Content/Analytical-Rules.md));
- custom detections follow the Microsoft Graph `detectionRule` shape
  ([docs](https://github.com/noodlemctwoodle/Sentinel-As-Code/blob/main/Docs/Content/Defender-Custom-Detections.md));
- hunting queries carry `id`, `name`, `description`, `query`, `tactics` and `techniques`
  ([docs](https://github.com/noodlemctwoodle/Sentinel-As-Code/blob/main/Docs/Content/Hunting-Queries.md)).

Every rule is **alert-only**: it raises an alert or incident and takes no automated action.
That's deliberate. Test them in your own tenant before you turn any of them on, and add response
actions only once you trust the results.

## Settings for your environment

Every query is plain KQL that runs as it stands. Anything specific to an environment is a `let`
statement at the top of the query, with a comment saying what it is and a generic default. Change
those to suit your own estate before you deploy:

- **`HostScopePrefix`** (many Defender XDR rules and some Sentinel rules) is empty, so the rule
  runs on every host. Set a host-name prefix to limit it.
- **Web-app rules** have a setting for the paths they watch: `UploadPath`, `LoginPath` and
  `SuccessStatus`, `ObjectPath`, `PageParam` and `DeprecatedApi`.
- **Web-trap rules** need the paths of your own traps: `CanaryPath`, the decoy API paths
  (`DecoyPath`, `JournalPath`, `LoginPath`, `BaitFile`) and the human-check paths (`CheckPath`,
  `AltPath`). Keep your real values private: the traps only work while nobody knows where they
  are.
- **Web log sources**: `NginxAccessIdent` is the Syslog `ProcessName` of your nginx access log
  (default `nginx_access`). `AppEventIdent` and `AppEventSource` point at your site app's own JSON
  events and are empty, which turns that source off.
- **Allowlists** such as `ApprovedScanners`, `ApprovedIPs` and `KnownDeployers` start empty or with
  common installers. Add your own scanners, automation and deployment tools.
- **`CdnRanges` and `TrustedProxies`** decide when the client address is taken from
  `X-Forwarded-For`. Add your own CDN or load balancer ranges.

Regexes are RE2. Web logs come from nginx in `Syslog` (combined format) and IIS in `W3CIISLog`;
a missing table is skipped.

## Credits

Some rules are adapted from
[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
under the MIT licence. Each adapted rule says so in its description, and the licence text is in
[`detections/THIRD-PARTY-NOTICES.md`](detections/THIRD-PARTY-NOTICES.md).

## Licence

Apache License 2.0, see [LICENSE](LICENSE). Adapted third-party rules keep their original licence.
