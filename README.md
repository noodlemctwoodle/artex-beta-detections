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

| Folder | What it is | Format |
| --- | --- | --- |
| `detections/sentinel/` | Microsoft Sentinel scheduled analytics rules | YAML, Sentinel analytics-rule schema |
| `detections/sentinel/web-traps/` | Rules for traps a website sets for AI agents (a canary path, a decoy API, a home-made human check) | YAML with `__PLACEHOLDERS__` |
| `detections/sentinel/web-app/` | Rules for how an agent attacks a web application (traversal, injection, upload-folder scripts, brute force, ID walking, deep paging, 429 floods, retired APIs) | YAML with `__PLACEHOLDERS__` |
| `detections/defender-xdr/` | Defender XDR custom detection rules | YAML |
| `detections/hunting/` | Hunting queries for Defender XDR advanced hunting and Sentinel | YAML (`id`, `name`, `description`, `query`, `tactics`, `techniques`) |

Every rule is **alert-only**: it raises an alert or incident and takes no automated action.
That's deliberate. Test them in your own tenant before you turn any of them on, and add response
actions only once you trust the results.

## Placeholders

Rules under `web-traps/` and `web-app/` name no site paths. Replace each placeholder with a value
for your own site before you deploy, and keep those values private: the point of the traps is
that nobody knows where they are.

| Placeholder | What it is |
| --- | --- |
| `__NGINX_IDENT__` | Syslog `ProcessName` of the nginx access log, usually `nginx_access` |
| `__CANARY_PATH__` | The path that instructions planted for AI agents point at |
| `__APP_IDENT__`, `__APP_EVENT_SOURCE__` | Where the site app writes its own JSON events (syslog ident, or Windows Event log source). Optional |
| `__DECOY_PATH_REGEX__`, `__DECOY_JOURNAL_REGEX__`, `__DECOY_LOGIN_REGEX__`, `__DECOY_BAIT_FILE_REGEX__` | The decoy API's paths, its numbered journal, its login and its bait files |
| `__HUMAN_CHECK_REGEX__`, `__HUMAN_CHECK_ALT_REGEX__` | The human-check challenge path and an optional alternative view |
| `__UPLOAD_PATH_REGEX__` | Folders that uploaded files are stored in |
| `__LOGIN_PATH_REGEX__`, `__LOGIN_SUCCESS_STATUS_REGEX__` | Sign-in paths, and the status a successful sign-in returns (usually a redirect, `^30[1237]$`) |
| `__OBJECT_PATH_REGEX__` | Record paths, with the record ID in the first capture group |
| `__PAGE_PARAM_REGEX__` | The page or offset query parameter, with the number in the first capture group |
| `__DEPRECATED_API_REGEX__` | Retired API versions, for example `^/api/v1/` |

Regexes are RE2. Web logs come from nginx in `Syslog` (combined format) and IIS in `W3CIISLog`;
a missing table is skipped.

Some Sentinel rules carry `__PREFIX__` in a host filter. Replace it with an empty string to run
them on every host, or with a host-name prefix to scope them.

## Credits

Some rules are adapted from
[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
under the MIT licence. Each adapted rule says so in its description, and the licence text is in
[`detections/THIRD-PARTY-NOTICES.md`](detections/THIRD-PARTY-NOTICES.md).

## Licence

Apache License 2.0, see [LICENSE](LICENSE). Adapted third-party rules keep their original licence.
