# ARTEX Beta Detections

Microsoft Sentinel analytics rules, Defender XDR custom detections and hunting queries for
[ARTEX](https://github.com/BaaRai/ARTEX), the self-hosted, LLM-driven penetration testing
platform that threat actors picked up in 2026. Many of them also catch other AI agents attacking
web applications, because the behaviour is much the same whichever framework drives it.

The rules are **beta**. I wrote and tuned them against real ARTEX runs in a test environment
watched by Defender XDR and Sentinel, and I'm publishing them before they're finished because
ARTEX is being used against real organisations now. Expect thresholds to move and rules to be
renamed between releases. Once they've settled they'll be merged into
[Sentinel-As-Code](https://github.com/noodlemctwoodle/Sentinel-As-Code), and this repository will
be archived.

## The blog series

The story behind the rules, including what each one caught, is a four-part series on
[sentinel.blog](https://sentinel.blog). One part goes out each week, and each link will work once
its part is published.

| Part | Published | What it covers |
| --- | --- | --- |
| [Part 1: Unboxing ARTEX](https://sentinel.blog/artex-part-1-unboxing-artex/) | 22 December 2026 | What ARTEX is and why attackers took to it |
| [Part 2: Down the rabbit hole](https://sentinel.blog/artex-part-2-down-the-rabbit-hole/) | 28 December 2026 | First runs at home, then local and hosted models against a test estate, and what it reached |
| [Part 3: Caught in the act](https://sentinel.blog/artex-part-3-caught-in-the-act/) | 4 January 2027 | The alerts Defender raised on its own, the gaps, and the rules in this repository that fill them |
| [Part 4: Don't trust the page](https://sentinel.blog/artex-part-4-dont-trust-the-page/) | 11 January 2027 | Canary instructions, a decoy API and a home-made human check, and the web-trap rules that watch them |

## What's here

| Folder | What it is |
| --- | --- |
| [`detections/sentinel/`](detections/sentinel/) | Sentinel scheduled analytics rules for identity, Active Directory, Entra and IIS activity |
| [`detections/sentinel/web-app/`](detections/sentinel/web-app/) | Analytics rules for how an agent attacks a web application |
| [`detections/sentinel/web-traps/`](detections/sentinel/web-traps/) | Analytics rules for traps a website sets for AI agents |
| [`detections/defender-xdr/`](detections/defender-xdr/) | Defender XDR custom detection rules |
| [`detections/hunting/`](detections/hunting/) | Hunting queries for Defender XDR advanced hunting and Sentinel |

Every rule is **alert-only**. It raises an alert or incident and takes no automated action, such
as isolating a device or disabling an account. Test each rule in your own tenant before you turn it
on, and add response actions once you trust its results.

## Schema

Every file uses the same YAML schema as Sentinel-As-Code and passes its schema tests, so the
files can be dropped into a Sentinel-As-Code repository as they are.

- Analytics rules follow the Sentinel analytics rule schema
  ([Sentinel-As-Code docs](https://github.com/noodlemctwoodle/Sentinel-As-Code/blob/main/Docs/Content/Analytical-Rules.md)).
- Custom detections follow the Microsoft Graph `detectionRule` shape
  ([Sentinel-As-Code docs](https://github.com/noodlemctwoodle/Sentinel-As-Code/blob/main/Docs/Content/Defender-Custom-Detections.md)).
- Hunting queries carry `id`, `name`, `description`, `query`, `tactics` and `techniques`
  ([Sentinel-As-Code docs](https://github.com/noodlemctwoodle/Sentinel-As-Code/blob/main/Docs/Content/Hunting-Queries.md)).

## Using them

With Sentinel-As-Code, copy the files into `Content/AnalyticalRules/`,
`Content/DefenderCustomDetections/` and `Content/HuntingQueries/`, and its pipeline deploys them.

Without it, each file still holds everything you need. Paste the query into a new scheduled
analytics rule, custom detection rule or hunting query in the Defender portal, and copy the
schedule, threshold, entity mappings and tactics from the YAML.

## Settings for your environment

Every query is plain KQL that runs as it stands. Anything that depends on your environment is a
`let` statement at the top of the query, with a comment explaining it and a generic default.
Change these before you deploy.

- **`HostScopePrefix`**, in many custom detections and some analytics rules, is empty, so the
  rule runs on every host. Set it to a host-name prefix to limit the rule to those hosts.
- **Web-app rules** have a setting for the paths they watch: `UploadPath`, `LoginPath` and
  `SuccessStatus`, `ObjectPath`, `PageParam`, and `DeprecatedApi`. The web exploitation rule has
  `CommandPages` and `UploadPages`.
- **Web-trap rules** need the paths of your own traps: `CanaryPath`, the decoy API paths
  (`DecoyPath`, `JournalPath`, `LoginPath`, `BaitFile`) and the human-check paths (`CheckPath`,
  `AltPath`). Keep your real values private, because the traps stop working once people know where
  they are.
- **Web log sources**: `NginxAccessIdent` is the Syslog `ProcessName` of your nginx access log
  (default `nginx_access`). `AppEventIdent` and `AppEventSource` point at your site app's own JSON
  events. They're empty by default, which turns that source off.
- **Allowlists** such as `ApprovedScanners`, `ApprovedIPs` and `KnownDeployers` start empty or
  with common installers. Add your own scanners, automation and deployment tools.
- **`CdnRanges` and `TrustedProxies`** decide when the client address is taken from
  `X-Forwarded-For`. Add your own CDN or load balancer ranges.

Regexes are RE2. Web logs come from nginx in `Syslog` (combined log format) and IIS in
`W3CIISLog`, and a rule skips whichever table you don't have.

## Rule index

### Sentinel analytics rules

| Rule | Severity | Tactics | Data |
| --- | --- | --- | --- |
| [Account / username enumeration](detections/sentinel/account-enumeration.yaml) | Medium | Discovery, Reconnaissance | SecurityEvent |
| [Lateral movement via administrative shares](detections/sentinel/admin-share-lateral.yaml) | Medium | LateralMovement | SecurityEvent |
| [Agent-driven web attack from one source](detections/sentinel/agent-driven-web-attack.yaml) | High | Reconnaissance, CredentialAccess, InitialAccess | Syslog, W3CIISLog |
| [ARTEX-family client user agent](detections/sentinel/agentic-artex-code-useragent.yaml) | Medium | Reconnaissance, Discovery | Syslog, W3CIISLog |
| [Three ATT&CK tactics on one host, account or address in 15 minutes](detections/sentinel/agentic-three-tactics-15min.yaml) | Medium |  | SecurityAlert |
| [AS-REP roasting (no pre-auth)](detections/sentinel/asrep-roasting-4768.yaml) | High | CredentialAccess | SecurityEvent |
| [Authentication from a VPN / anonymizer / hosting IP](detections/sentinel/auth-from-anonymizer-vpn.yaml) | Medium | InitialAccess, DefenseEvasion, CommandAndControl | AADNonInteractiveUserSignInLogs, SigninLogs |
| [AzureHound / Graph enumeration sweep](detections/sentinel/azurehound-graph-sweep.yaml) | Medium | Discovery | MicrosoftGraphActivityLogs |
| [Brute force against a single account](detections/sentinel/bruteforce-single-account.yaml) | Medium | CredentialAccess | SecurityEvent |
| [CVE-2026-105519 auth-bypass heuristic on IIS](detections/sentinel/cve105519-authbypass-iis.yaml) | High | InitialAccess, DefenseEvasion | W3CIISLog |
| [DCSync by a non-DC principal](detections/sentinel/dcsync-nondc.yaml) | High | CredentialAccess | SecurityEvent |
| [Entra account enumeration](detections/sentinel/entra-account-enumeration.yaml) | Medium | Discovery, Reconnaissance | AADNonInteractiveUserSignInLogs, MicrosoftGraphActivityLogs, SigninLogs |
| [Entra password spray / brute force](detections/sentinel/entra-password-spray.yaml) | Medium | CredentialAccess | AADNonInteractiveUserSignInLogs, SigninLogs |
| [Security event log cleared](detections/sentinel/eventlog-cleared.yaml) | Medium | DefenseEvasion | SecurityEvent |
| [Kerberoasting (RC4 TGS for an SPN account)](detections/sentinel/kerberoasting-4769.yaml) | High | CredentialAccess | SecurityEvent |
| [Managed identity sign-in from a new IP](detections/sentinel/managed-identity-new-ip.yaml) | High | CredentialAccess, DefenseEvasion | AADManagedIdentitySignInLogs |
| [Mutated-then-success web requests on IIS](detections/sentinel/mutated-then-success-iis.yaml) | High | InitialAccess | W3CIISLog |
| [NemesIIS / IIS path-exploit request pattern](detections/sentinel/nemesiis-iis-request-pattern.yaml) | High | InitialAccess, DefenseEvasion | W3CIISLog |
| [NemesIIS / CVE-2026-105519 request shapes in IIS logs](detections/sentinel/nemesiis-request-shapes-iis.yaml) | High | InitialAccess, Execution | W3CIISLog |
| [Illicit OAuth consent or app credential added](detections/sentinel/oauth-consent-app-credential.yaml) | Medium | CredentialAccess, Persistence, PrivilegeEscalation | AuditLogs |
| [Pass-the-hash / overpass-the-hash logon](detections/sentinel/pass-the-hash.yaml) | High | LateralMovement, CredentialAccess | SecurityEvent |
| [Password spray across many accounts](detections/sentinel/password-spray-many-accounts.yaml) | Medium | CredentialAccess | SecurityEvent |
| [New service, scheduled task or privileged account](detections/sentinel/persistence-service-task-account.yaml) | Medium | Persistence, PrivilegeEscalation | SecurityEvent |
| [Web exploitation request (command injection, upload, injection tokens)](detections/sentinel/web-exploitation-request.yaml) | High | InitialAccess, Execution, Persistence | Syslog, W3CIISLog |

### Web application rules

| Rule | Severity | Tactics | Data |
| --- | --- | --- | --- |
| [Web app: command injection in a request parameter](detections/sentinel/web-app/web-app-command-injection.yaml) | High | InitialAccess, Execution | Syslog, W3CIISLog |
| [Web app: one client paging deep into a list](detections/sentinel/web-app/web-app-deep-pagination.yaml) | Low | Collection, Discovery | Syslog, W3CIISLog |
| [Web app: deprecated API version still answering a client](detections/sentinel/web-app/web-app-deprecated-api.yaml) | Medium | Discovery, InitialAccess | Syslog, W3CIISLog |
| [Web app: one client walking through record IDs](detections/sentinel/web-app/web-app-object-id-walk.yaml) | Medium | Collection, Discovery | Syslog, W3CIISLog |
| [Web app: path traversal answered by the server](detections/sentinel/web-app/web-app-path-traversal.yaml) | High | InitialAccess, Collection | Syslog, W3CIISLog |
| [Web app: sign-in brute force, with or without success](detections/sentinel/web-app/web-app-signin-bruteforce.yaml) | Medium | CredentialAccess, InitialAccess | Syslog, W3CIISLog |
| [Web app: SQL injection probing in request parameters](detections/sentinel/web-app/web-app-sql-injection.yaml) | Medium | InitialAccess | Syslog, W3CIISLog |
| [Web app: client kept going after being throttled](detections/sentinel/web-app/web-app-throttled-flood.yaml) | Low | Reconnaissance, Impact | Syslog, W3CIISLog |
| [Web app: script run from an upload folder](detections/sentinel/web-app/web-app-upload-folder-script.yaml) | High | Persistence, Execution | Syslog, W3CIISLog |

### Web-trap rules

| Rule | Severity | Tactics | Data |
| --- | --- | --- | --- |
| [AI agent obeyed an instruction planted in a web page](detections/sentinel/web-traps/web-trap-agent-canary.yaml) | High | Reconnaissance | Event, Syslog, W3CIISLog |
| [Decoy API worked through (fake journal, decoy logins, bait files)](detections/sentinel/web-traps/web-trap-decoy-api.yaml) | Medium | Reconnaissance, CredentialAccess | Syslog, W3CIISLog |
| [Human check worked by a script (challenge farming or failed answers)](detections/sentinel/web-traps/web-trap-human-check-automation.yaml) | Medium | DefenseEvasion | Event, Syslog, W3CIISLog |

### Defender XDR custom detections

| Detection | Severity | Tactics | Runs every |
| --- | --- | --- | --- |
| [Active Directory reconnaissance from any process](detections/defender-xdr/ad-recon-generic.yaml) | Medium | Discovery | hour |
| [Attack tool started under an AI-agent CLI](detections/defender-xdr/agentic-ai-agent-attack-tools.yaml) | Medium | Execution, Discovery, CredentialAccess | hour |
| [ARTEX agent shell / recording-proxy markers on a host](detections/defender-xdr/agentic-artex-exec-wrapper.yaml) | High | Execution, Discovery | hour |
| [App_Web_*.dll loaded by w3wp then a child process](detections/defender-xdr/appweb-dll-child-spawn.yaml) | High | InitialAccess, Execution | hour |
| [ARTEX / fork binary, image or console on a monitored host](detections/defender-xdr/artex-family-on-host.yaml) | High | ResourceDevelopment, Execution, CommandAndControl | day |
| [ARTEX / NemesIIS tooling markers](detections/defender-xdr/artex-nemesiis-markers.yaml) | High | Execution, ResourceDevelopment | hour |
| [C2 framework markers / signed-binary proxy execution](detections/defender-xdr/c2-framework-markers.yaml) | High | DefenseEvasion, CommandAndControl | hour |
| [Data staged into an archive by a shell or remote process](detections/defender-xdr/collection-archive-staging.yaml) | Medium | Collection | hour |
| [Exfiltration to an anonymous file-sharing / webhook host](detections/defender-xdr/exfil-to-anon-host.yaml) | Medium | Exfiltration | hour |
| [Cloud identity / metadata probe from an IIS host](detections/defender-xdr/iis-cloud-identity-probe.yaml) | High | CredentialAccess | hour |
| [Web shell written to an IIS web root](detections/defender-xdr/iis-webshell-write.yaml) | High | Persistence | hour |
| [Discovery from the IIS worker process](detections/defender-xdr/iis-worker-discovery.yaml) | High | Discovery | hour |
| [Managed-identity / IMDS token request from a server process](detections/defender-xdr/imds-token-from-server.yaml) | High | CredentialAccess | hour |
| [Ingress tool transfer from a raw-IP host](detections/defender-xdr/ingress-tool-raw-ip.yaml) | High | CommandAndControl, DefenseEvasion | hour |
| [Remote-execution tooling for lateral movement](detections/defender-xdr/lateral-remote-exec-tooling.yaml) | High | LateralMovement, Execution | hour |
| [Linux web worker spawned a shell running recon or tooling](detections/defender-xdr/linux-web-worker-shell.yaml) | High | InitialAccess, Execution, Persistence | hour |
| [LLM API traffic from a server with no reason to call one](detections/defender-xdr/llm-api-from-server.yaml) | Medium | CommandAndControl | hour |
| [Machine-pace command bursts from the IIS worker tree](detections/defender-xdr/machine-pace-w3wp-bursts.yaml) | Medium | Execution | hour |
| [NemesIIS compile-then-spawn (CVE-2026-142748)](detections/defender-xdr/nemesiis-compile-spawn.yaml) | High | InitialAccess, Execution | hour |
| [Payload retrieval / decoding from the IIS worker tree](detections/defender-xdr/payload-retrieval-decode.yaml) | High | CommandAndControl, DefenseEvasion, Execution | hour |
| [Autostart or WMI-subscription persistence](detections/defender-xdr/persistence-runkey-wmi.yaml) | Medium | Persistence | hour |
| [Persistence / priv-esc / evasion after web exploitation](detections/defender-xdr/post-exploit-persistence-privesc-evasion.yaml) | High | Persistence, DefenseEvasion, PrivilegeEscalation | hour |
| [Ransomware file extension activity detected](detections/defender-xdr/ransomware-extension-activity.yaml) | High | Impact | hour |
| [Ransomware follow-on (Mallox / .rox) on a monitored host](detections/defender-xdr/ransomware-followon.yaml) | High | Impact | hour |
| [Recon / credential tooling on a monitored host](detections/defender-xdr/recon-and-cred-tooling.yaml) | High | Reconnaissance, CredentialAccess | hour |
| [Secrets / machine-key harvesting on a monitored host](detections/defender-xdr/secrets-machinekey-harvest.yaml) | High | CredentialAccess | hour |
| [Security tooling tampering or log clearing](detections/defender-xdr/security-tool-tampering.yaml) | High | DefenseEvasion | hour |
| [Vulnerable driver load or cryptominer execution](detections/defender-xdr/vulnerable-driver-cryptominer.yaml) | High | PrivilegeEscalation, Impact | hour |
| [Web scanning / exploitation tooling](detections/defender-xdr/web-scanning-tooling.yaml) | Medium | Reconnaissance, InitialAccess | hour |
| [Web-server worker spawned a shell, LOLBin or compiler](detections/defender-xdr/web-worker-shell-lolbin-compiler.yaml) | High | InitialAccess, Execution, Persistence, DefenseEvasion | hour |
| [Remote lateral movement from the IIS worker (web-shell operated)](detections/defender-xdr/webshell-lateral-from-w3wp.yaml) | High | LateralMovement, Execution, DefenseEvasion, Discovery | hour |
| [Web shell written to a web-content directory](detections/defender-xdr/webshell-write-generic.yaml) | High | Persistence | hour |

### Hunting queries

| Query | Tactics | Runs in |
| --- | --- | --- |
| [Exposure: devices missing the fixes, and whether they actually run IIS](detections/hunting/01-exposure-missing-fixes.yaml) | InitialAccess | Defender XDR |
| [Exchange servers that cannot get the December SU](detections/hunting/01b-exchange-no-december-su.yaml) | InitialAccess | Defender XDR |
| [Hardening drift Microsoft calls out](detections/hunting/01c-hardening-drift.yaml) | DefenseEvasion | Defender XDR or Sentinel |
| [Defender Antivirus detections for the IIS families and ARTEX](detections/hunting/02a-av-detections.yaml) | Execution, Persistence | Defender XDR or Sentinel |
| [Defender for Endpoint alerts Microsoft lists for this activity](detections/hunting/02b-mde-alerts.yaml) | InitialAccess, Execution | Defender XDR or Sentinel |
| [ARTEX and NemesIIS tooling markers](detections/hunting/03-artex-nemesiis-markers.yaml) | Execution | Defender XDR or Sentinel |
| [NemesIIS footprint: w3wp compiles code, then spawns an unexpected child within 10s](detections/hunting/04a-nemesiis-compile-spawn.yaml) | InitialAccess, Execution | Defender XDR or Sentinel |
| [Odd modules loaded into w3wp](detections/hunting/04b-odd-modules-w3wp.yaml) | Persistence | Defender XDR or Sentinel |
| [App_Web_*.dll loaded by w3wp, then a child process within 10 seconds](detections/hunting/04c-appweb-dll-spawn.yaml) | InitialAccess, Execution | Defender XDR or Sentinel |
| [Discovery from the IIS worker, including output redirected to temp](detections/hunting/05-iis-worker-discovery.yaml) | Discovery | Defender XDR or Sentinel |
| [Secrets and machine key harvesting](detections/hunting/06-secrets-machinekey-harvest.yaml) | CredentialAccess | Defender XDR or Sentinel |
| [Reads of web.config and machine.config](detections/hunting/06b-config-file-reads.yaml) | CredentialAccess | Sentinel |
| [Cloud identity probing from IIS hosts](detections/hunting/07-cloud-identity-probe.yaml) | CredentialAccess, Discovery | Defender XDR or Sentinel |
| [Web shells and script files written to web roots](detections/hunting/08-webshell-writes.yaml) | Persistence | Defender XDR or Sentinel |
| [Payload retrieval and decoding from the IIS worker tree](detections/hunting/09-payload-retrieval-decode.yaml) | CommandAndControl, DefenseEvasion | Defender XDR or Sentinel |
| [Persistence, privilege escalation and defence evasion after exploitation](detections/hunting/10-persistence-privesc-evasion.yaml) | Persistence, PrivilegeEscalation, DefenseEvasion | Defender XDR or Sentinel |
| [Network IOCs (retro hunt, will age)](detections/hunting/11-network-iocs.yaml) | CommandAndControl | Defender XDR or Sentinel |
| [NemesIIS and CVE-2026-105519 request shapes in web logs](detections/hunting/12-request-shapes-weblogs.yaml) | InitialAccess | Sentinel |
| [Azure WAF hits on Microsoft's mitigation rules](detections/hunting/12b-azure-waf-hits.yaml) | InitialAccess | Sentinel |
| [CVE-2026-105519: Microsoft's WAF signature run against web logs](detections/hunting/13a-cve105519-waf-signature.yaml) | InitialAccess | Sentinel |
| [CVE-2026-105519 heuristic: anonymous 2xx on a Forms-auth protected path, reached through an alternate spelling of that path](detections/hunting/13b-cve105519-authbypass-heuristic.yaml) | InitialAccess | Sentinel |
| [IIS2Bleed: 8.3 short-name 404s followed by 206 partial content](detections/hunting/14-iis2bleed-shortname-206.yaml) | Reconnaissance, InitialAccess | Sentinel |
| [Machine-pace activity: bursts of distinct commands from the w3wp tree](detections/hunting/15a-machine-pace-w3wp-bursts.yaml) | Execution | Defender XDR or Sentinel |
| [Replayed chains: the same command shape on several IIS hosts](detections/hunting/15b-replayed-chains.yaml) | Execution, LateralMovement | Defender XDR or Sentinel |
| [Ransomware follow-on (Mallox / .rox) seen on NemesIIS victims](detections/hunting/16-ransomware-followon.yaml) | Impact | Defender XDR or Sentinel |
| [ARTEX-family clients anywhere they leave a User-Agent](detections/hunting/17-artex-family-user-agents.yaml) | Reconnaissance | Sentinel |
| [One source, many tool families, short window](detections/hunting/18-one-source-many-tools.yaml) | Reconnaissance | Sentinel |
| [Failed requests mutated at machine speed, then a success](detections/hunting/19-mutated-then-success.yaml) | Reconnaissance, InitialAccess | Sentinel |
| [Password spray at machine speed](detections/hunting/20-password-spray.yaml) | CredentialAccess | Sentinel |
| [Client secret validation burst against service principals](detections/hunting/21-sp-secret-validation-burst.yaml) | CredentialAccess | Sentinel |
| [Accounts created seconds apart, numbered or placeholder names](detections/hunting/22a-accounts-created-burst.yaml) | Persistence | Sentinel |
| [Self-service sign-up bursts against your own web apps](detections/hunting/22b-signup-bursts.yaml) | ResourceDevelopment, Persistence | Sentinel |
| [Sequentially numbered files written by web servers and shells](detections/hunting/23-sequential-numbered-files.yaml) | Collection | Defender XDR or Sentinel |
| [ARTEX or a fork running inside your own estate](detections/hunting/24-artex-in-estate.yaml) | ResourceDevelopment, Execution | Defender XDR or Sentinel |
| [LLM API traffic from servers that have no reason to make it](detections/hunting/25-llm-api-from-servers.yaml) | CommandAndControl | Defender XDR or Sentinel |
| [Machine-pace commands from non-IIS web servers](detections/hunting/26-machine-pace-non-iis.yaml) | Execution | Defender XDR or Sentinel |
| [Credentials and permissions added to several apps in one sitting](detections/hunting/27-app-cred-perm-grants.yaml) | Persistence, PrivilegeEscalation | Sentinel |
| [Same source across several surfaces in a day](detections/hunting/28-same-source-many-surfaces.yaml) | Reconnaissance, InitialAccess | Sentinel |

## Feedback

If a rule is noisy in your environment, misses something it should catch, or fails to deploy,
open an issue with the rule's file name and what you saw. Leave out anything that identifies your
organisation.

## Credits

Some rules are adapted from
[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
under the MIT licence, and one from Sentinel-As-Code. Each adapted rule says so in its
description, and the MIT licence text is in
[`detections/THIRD-PARTY-NOTICES.md`](detections/THIRD-PARTY-NOTICES.md).

## Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Adapted third-party rules keep their original licence.
