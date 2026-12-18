# Daily CVE Report - 2026-09-01

**79** CVEs published in the last 24 hours with CVSS >= 5.5
- CRITICAL (9.0-10.0): **36**
- HIGH (7.0-8.9): **84**
- MEDIUM (4.0-6.9): **40**

> IOC indicators are based on vulnerability types for threat hunting, not confirmed detections.

---



> Filtered out 81 CVE(s) with only generic remediation links.
## CVE-2026-82971 | CVSS 10.0 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82971
**Weakness:** CWE-74, CWE-77

### Situation
A vulnerability was determined in QVidium Opera11 3.3.2a26-Ax4x-opera11. This affects an unknown part of the file /cgi-bin/net_tr.cgi of the component CGI Script. This manipulation of the argument ipaddr causes command injection. The attack may be initiated remotely. The exploit has been publicly disclosed and may be utilized. The vendor explains: "QVidium has now closed its doors and no longer will be able to sell products or provide support." This vulnerability only affects products that are no longer supported by the maintainer.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://uvxbywu62qm.feishu.cn/wiki/Tn2ewwaafigfabkMWJJcc3rhnud?from=from_copylink
- https://vuldb.com/cve/CVE-2026-82971
- https://vuldb.com/submit/880050

---

## CVE-2026-79748 | CVSS 9.9 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-79748
**Weakness:** CWE-862

### Situation
MCPHub is a unified hub for centrally managing and dynamically orchestrating multiple MCP servers/APIs into separate endpoints with flexible routing strategies. Prior to version 0.12.15, the POST /api/servers and PUT /api/servers/:name endpoints in MCPHub create/update MCP server configurations and then immediately spawn the configured stdio process via child_process.spawn. Authentication is required, but there is no authorization check restricting these endpoints to admins, and there is no allowlist/sanitization on the command and args fields. As a result, any authenticated non-admin user can submit a server configuration with command:"/bin/sh" (or any other binary) and arbitrary args, causing MCPHub to execute the attacker-controlled process as the MCPHub server's OS user (commonly root in the published Docker image and in npx/systemd deployments). This issue has been patched in version 0.12.15.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/samanhappy/mcphub/pull/770
- https://github.com/samanhappy/mcphub/releases/tag/v0.12.15
- https://github.com/samanhappy/mcphub/security/advisories/GHSA-mx89-jjx9-gjr8

---

## CVE-2026-82954 | CVSS 9.9 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82954
**Weakness:** CWE-22

### Situation
A vulnerability was detected in Dokploy up to 0.29.7. This issue affects the function writeTraefikConfigInPath of the file packages/server/src/utils/traefik/application.ts of the component Settings. The manipulation of the argument path results in path traversal. The attack can be launched remotely. The exploit is now public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Directory traversal sequences (../) in request paths
- Access to files outside expected document root in logs

### Remediation
- https://vuldb.com/cve/CVE-2026-82954
- https://vuldb.com/submit/879844
- https://vuldb.com/vuln/397303

---

## CVE-2026-83524 | CVSS 9.9 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-83524
**Weakness:** CWE-74, CWE-77

### Situation
A security vulnerability has been detected in RedPort Optimizer wXa-203, Optimizer wXa-213 and Optimizer wXa-223 up to 20260704. This impacts the function exec of the file /xgatev1/system/datetime.php of the component System Clock. The manipulation leads to command injection. The attack may be initiated remotely. The exploit has been disclosed publicly and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://uvxbywu62qm.feishu.cn/wiki/EA4TwFTx0ih9IhkJX5QcnCmlnSd?from=from_copylink
- https://vuldb.com/cve/CVE-2026-83524
- https://vuldb.com/submit/880051

---

## CVE-2026-83772 | CVSS 9.9 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-83772
**Weakness:** CWE-74, CWE-77

### Situation
A vulnerability was detected in Cobham SATCOM VSAT7090 Maritime Satellite Router up to 20260704. This issue affects the function c_set_reports_decode of the file mail-report.sh of the component JSON Parsing. The manipulation of the argument sender/recipients results in command injection. It is possible to launch the attack remotely. The exploit is now public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://uvxbywu62qm.feishu.cn/wiki/ERgywyUVfiUM2lkfVLwc1swknXg?from=from_copylink
- https://vuldb.com/cve/CVE-2026-83772
- https://vuldb.com/submit/880057

---

## CVE-2026-51724 | CVSS 9.8 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51724
**Weakness:** CWE-284

### Situation
Incorrect access control in the delSmartQosCfg function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to remove Smart QoS rules via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51734 | CVSS 9.8 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51734
**Weakness:** CWE-284

### Situation
Incorrect access control in the informSlaveUpdate function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to trigger mesh slave update coordination via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51740 | CVSS 9.8 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51740
**Weakness:** CWE-284

### Situation
Incorrect access control in the killProcess function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to terminate critical services via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-18550 | CVSS 9.8 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-18550
**Weakness:** CWE-269

### Situation
The Nokri - Job Board WordPress Theme for WordPress is vulnerable to Privilege Escalation via Account Takeover in all versions up to, and including, 1.6.6. This is due to insufficient reset token validation in the `nokri_reset_password()` function, which allows empty attacker-supplied reset tokens to match empty or unset `sb_password_forget_token` user meta values. This makes it possible for unauthenticated attackers to reset the password of any user, including administrators, and gain access to their account.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://nokriwp.com/
- https://themeforest.net/item/nokri-job-board-wordpress-theme/22677241
- https://www.wordfence.com/threat-intel/vulnerabilities/id/b03b7ea8-6485-495d-b815-2b7b882a75a2?source=cve

---

## CVE-2026-78012 | CVSS 9.8 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-78012
**Weakness:** CWE-121

### Situation
An issue in the NetStaX EtherNet/IP Stack prior to v5.6.1 could allow a large Class 3 explicit-message request to exceed the application-side receive buffer without generating an error or warning. The result could be memory corruption, a device crash, or a potential remote attack vector without the originating device receiving a CIP error indicating that the request could not be processed.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://pyramidsolutions.com/netstax-v-5-6-1-protecting-against-silent-buffer-overflow-in-ethernet-ip-stack-explicit-messages/

---

## CVE-2026-53552 | CVSS 9.6 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-53552
**Weakness:** CWE-639, CWE-863

### Situation
Goploy is an open-source automation deployment system. In versions 1.17.5 and prior, Project.AddFile, Project.EditFile, Project.RemoveFile, and Project.Edit in cmd/server/api/project/handler.go accept a project or project-file row id from the JSON body and act on it without checking that the project belongs to the caller's namespace. The corresponding model.ProjectFile.GetData and model.Project.GetData queries filter only by row id. A user holding the manager role (or any role that includes the FileSync / EditProject permission) in their own namespace can read, write, or delete files in any project across the install, and can rewrite any project's git remote URL by submitting the foreign id in the body. The git-URL primitive escalates to RCE on the next deploy because Edit runs git remote set-url on the project's working tree. At time of publication, there are no known publicly available patches.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/zhenorzz/goploy/security/advisories/GHSA-26rh-24rg-j3vv

---

## CVE-2026-51720 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51720
**Weakness:** CWE-284

### Situation
Incorrect access control in the delIpPortFilterRules function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to remove firewall filter rules via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51721 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51721
**Weakness:** CWE-284

### Situation
Incorrect access control in the setPairCfg function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to alter the mesh pairing state via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51722 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51722
**Weakness:** CWE-284

### Situation
Incorrect access control in the setWiFiRepeaterCfg function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to repoint the device to an attacker-controlled upstream Wi-Fi via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51725 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51725
**Weakness:** CWE-284

### Situation
Incorrect access control in the NTPSyncWithHost function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to change the device clock via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51726 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51726
**Weakness:** CWE-284

### Situation
Incorrect access control in the delParentalRules function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to remove parental-control rules via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51729 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51729
**Weakness:** CWE-284

### Situation
Incorrect access control in the delDevice function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to request deletion of a managed slave device via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51730 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51730
**Weakness:** CWE-284

### Situation
Incorrect access control in the delWiFiAclRules function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to remove Wi-Fi ACL rules via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51731 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51731
**Weakness:** CWE-284

### Situation
Incorrect access control in the delVlanCfg function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to remove VLAN entries via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-51736 | CVSS 9.1 CRITICAL

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51736
**Weakness:** CWE-284

### Situation
Incorrect access control in the clearSyslog function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to erase system logs via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-79744 | CVSS 8.8 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-79744
**Weakness:** CWE-269, CWE-862

### Situation
MCPHub is a unified hub for centrally managing and dynamically orchestrating multiple MCP servers/APIs into separate endpoints with flexible routing strategies. Prior to version 1.0.29, MCPHub's PUT /api/system-config endpoint (handler updateSystemConfig) performs no authorization check. It is protected only by the app-wide authentication middleware and a rate limiter — it never inspects req.user.isAdmin. This issue has been patched in version 1.0.29.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/samanhappy/mcphub/releases/tag/v1.0.29
- https://github.com/samanhappy/mcphub/security/advisories/GHSA-4gc8-885f-qj36
- https://github.com/samanhappy/mcphub/security/advisories/GHSA-4gc8-885f-qj36

---

## CVE-2026-83596 | CVSS 8.8 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-83596
**Weakness:** CWE-120

### Situation
A flaw was found in WebKitGTK. Processing malicious web content can cause memory corruption due to improper memory handling.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://access.redhat.com/security/cve/CVE-2026-83596
- https://bugs.webkit.org/show_bug.cgi?id=322969
- https://bugzilla.redhat.com/show_bug.cgi?id=2526490

---

## CVE-2026-82882 | CVSS 8.8 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82882
**Weakness:** CWE-862

### Situation
Devtron through 2.2.0 fails to enforce authorization checks on the GET /orchestrator/api-token/webhook endpoint, allowing authenticated users to retrieve admin API tokens. Attackers with any authenticated account can query the endpoint with arbitrary project, environment, and application parameters to retrieve plaintext super-admin JWT tokens for full platform control.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/devtron-labs/devtron
- https://github.com/devtron-labs/devtron/blob/v2.2.0/api/apiToken/ApiTokenRestHandler.go
- https://github.com/devtron-labs/devtron/blob/v2.2.0/pkg/apiToken/ApiTokenService.go

---

## CVE-2026-59681 | CVSS 8.8 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-59681
**Weakness:** CWE-78

### Situation
A OS command injection vulnerability in yast2-auth-client allows an attacker who controls Active Directory configuration values to execute arbitrary commands as root on the configured host.
 Auth::AuthConf in src/lib/auth/authconf.rb assembles the Samba net ads join, net ads lookup -S and net ads testjoin invocations by interpolating configuration values into a single command string and passing that string to Open3.popen2 / Open3.capture2, which causes Ruby to run it through /bin/sh. The Organizational Unit (ou), dnshostname, AD user name and AD domain name values are neither validated nor shell-quoted.

### Potential IOCs
- Unexpected child processes spawned by the web/app server
- Unusual system command executions in OS audit logs
- New cron jobs or scheduled tasks

### Remediation
- https://bugzilla.suse.com/show_bug.cgi?id=1272775

---

## CVE-2026-10195 | CVSS 8.8 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-10195
**Weakness:** CWE-77

### Situation
The FS-Poster plugin for WordPress is vulnerable to Remote Code Execution in versions up to and including 8.0.1. This is due to insufficient input sanitization of the FFmpeg path parameter before passing it to the exec() function, combined with missing authorization checks on the REST API endpoints. This makes it possible for authenticated attackers, with subscriber-level access and above, to execute arbitrary commands on the underlying server.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://www.fs-poster.com/documentation/updates-changelogs
- https://www.wordfence.com/threat-intel/vulnerabilities/id/3130d987-6a54-4208-8591-0bb9626858ae?source=cve

---

## CVE-2026-84202 | CVSS 8.8 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84202
**Weakness:** CWE-502

### Situation
ModelScope uses PyYAML's unsafe yaml.Loader to parse model configuration files, allowing arbitrary code execution through Python object construction tags. Attackers can craft malicious model repositories with poisoned configuration files that execute code when loaded by users.

### Potential IOCs
- Malformed or unexpected serialized objects in requests
- Unexpected object instantiation or class-loading in app logs

### Remediation
- https://github.com/modelscope/modelscope
- https://github.com/modelscope/modelscope/blob/v1.40.0/modelscope/models/audio/tts/voice.py
- https://github.com/modelscope/modelscope/blob/v1.40.0/modelscope/models/multi_modal/mplug/configuration_mplug.py

---

## CVE-2026-84268 | CVSS 8.8 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84268
**Weakness:** CWE-122

### Situation
A flaw was found in the SFTP backend in gvfs. When mounting a share and reading a file, a malicious SFTP server can cause read_reply() to process a length that exceeds the size requested by the client. The function does not verify the server-provided length against the allocated buffer size, causing the operation to write past the intended boundaries. This issue allows a malicious server to corrupt adjacent heap memory in the gvfsd-sftp process, resulting in a denial of service as the process aborts upon detecting the heap corruption or potentially allowing arbitrary code execution.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://access.redhat.com/security/cve/CVE-2026-84268
- https://bugzilla.redhat.com/show_bug.cgi?id=2526485
- https://gitlab.gnome.org/GNOME/gvfs/-/issues/862

---

## CVE-2026-84115 | CVSS 8.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84115
**Weakness:** CWE-266, CWE-269

### Situation
A vulnerability was found in Cleo Harmony up to 5.8.1.10. The affected element is an unknown function of the file /api/connections of the component JWT Refresh Token Handler. Performing a manipulation of the argument Bearer results in improper privilege management. The attack is possible to be carried out remotely. The exploit has been made public and could be used. Upgrading to version 5.8.1.11 is sufficient to fix this issue. It is recommended to upgrade the affected component.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://support.cleo.com/hc/en-us/articles/30258468834583-Cleo-Harmony-5-8-1-Release-Notes#Version58111
- https://vuldb.com/cve/CVE-2026-84115
- https://vuldb.com/submit/882468

---

## CVE-2026-77348 | CVSS 8.2 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-77348
**Weakness:** CWE-441, CWE-918, CWE-1188

### Situation
Wallos is an open-source, self-hostable personal subscription tracker. Prior to version 5.0.0, the fix for CVE-2026-33407 (GHSA-hhjq-82f8-m6rc, "SSRF via HTTP Proxy Environment Variable") hardened endpoints/logos/search.php by disabling cURL proxying (CURLOPT_PROXY = '' + CURLOPT_NOPROXY = '*'). However, Wallos ships a second, near-identical, unauthenticated logo-image search endpoint — endpoints/payments/search.php — that was not given the same hardening. It still passes the HTTP_PROXY/HTTPS_PROXY environment variable straight into CURLOPT_PROXY. This issue has been patched in version 5.0.0.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/ellite/Wallos/commit/11eaf402e841a628c68a805694227ce66c45f6f3
- https://github.com/ellite/Wallos/releases/tag/v5.0.0
- https://github.com/ellite/Wallos/security/advisories/GHSA-f8j2-qm83-r2w4

---

## CVE-2026-84187 | CVSS 8.2 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84187
**Weakness:** CWE-284

### Situation
AVideo contains a missing authentication vulnerability in plugin/Live/on_publish.php that allows unauthenticated attackers to mark arbitrary scheduled broadcasts as failed by sending crafted POST requests with schedule identifiers. Attackers can exploit the unguarded RTMP callback endpoint to modify scheduled broadcast status fields by supplying fabricated stream keys matching the pattern -ps-<N>, silently canceling any scheduled live broadcast without credentials or authorization.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/WWBN/AVideo/security/advisories/GHSA-v395-2xmq-cg23
- https://www.vulncheck.com/advisories/avideo-on-publish-php-missing-authentication-check-via-rtmp-callback
- https://github.com/WWBN/AVideo/security/advisories/GHSA-v395-2xmq-cg23

---

## CVE-2026-75458 | CVSS 8.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-75458
**Weakness:** CWE-639

### Situation
The teacher-end interface POST /api/teacher/user/delete/{id} in XueZhiSi Open Source Exam System <= 3.9.0 contains a vertical privilege escalatio vulnerability. This interface accepts a user ID and then executes getUserById(id), setDeleted(true), updateByIdFilter() in sequence, without any validation of whether the current user has the authority to delete the target user. An authenticated teacher user (role=2) can delete an administrator account (role=3), constituting a vertical privilege escalation where a lower-privileged user performs a high-privileged operation.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/mindskip/xzs/compare/master...1258129581:xzs:patch-2
- https://github.com/mindskip/xzs/compare/master...1258129581:xzs:patch-2

---

## CVE-2026-83595 | CVSS 8.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-83595
**Weakness:** CWE-352

### Situation
AVideo contains a cross-site request forgery vulnerability in plugin/API/set.json.php that allows attackers to perform state-changing actions by crafting GET requests that bypass CSRF protection. Attackers can navigate a victim's browser to a malicious URL with API parameters to delete videos, deactivate accounts, or modify playlists without user interaction.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/WWBN/AVideo/security/advisories/GHSA-mwr9-5m78-rhgm
- https://www.vulncheck.com/advisories/avideo-cross-site-request-forgery-via-plugin-api-set-json-php

---

## CVE-2026-84189 | CVSS 8.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84189
**Weakness:** CWE-79

### Situation
LibreNMS through 26.4.0 renders JSON fields (name, ip, model, author, commit message) returned by the admin-configurable Oxidized integration URL (oxidized.url) into the device showconfig page without applying htmlspecialchars(). An administrator who points the Oxidized URL at an attacker-controlled server (SSRF) can cause it to return malicious JSON, resulting in stored/persistent cross-site scripting affecting all users who view any device's showconfig tab. Fixed in 26.7.0.

### Potential IOCs
- Script tags or encoded JS in user-supplied input
- Unexpected outbound requests from client browsers
- CSP violation reports

### Remediation
- https://github.com/librenms/librenms/security/advisories/GHSA-7gww-x7fh-jf9j
- https://www.vulncheck.com/advisories/librenms-before-26.7.0-stored-xss-via-oxidized-api

---

## CVE-2026-19513 | CVSS 8.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-19513
**Weakness:** CWE-434

### Situation
The Gravity Forms plugin for WordPress is vulnerable to Arbitrary File Upload in all versions up to, and including, 3.0.2. This is due to insufficient validation of multi-file upload chunk state in the `GFAsyncUpload::upload()` function, where public form state URL hashes can be reused as chunk continuation hashes and attacker-controlled temporary filenames are accepted before sanitization. This makes it possible for unauthenticated attackers, when a public form contains a File Upload field with Multiple Files enabled, to upload a valid PNG/PDF polyglot to an attacker-selected public `.php` or `.html` filename in the Gravity Forms temporary upload directory. This can lead to remote code execution on WordPress systems that use NGINX or other non `.htaccess` respecting web servers. NOTE: During installation and activation, the Gravity Forms plugin places a `.htaccess` file in this directory, which prevents this vulnerability from being exploited despite the PHP file being written to the temporary upload directory. In these cases where PHP execution is blocked, attacker-written HTML can result in stored same-origin cross-site scripting if a victim visits the generated file URL.

### Potential IOCs
- Unexpected file types uploaded to the server
- New executable files in upload directories
- Unexpected outbound connections from upload directories

### Remediation
- https://docs.gravityforms.com/gravityforms-change-log/
- https://www.wordfence.com/threat-intel/vulnerabilities/id/d20b2d00-054e-4772-a5a5-b7b33063043c?source=cve

---

## CVE-2026-84218 | CVSS 8.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84218
**Weakness:** CWE-184

### Situation
A flaw was found in Jolokia's JSR-160 proxy functionality where insufficient validation of client-controlled JMX service URLs allows a bypass of the denylist introduced to mitigate CVE-2018-1000130. The proxy accepts a `target.url` value from a Jolokia POST request and passes it to `JMXServiceURL` and `JMXConnectorFactory` for establishing the remote JMX connection. The existing denylist only rejects URLs matching `service:jmx:rmi:///jndi/ldap:.*`, which can be bypassed using alternative valid JMX service URL forms, including `ldaps://` schemes or LDAP URLs with a non-empty JMX host component. These URLs are accepted as valid `JMXServiceURL` objects and can cause the Jolokia agent JVM to perform a JNDI lookup against an attacker-controlled LDAP endpoint. This can result in server-side request forgery (SSRF), forwarding of supplied JMX credentials to the remote endpoint, and potentially remote code execution depending on the classes and configuration available in the target JVM.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://access.redhat.com/security/cve/CVE-2026-84218
- https://bugzilla.redhat.com/show_bug.cgi?id=2526752
- https://github.com/jolokia/jolokia/issues/1049

---

## CVE-2026-84203 | CVSS 8.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84203
**Weakness:** CWE-613

### Situation
Memos versions 0.26.0 through 0.30.0 fail to revoke refresh tokens when a user changes their password, allowing attackers to maintain account access. An attacker with a stolen refresh token can call the RefreshToken RPC to obtain new access tokens and rotate the refresh token indefinitely, bypassing the password change security measure.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/usememos/memos
- https://github.com/usememos/memos/blob/v0.30.0/server/auth/authenticator.go
- https://github.com/usememos/memos/blob/v0.30.0/server/router/api/v1/user_service.go

---

## CVE-2026-59680 | CVSS 8.0 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-59680
**Weakness:** CWE-78, CWE-1287

### Situation
An OS command injection vulnerability was found in yast2-users. When displaying the "Password Settings" tab of a user, get_password_term() in src/include/users/dialogs.rb read the shadowLastChange and shadowExpire fields with GetString(), which performs no numeric validation, and passed the resulting string to format_days_after_epoch(). That helper interpolated the value into a shell command executed via Ruby backticks without quoting or escaping.

Impact: an administrator who manages users against an external/federated LDAP directory via `yast2 users` triggers root command execution the moment they view or edit that particular user's "Password Settings" tab. No "join domain" or trust setup is required, just browsing/editing one user entry.

This issue affects yast2-users through 5.0.8.

### Potential IOCs
- Unexpected child processes spawned by the web/app server
- Unusual system command executions in OS audit logs
- New cron jobs or scheduled tasks

### Remediation
- https://bugzilla.suse.com/show_bug.cgi?id=1272839

---

## CVE-2026-79750 | CVSS 7.7 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-79750
**Weakness:** CWE-639

### Situation
MCPHub is a unified hub for centrally managing and dynamically orchestrating multiple MCP servers/APIs into separate endpoints with flexible routing strategies. Prior to version 1.0.30, MCPHub scopes non-admin users to servers they own (list views and config edits enforce ownership), but the tool-execution API does not. Any authenticated non-admin user can invoke tools on MCP servers owned by other users — servers they cannot even see in GET /api/servers. Because connected MCP servers carry real capability (filesystem, HTTP fetch, cloud APIs with the owner's keys), this is cross-tenant compromise: demonstrated arbitrary host file read (/etc/passwd, another user's secrets) and SSRF. This issue has been patched in version 1.0.30.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/samanhappy/mcphub/releases/tag/v1.0.30
- https://github.com/samanhappy/mcphub/security/advisories/GHSA-wfqf-hqwq-8wvf

---

## CVE-2026-53553 | CVSS 7.7 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-53553
**Weakness:** CWE-22, CWE-200

### Situation
Goploy is an open-source automation deployment system. Prior to version 1.18.0, a severe path traversal vulnerability exists in its backend API endpoints, specifically /deploy/fileDiff (File Compare), when handling file paths provided by the client. This issue has been patched in version 1.18.0.

### Potential IOCs
- Directory traversal sequences (../) in request paths
- Access to files outside expected document root in logs

### Remediation
- http://github.com/zhenorzz/goploy/releases/tag/v1.18.0
- https://github.com/zhenorzz/goploy/commit/d51aa15ebc0a474d9d71d6c453a0fe798dd5e007
- https://github.com/zhenorzz/goploy/security/advisories/GHSA-4g5x-hcwm-82jw

---

## CVE-2026-84195 | CVSS 7.7 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84195
**Weakness:** CWE-200

### Situation
Kyverno before 1.16.4 automatically attaches the admission controller's ServiceAccount token to outbound HTTP requests in apiCall service mode without explicit authorization headers. Attackers can exfiltrate the token by directing apiCall requests to external or attacker-controlled endpoints, gaining full control over Kyverno policies and cluster resources.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/kyverno/kyverno/security/advisories/GHSA-8wfp-579w-6r25
- https://www.vulncheck.com/advisories/kyverno-before-1.16.4-credential-leak-via-apicall
- https://github.com/kyverno/kyverno/security/advisories/GHSA-8wfp-579w-6r25

---

## CVE-2026-84196 | CVSS 7.7 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84196
**Weakness:** CWE-918

### Situation
Kyverno before 1.18.0 contains a server-side request forgery vulnerability in apiCall.service.url that allows authenticated users to send arbitrary HTTP requests by injecting user-controlled input through variable substitution. Attackers can target internal services, cloud metadata endpoints, and loopback addresses, with response data reflected in admission error messages enabling non-blind data exfiltration.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/kyverno/kyverno/security/advisories/GHSA-qr4g-8hrp-c4rw
- https://www.vulncheck.com/advisories/kyverno-before-1.18.0-server-side-request-forgery-via-apicall

---

## CVE-2026-84199 | CVSS 7.7 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84199
**Weakness:** CWE-918

### Situation
Kyverno before 1.16.2 contains a server-side request forgery (SSRF) vulnerability in the APICall feature. The URL field in a Policy's ServiceCall configuration is not validated, so a user with namespace-level Policy creation permissions can direct Kyverno to make HTTP requests to arbitrary internal resources (e.g., cloud metadata endpoints such as 169.254.169.254 or other tenants' resources). Because Kyverno executes these requests using its cluster-wide high-privilege ServiceAccount (a Confused Deputy problem), the responses—potentially including other tenants' secrets and cloud IAM credentials—are returned in the PolicyReport and can be read by the attacker, breaking multi-tenant isolation.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/kyverno/kyverno/security/advisories/GHSA-fmqp-4wfc-w3v7
- https://www.vulncheck.com/advisories/kyverno-before-1.16.2-ssrf-via-apicall-feature
- https://github.com/kyverno/kyverno/security/advisories/GHSA-fmqp-4wfc-w3v7

---

## CVE-2026-51735 | CVSS 7.5 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51735
**Weakness:** CWE-284

### Situation
Incorrect access control in the showSyslog function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to retrieve recent system logs via sending a crafted POST request to /cgi-bin/cstecgi.cgi.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-54598 | CVSS 7.5 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-54598
**Weakness:** CWE-306

### Situation
Wallos is an open-source, self-hostable personal subscription tracker. Prior to version 4.9.4, endpoints/db/migrate.php executes database schema migrations when called over HTTP with zero authentication. Any unauthenticated attacker can trigger pending migration files against the live SQLite database. This issue has been patched in version 4.9.4.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/ellite/Wallos/releases/tag/v4.9.4
- https://github.com/ellite/Wallos/security/advisories/GHSA-fgfx-rc43-4rr7

---

## CVE-2026-25706 | CVSS 7.5 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-25706
**Weakness:** CWE-78

### Situation
Improper neutralization of special elements used in an OS command in yast2-samba-client allows an attacker who controls the content of an Active Directory directory tree - a rogue domain controller, or a directory user delegated the right to create objects - to execute arbitrary commands as root on a machine being joined to that domain.
This issue affects yast2-samba-client through 5.0.4.

### Potential IOCs
- Unexpected child processes spawned by the web/app server
- Unusual system command executions in OS audit logs
- New cron jobs or scheduled tasks

### Remediation
- https://bugzilla.suse.com/show_bug.cgi?id=1272776

---

## CVE-2026-51766 | CVSS 7.5 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-51766
**Weakness:** CWE-284

### Situation
Incorrect access control in the setDevReboot function of TOTOLINK T6 4.1.5cu.748_B20211015 allows unauthenticated attackers to reboot the local device and, on a master, fan out reboot commands to mesh slaves via sending a crafted MQTT message to the cs_broker component.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/DarkBoulder/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://github.com/ShengWu00/CVE-Vendor-Coordination/blob/main/TOTOLINK/README.md
- https://www.totolink.net/

---

## CVE-2026-84059 | CVSS 7.4 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84059
**Weakness:** CWE-74, CWE-77

### Situation
A flaw has been found in ICP DAS UA-2200 and UA-5200 up to 20260704. The affected element is the function ArmAngstromInstructionSet of the file /CGI?RestApi=SetHostname. Executing a manipulation of the argument ParameterArray can lead to command injection. The attack can be executed remotely. The exploit has been published and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://uvxbywu62qm.feishu.cn/wiki/KwSzwcCstioZqKk7PODcIsDAn4W?from=from_copylink
- https://uvxbywu62qm.feishu.cn/wiki/SzRyw0uSnieCLDkMR8NcgcvanMd?from=from_copylink
- https://vuldb.com/cve/CVE-2026-84059

---

## CVE-2026-82808 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82808
**Weakness:** CWE-259, CWE-798

### Situation
A vulnerability was identified in Inbox Foundry ActiveInbox Extension up to 7.10.24 on Chrome. Impacted is an unknown function of the file dist/service-worker.production-esm.js of the component Google OAuth Client Secret. Such manipulation leads to hard-coded credentials. The attack can be executed remotely. The exploit is publicly available and might be used. The vendor was informed beforehand about the issue. The support explains, that "[a]t the moment, the [bug bounty] programme is on hold while we work through a large number of existing reports."

### Potential IOCs
- Successful logins from unexpected IPs using default credentials
- Brute-force attempts against known default accounts

### Remediation
- https://github.com/xryj920/chrome_extensions/blob/main/The%20Inbox%20Foundry%20Limited%20ActiveInbox%207.10.24%20ships%20a%20hardcoded%20Google%20OAuth%20client%20secret%20in%20the%20Chrome%20extension%20bundle
- https://vuldb.com/cve/CVE-2026-82808
- https://vuldb.com/submit/874121

---

## CVE-2026-82815 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82815
**Weakness:** CWE-266, CWE-284

### Situation
A flaw has been found in MegaEase EaseProbe up to 2.3.0. Affected is the function realIP of the file web/server.go of the component Middleware. This manipulation of the argument X-Forwarded-For/X-Real-IP/True-Client-IP causes improper access controls. The attack can be initiated remotely. The exploit has been published and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/BiBi8BoBo/megaease_easeprobe-unvalidated-X-Forwarded-For-header
- https://vuldb.com/cve/CVE-2026-82815
- https://vuldb.com/submit/875371

---

## CVE-2026-82914 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82914
**Weakness:** CWE-74, CWE-89

### Situation
A security flaw has been discovered in kishan0725 Hospital-Management-System 1.0. This vulnerability affects unknown code of the file /search.php. The manipulation of the argument Contact results in sql injection. It is possible to launch the attack remotely. The exploit has been released to the public and may be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- SQL syntax strings in HTTP parameters or logs
- Excessive database error responses (500s)
- Unusual database query volumes or timings

### Remediation
- https://uvxbywu62qm.feishu.cn/wiki/NKztwPKs3i07urk5hARcG6venZ7?from=from_copylink
- https://vuldb.com/cve/CVE-2026-82914
- https://vuldb.com/submit/878520

---

## CVE-2026-82919 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82919
**Weakness:** CWE-287, CWE-306

### Situation
A vulnerability was identified in cu silicon up to 0.1.5. Affected by this vulnerability is the function create_app of the file views.py of the component edit Endpoint. Such manipulation leads to missing authentication. The attack may be performed from remote. The exploit is publicly available and might be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Authentication bypass attempts in access logs
- Logins without corresponding credential validation events
- Sessions created without prior authentication events

### Remediation
- https://vuldb.com/cve/CVE-2026-82919
- https://vuldb.com/submit/879029
- https://vuldb.com/vuln/397299

---

## CVE-2026-82921 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82921
**Weakness:** CWE-284, CWE-434

### Situation
A weakness has been identified in ShopEx ECShop up to 2.5.1. This affects the function check_img_type of the file admin/pack.php. Executing a manipulation of the argument pack_img can lead to unrestricted upload. It is possible to launch the attack remotely. The exploit has been made available to the public and could be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected file types uploaded to the server
- New executable files in upload directories
- Unexpected outbound connections from upload directories

### Remediation
- https://uvxbywu62qm.feishu.cn/wiki/TNENwNItlitygtk2uABcj02lndc?from=from_copylink
- https://vuldb.com/cve/CVE-2026-82921
- https://vuldb.com/submit/879229

---

## CVE-2026-82922 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82922
**Weakness:** CWE-74, CWE-89

### Situation
A security vulnerability has been detected in ShopEx ECShop up to 2.5.1. This vulnerability affects the function flow_update_cart of the file /flow.php?step=update_cart. The manipulation of the argument rec_id leads to sql injection. The attack can be initiated remotely. The exploit has been disclosed publicly and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- SQL syntax strings in HTTP parameters or logs
- Excessive database error responses (500s)
- Unusual database query volumes or timings

### Remediation
- https://uvxbywu62qm.feishu.cn/wiki/NWyrwRgmgi9DxDk5Hy1cARKfnsc?from=from_copylink
- https://vuldb.com/cve/CVE-2026-82922
- https://vuldb.com/submit/879242

---

## CVE-2026-82957 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82957
**Weakness:** CWE-918

### Situation
A vulnerability was found in hyperledger-firefly firefly up to 1.4.0. The impacted element is the function ValidateOptions of the file internal/events/webhooks/webhooks.go of the component Webhook Subscription. Performing a manipulation of the argument url results in server-side request forgery. Remote exploitation of the attack is possible. The exploit has been made public and could be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://vuldb.com/cve/CVE-2026-82957
- https://vuldb.com/submit/879847
- https://vuldb.com/vuln/397306

---

## CVE-2026-84111 | CVSS 7.3 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84111
**Weakness:** CWE-74, CWE-89

### Situation
A flaw has been found in Chanjet CRM up to 20260707. This issue affects some unknown processing of the file jxf_dump_table.php. This manipulation of the argument gblOrgID causes sql injection. Remote exploitation of the attack is possible. The exploit has been published and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- SQL syntax strings in HTTP parameters or logs
- Excessive database error responses (500s)
- Unusual database query volumes or timings

### Remediation
- https://github.com/LittleRedBean/CVE/issues/1
- https://vuldb.com/cve/CVE-2026-84111
- https://vuldb.com/submit/882212

---

## CVE-2026-84190 | CVSS 7.2 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84190
**Weakness:** CWE-77

### Situation
LibreNMS versions before 26.5.0 contain a remote code execution vulnerability in the AboutController where the snmpget configuration parameter is passed to shell_exec() without proper validation. An authenticated administrator can modify the snmpget configuration to point to a malicious executable file and trigger code execution by accessing the /about endpoint.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/librenms/librenms/security/advisories/GHSA-jf24-8g2h-2wg7
- https://www.vulncheck.com/advisories/librenms-before-26.5.0-remote-code-execution-via-aboutcontroller
- https://github.com/librenms/librenms/security/advisories/GHSA-jf24-8g2h-2wg7

---

## CVE-2026-79747 | CVSS 7.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-79747
**Weakness:** CWE-918

### Situation
MCPHub is a unified hub for centrally managing and dynamically orchestrating multiple MCP servers/APIs into separate endpoints with flexible routing strategies. Prior to version 1.0.32, an authenticated non-admin user can register a server pointing at an arbitrary URL and make the hub issue server-side requests to it, with no egress filtering (no block of loopback / RFC1918 / link-local 169.254.0.0/16). Via the OpenAPI proxy path the response body is returned to the caller (full, reflected SSRF); via the SSE/streamable-http transport the request is sent blind. This issue has been patched in version 1.0.32.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/samanhappy/mcphub/releases/tag/v1.0.32
- https://github.com/samanhappy/mcphub/security/advisories/GHSA-9wx9-prgc-gmjr
- https://github.com/samanhappy/mcphub/security/advisories/GHSA-9wx9-prgc-gmjr

---

## CVE-2026-84192 | CVSS 7.1 HIGH

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84192
**Weakness:** CWE-79

### Situation
LibreNMS before 26.3.1 contains a stored cross-site scripting vulnerability in legacy PHP templates that output SNMP-sourced and syslog-sourced data without escaping. An attacker who controls a monitored network device can inject arbitrary JavaScript through SNMP interface descriptions or syslog program fields that executes when authenticated users view affected pages.

### Potential IOCs
- Script tags or encoded JS in user-supplied input
- Unexpected outbound requests from client browsers
- CSP violation reports

### Remediation
- https://github.com/librenms/librenms/security/advisories/GHSA-7w8c-qgxg-m7jx
- https://www.vulncheck.com/advisories/librenms-before-26.3.1-stored-xss-via-snmp-syslog-data
- https://github.com/librenms/librenms/security/advisories/GHSA-7w8c-qgxg-m7jx

---

## CVE-2026-19953 | CVSS 6.5 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-19953
**Weakness:** CWE-1289

### Situation
URI versions before 5.36 for Perl encode non-NFC host names to non-standard punycode labels via missing normalization in nameprep.

nameprep lowercases each host label but performs no Unicode normalization. IDNA requires a label to be normalized to Form C before it is encoded (RFC 5891), so a label that is not already in NFC is encoded to a different A-label than its normalized form. A label built from the precomposed Devanagari sequence U+0958 U+093E encodes to xn--72b5c without normalization but to xn--11b2fg after NFC normalization, and xn--72b5c does not round-trip back to the original label.

Any caller that reads host() from a URI built from untrusted input and uses it for a security decision (an allow or deny list, an SSRF filter, deduplication, a cache key) sees the non-standard label, while a client that fetches the same URL resolves the NFC form, so the check and the fetch can disagree about the host.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/libwww-perl/URI/commit/956619a9e94f86d8d2c529b4e06a3674c54a73e7.patch
- https://github.com/libwww-perl/URI/pull/191
- https://metacpan.org/release/OALDERS/URI-5.36/changes

---

## CVE-2026-74916 | CVSS 6.5 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-74916
**Weakness:** CWE-349

### Situation
The WP Fastest Cache WordPress plugin before 1.5.1 does not include a set of tracking-related query parameters in its page-cache key while still caching pages requested with them, allowing unauthenticated attackers to have a page rendered under their own request context stored under, and served from, the clean URL's cache entry to every subsequent visitor.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://wpscan.com/vulnerability/b6f8be96-13d9-497a-8e57-5a65b519958b/

---

## CVE-2025-15613 | CVSS 6.5 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2025-15613
**Weakness:** CWE-918

### Situation
Kyverno before v1.13.4 is vulnerable to server-side request forgery (SSRF) via its Service Call functionality. An attacker with permission to create Kyverno (Cluster)Policies can specify an external URL in a policy's apiCall/service configuration; although Service Call is documented for in-cluster services, it also resolves external addresses, allowing requests to an attacker-controlled server. Because policy context data (including contents of Kubernetes resources such as secrets) is sent in these requests, an attacker can exfiltrate sensitive cluster data.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/kyverno/kyverno/security/advisories/GHSA-459x-q9hg-4gpq
- https://www.vulncheck.com/advisories/kyverno-before-1.13.4-ssrf-via-service-call

---

## CVE-2026-84204 | CVSS 6.5 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84204
**Weakness:** CWE-862

### Situation
GROWI contains an access control vulnerability in the GET /_api/v3/attachment/:id endpoint that fails to validate page access permissions. Authenticated attackers can retrieve attachment metadata from pages they cannot view by supplying known attachment identifiers.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/growilabs/growi
- https://github.com/growilabs/growi/blob/v8.0.2/apps/app/src/server/routes/apiv3/attachment.js
- https://github.com/growilabs/growi/commit/d298e0b1dbbf568c99db657fa0f7e90f72ddc59b

---

## CVE-2026-84205 | CVSS 6.5 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84205
**Weakness:** CWE-639

### Situation
GROWI contains an access control vulnerability in the GET /_api/v3/revisions/:id endpoint that validates access against a query parameter but returns the revision identified by the path parameter without confirming they reference the same page. Authenticated attackers can pair a page identifier they can access with an arbitrary revision identifier to read revision content from pages they lack permission to view.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/growilabs/growi
- https://github.com/growilabs/growi/blob/v8.0.2/apps/app/src/server/routes/apiv3/revisions.js
- https://github.com/growilabs/growi/commit/d298e0b1dbbf568c99db657fa0f7e90f72ddc59b

---

## CVE-2026-84269 | CVSS 6.5 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84269
**Weakness:** CWE-122

### Situation
A flaw was found in the AFP backend in gvfs. When mounting a share, a malicious AFP server can cause the DSI read path to process a length that exceeds the size requested by the client. The function does not verify the server-provided length against the pre-sized reply buffer, causing the operation to access past the intended boundaries. This issue allows a malicious server to overflow a heap buffer and crash the gvfsd-afp process, resulting in a denial of service.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://access.redhat.com/security/cve/CVE-2026-84269
- https://bugzilla.redhat.com/show_bug.cgi?id=2526784
- https://gitlab.gnome.org/GNOME/gvfs/-/issues/863

---

## CVE-2023-20511 | CVSS 6.4 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2023-20511
**Weakness:** CWE-763

### Situation
Release of an invalid pointer in the AMD kernel mode driver (KMD) could allow a privileged attacker to create a double free condition potentially leading to arbitrary code execution.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-6018.html

---

## CVE-2026-7877 | CVSS 6.4 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-7877
**Weakness:** CWE-79

### Situation
The WP Recipe Maker Premium plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the plugin's 'wprm-call-to-action' shortcode in all versions up to, and including, 10.5.0 due to insufficient input sanitization and output escaping on user supplied attributes. This makes it possible for authenticated attackers, with contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

### Potential IOCs
- Script tags or encoded JS in user-supplied input
- Unexpected outbound requests from client browsers
- CSP violation reports

### Remediation
- https://help.bootstrapped.ventures/wp-recipe-maker/announcements/wp-recipe-maker-changelog/
- https://www.wordfence.com/threat-intel/vulnerabilities/id/4bbcc1a6-25f6-4868-bc73-0dda433a2b94?source=cve

---

## CVE-2026-82816 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82816
**Weakness:** CWE-285, CWE-639

### Situation
A vulnerability has been found in dibo-software diboot 3.8.0. Affected by this vulnerability is an unknown functionality of the file /api/ai-session/ of the component AI Session Endpoint. Such manipulation leads to authorization bypass. The attack can be launched remotely. The exploit has been disclosed to the public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://drive.google.com/file/d/1-q66DxWFxQNmYF-1lzkHOodibWmZlGA0/view?usp=sharing
- https://vuldb.com/cve/CVE-2026-82816
- https://vuldb.com/submit/876017

---

## CVE-2026-82817 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82817
**Weakness:** CWE-266, CWE-284

### Situation
A vulnerability was found in dibo-software diboot 3.8.0. Affected by this issue is some unknown functionality of the file /admin/ of the component Tenant Administrator Management API. Performing a manipulation of the argument tenantId results in improper access controls. The attack may be initiated remotely. The exploit has been made public and could be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://drive.google.com/file/d/1D9XNhOV7wkc4dl2M59hTML0pmVF9irbi/view?usp=sharing
- https://vuldb.com/cve/CVE-2026-82817
- https://vuldb.com/submit/876018

---

## CVE-2026-82818 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82818
**Weakness:** CWE-266, CWE-284

### Situation
A vulnerability was determined in dibo-software diboot 3.8.0. This affects an unknown part of the file /api/iam/tenant/resource of the component Tenant Resource Assignment Handler. Executing a manipulation of the argument tenantId can lead to improper access controls. The attack may be launched remotely. The exploit has been publicly disclosed and may be utilized. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://drive.google.com/file/d/1qFtwq78JN5Af3GlSD2utfQIbOPBaaQ47/view?usp=sharing
- https://vuldb.com/cve/CVE-2026-82818
- https://vuldb.com/submit/876019

---

## CVE-2026-82833 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82833
**Weakness:** CWE-266, CWE-284

### Situation
A vulnerability was identified in Doccano Open Source Annotation Tools for Machine Learning Practitioners and Auto Labeling Pipeline Module to Annotate a Document Automatically up to 1.8.5. Affected by this issue is the function ExampleDetail of the file /v1/projects/1/examples/ of the component Project Example Detail Endpoint. Such manipulation leads to improper access controls. The attack may be launched remotely. The exploit is publicly available and might be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://drive.google.com/file/d/1gqrFfbP7dSSp4Pf-4iEoPtNR7WjSZPML/view?usp=drive_link
- https://vuldb.com/cve/CVE-2026-82833
- https://vuldb.com/submit/876617

---

## CVE-2026-82905 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-82905
**Weakness:** CWE-918

### Situation
A vulnerability was detected in sdcb chats up to 1.12.0. This affects the function McpController of the file src/BE/web/Controllers/Users/Mcps/McpController.cs of the component fetch-tools Endpoint. The manipulation results in server-side request forgery. The attack may be launched remotely. The exploit is now public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://github.com/yaowenxiao721/Poc/blob/main/sdcb-chats/chats-poc-1.md
- https://vuldb.com/cve/CVE-2026-82905
- https://vuldb.com/submit/877764

---

## CVE-2026-83743 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-83743
**Weakness:** CWE-285, CWE-639

### Situation
A weakness has been identified in invoiceninja Invoice Ninja up to 5.13.26. This affects an unknown part of the file /vedor/profile/ of the component Vendor Portal Profile Update. Executing a manipulation of the argument vendor_contact can lead to authorization bypass. The attack may be performed from remote. The exploit has been made available to the public and could be used for attacks. Upgrading to version 5.13.27 is able to mitigate this issue. This patch is called f86fd9697ce7bd0d28adbe2e6c5890780482ea90. The affected component should be upgraded.

### Potential IOCs
- Unexpected outbound network connections from the affected service
- Unusual process creation or privilege escalation events
- New or modified files in application directories
- Spike in error rates or application crashes around the affected component

### Remediation
- https://ashutosh-jena.in/blog/broken-access-control-idor-in-invoice-ninja-vendor-portal-v51326
- https://github.com/invoiceninja/invoiceninja/commit/f86fd9697ce7bd0d28adbe2e6c5890780482ea90
- https://github.com/invoiceninja/invoiceninja/releases/tag/v5.13.27

---

## CVE-2026-84061 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84061
**Weakness:** CWE-74, CWE-89

### Situation
A security flaw has been discovered in zhongyu09 OpenChatBI up to 0.3.0. Affected by this vulnerability is the function _validate_sql_safety of the file openchatbi/text2sql/generate_sql.py. Performing a manipulation results in sql injection. The attack can be initiated remotely. Versions v0.2.0 through v0.2.2 have no SQL safety validation at all, while v0.3.0 introduced a validator and v1.0.0b1/main kept the same incomplete one with an optional stricter mode. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- SQL syntax strings in HTTP parameters or logs
- Excessive database error responses (500s)
- Unusual database query volumes or timings

### Remediation
- https://vuldb.com/cve/CVE-2026-84061
- https://vuldb.com/submit/880544
- https://vuldb.com/vuln/397552

---

## CVE-2026-84109 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84109
**Weakness:** CWE-74, CWE-89

### Situation
A weakness has been identified in Xinhu Rainrock RockOA up to 2.7.6. Affected by this issue is the function getOrder of the file webmain/webmainAction.php. Executing a manipulation of the argument highorder can lead to sql injection. The attack can be launched remotely. The exploit has been made available to the public and could be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- SQL syntax strings in HTTP parameters or logs
- Excessive database error responses (500s)
- Unusual database query volumes or timings

### Remediation
- https://github.com/Bu7terf1y/cve/issues/1
- https://vuldb.com/cve/CVE-2026-84109
- https://vuldb.com/submit/881008

---

## CVE-2026-84114 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84114
**Weakness:** CWE-287

### Situation
A vulnerability has been found in Cleo Harmony up to 5.8.1.10. Impacted is the function LocalUserUtil.getNativeUserByAssertions of the component SAML Authentication. Such manipulation of the argument Email leads to improper authentication. The attack can be executed remotely. The exploit has been disclosed to the public and may be used. Upgrading to version 5.8.1.11 is recommended to address this issue. Upgrading the affected component is recommended.

### Potential IOCs
- Authentication bypass attempts in access logs
- Logins without corresponding credential validation events
- Sessions created without prior authentication events

### Remediation
- https://support.cleo.com/hc/en-us/articles/30258468834583-Cleo-Harmony-5-8-1-Release-Notes#Version58111
- https://vuldb.com/cve/CVE-2026-84114
- https://vuldb.com/submit/882467

---

## CVE-2026-84153 | CVSS 6.3 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84153
**Weakness:** CWE-74, CWE-89

### Situation
A vulnerability was determined in Xinhu Rainrock RockOA up to 2.3.2. The impacted element is the function toaddval of the file /index.php?m=index&a=publicsavevalue&ajaxbool=true. Executing a manipulation of the argument Value can lead to sql injection. The attack may be performed from remote. The exploit has been publicly disclosed and may be utilized. The vendor was contacted early about this disclosure but did not respond in any way.

### Potential IOCs
- SQL syntax strings in HTTP parameters or logs
- Excessive database error responses (500s)
- Unusual database query volumes or timings

### Remediation
- https://github.com/jennfong2002-png/CVE/issues/1
- https://vuldb.com/cve/CVE-2026-84153
- https://vuldb.com/submit/882653

---

## CVE-2026-84191 | CVSS 6.1 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-84191
**Weakness:** CWE-79

### Situation
LibreNMS before 26.5.0 contains stored cross-site scripting vulnerabilities in VRF display pages where mplsVpnVrfDescription, vrf_name, and mplsVpnVrfRouteDistinguisher fields from SNMP polling are rendered without sanitization. Attackers controlling a monitored network device can inject arbitrary JavaScript through SNMP responses that executes in the browser of any user viewing VRF-related pages.

### Potential IOCs
- Script tags or encoded JS in user-supplied input
- Unexpected outbound requests from client browsers
- CSP violation reports

### Remediation
- https://github.com/librenms/librenms/security/advisories/GHSA-g993-wffj-m3gv
- https://www.vulncheck.com/advisories/librenms-before-26.5.0-stored-xss-via-snmp-vrf-fields

---

## CVE-2026-67395 | CVSS 5.9 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-67395
**Weakness:** CWE-22

### Situation
A path traversal vulnerability exists in Sage Employee Self Service’s custom logo functionality due to improper validation of file path parameters. By leveraging directory traversal sequences and their encoded variants, an attacker may bypass directory restrictions and access files outside the application's intended file system scope. Successful exploitation would require knowledge of valid file names and paths.

Depending on the privileges of the affected component, exploitation could result in the disclosure of sensitive information, including configuration files, environment settings, application assets, and log data.

The vulnerability has been remediated through enhanced path validation and secure path resolution controls that prevent access to unauthorised locations.

### Potential IOCs
- Directory traversal sequences (../) in request paths
- Access to files outside expected document root in logs

### Remediation
- https://docs.sage.com/docs/en/customer/hrms/current/open/SageHRMS_PU_Q22026_RN.pdf

---

## CVE-2026-83557 | CVSS 5.6 MEDIUM

**NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-83557
**Weakness:** CWE-502, CWE-915

### Situation
DefaultBaseTypeLimitingValidator is the PolymorphicTypeValidator applied automatically whenever @JsonTypeInfo is used without an explicitly configured custom validator. It denies polymorphic resolution only for a fixed set of "unsafe base types", and its isSafeSubType method returns true unconditionally for every base type outside that set. java.lang.Comparable was absent from the list despite being implemented by a very large fraction of JDK and application classes, comparable in breadth to java.io.Serializable, which is on the list for that reason. An application declaring an @JsonTypeInfo-annotated property or class with Comparable as its base type, and no custom PolymorphicTypeValidator, will accept a type identifier for essentially any class implementing Comparable. This yields an attacker-controlled object instantiation primitive; a demonstrated case constructs a java.io.File for an arbitrary attacker-chosen path, which becomes path-traversal-adjacent if the application subsequently calls path-sensitive methods on the value. No class implementing Comparable has been identified that yields code execution through deserialization alone. Global Default Typing via activateDefaultTyping is not affected, because that method structurally requires an explicit PolymorphicTypeValidator argument. This affects com.fasterxml.jackson.core:jackson-databind from 2.11.0 before 2.18.10, from 2.19.0 before 2.21.6, and from 2.22.0 before 2.22.2, and tools.jackson.core:jackson-databind from 3.0.0 before 3.1.6 and from 3.2.0 before 3.2.2. Users should upgrade to 2.18.10, 2.21.6, 2.22.2, 3.1.6, or 3.2.2.

### Potential IOCs
- Malformed or unexpected serialized objects in requests
- Unexpected object instantiation or class-loading in app logs

### Remediation
- https://github.com/FasterXML/jackson-databind/commit/eb3b7fc0f9c0d27f471550ac3316b17d1987388f
- https://github.com/FasterXML/jackson-databind/issues/6156
- https://github.com/FasterXML/jackson-databind/pull/6155

---

---
*Source: [NVD](https://nvd.nist.gov)*