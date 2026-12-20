# CVE Submission Report — __TBD_PRODUCT__ __TBD_VERSION__ __TBD_SHORT_TITLE__

**Report ID:** __TBD_REPORT_ID__
**Evidence manifest:** hunt/evidence/__TBD_REPORT_ID__/manifest.json
**Verification status:** CONFIRMED
**Submission language:** English (CVE JSON 5.x CNA fields in the JSON block below)

> 本 Markdown = 人读报告 + 可直接用于 CVE 提交（MITRE CVE JSON 5.x / CNA-LR
> 门户）的 CNA 字段。提交前必须通过
> `bash "$KIT/scripts/hunt-check.sh" --root . <本文件>`，并且证据目录需先通过
> `hunt_evidence.py seal --report-id <ID> hunt/evidence/<ID>` 生成 manifest.json
> （校验哈希、未封存事件和未脱敏秘密）。若还没有分配 CVE ID，`Report ID` 使用
> `VULN-<slug>` 命名锚点，并在 `x_additionalInformation` 中说明它不是已分配的 CVE ID。
> portal 字段 `x_Read_Landing` / `x_Other_CNA` / `x_Request_Type` 默认按 CNA-LR
> 场景填写；提交前按实际请求类型调整。

<!-- CVE_SUBMISSION_JSON:BEGIN -->
```json
{
  "title": "__TBD_TITLE__",
  "descriptions": [
    {
      "lang": "en",
      "value": "__TBD_DESCRIPTION__"
    }
  ],
  "affected": [
    {
      "vendor": "__TBD_VENDOR__",
      "product": "__TBD_PRODUCT__",
      "platforms": ["__TBD_PLATFORM__"],
      "versions": [
        {
          "version": "__TBD_VERSION__",
          "status": "affected"
        }
      ],
      "defaultStatus": "unknown"
    }
  ],
  "problemTypes": [
    {
      "descriptions": [
        {
          "lang": "en",
          "cweId": "__TBD_CWE_ID__",
          "description": "__TBD_CWE_ID__ __TBD_CWE_NAME__",
          "type": "CWE"
        }
      ]
    }
  ],
  "metrics": [
    {
      "format": "CVSS",
      "scenarios": [
        {
          "lang": "en",
          "value": "GENERAL"
        }
      ],
      "cvssV3_1": {
        "version": "3.1",
        "vectorString": "__TBD_VECTOR__",
        "baseScore": 0.0,
        "baseSeverity": "__TBD_SEVERITY__",
        "attackVector": "__TBD_AV__",
        "attackComplexity": "__TBD_AC__",
        "privilegesRequired": "__TBD_PR__",
        "userInteraction": "__TBD_UI__",
        "scope": "__TBD_SCOPE__",
        "confidentialityImpact": "__TBD_C__",
        "integrityImpact": "__TBD_I__",
        "availabilityImpact": "__TBD_A__"
      }
    }
  ],
  "references": [
    {
      "url": "__TBD_PUBLIC_REPORT_URL__",
      "name": "__TBD_REPORT_FILENAME__",
      "tags": ["technical-description", "exploit"]
    }
  ],
  "credits": [
    {
      "lang": "en",
      "value": "__TBD_FINDER_HANDLE__",
      "type": "finder"
    }
  ],
  "timeline": [
    {
      "time": "__TBD_DISCOVERY_TIME__",
      "lang": "en",
      "value": "Vulnerability discovered and reproduced in lab"
    }
  ],
  "source": {
    "discovery": "EXTERNAL"
  },
  "x_Read_Landing": {
    "x_Acknowledge": "YES"
  },
  "x_Other_CNA": {
    "x_CNA_Contact": "IN-CNA-LR-SCOPE"
  },
  "x_Request_Type": {
    "x_Publication_Request": "YES"
  },
  "x_additionalInformation": "__TBD_ADDITIONAL_INFORMATION__"
}
```
<!-- CVE_SUBMISSION_JSON:END -->

## Technical Details

__TBD_TECHNICAL_DETAILS__

## Verification Evidence

__TBD_VERIFICATION_EVIDENCE__

## Impact

__TBD_IMPACT__

## Remediation and Mitigation

__TBD_REMEDIATION__

## Disclosure, Scope, and Limitations

__TBD_DISCLOSURE__

## Attack Surface Trace

__TBD_ATTACK_SURFACE_TRACE__
