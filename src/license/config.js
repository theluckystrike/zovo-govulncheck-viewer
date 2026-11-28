'use strict';
// Zovo Pro config for Go govulncheck Report Viewer.
module.exports = {
  "gumroad_pro": "",
  "gumroad_pro_url": "",
  "gumroad_team": "",
  "pro_extensions": 22,
  "card_buy_url": "https://license.zovo.one/buy/zovo-pro",
  "listing": "govulncheck",
  "pro_info": {
    "triesKey": "zovoGovulncheck.proTrial",
    "tools": [
      {
        "id": "auditGovulncheck",
        "title": "Audit govulncheck vulnerability report",
        "line": "Generates a Markdown vulnerability risk audit covering reachable symbol calls, stdlib CVEs, and unpatched Go modules for one report or a folder."
      },
      {
        "id": "diffGovulncheck",
        "title": "Compare two govulncheck reports",
        "line": "Compares two Go govulncheck JSON reports in Markdown to isolate newly reachable vulnerabilities, resolved advisories, and persisting risks."
      },
      {
        "id": "exportGovulncheckInventory",
        "title": "Export govulncheck vulnerability inventory",
        "line": "Writes Markdown and CSV inventories of OSV advisories, CVE aliases, reachability levels, and fixed versions locally."
      }
    ]
  }
};
