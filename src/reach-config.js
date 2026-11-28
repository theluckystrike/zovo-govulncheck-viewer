'use strict';
module.exports = {
  prefix: 'zovoGovulncheck',
  triesKey: 'zovoGovulncheck.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditGovulncheck', title: 'Audit govulncheck vulnerability report', command: 'zovoGovulncheck.auditGovulncheck' },
    { id: 'diffGovulncheck', title: 'Compare two govulncheck reports', command: 'zovoGovulncheck.diffGovulncheck' },
    { id: 'exportGovulncheckInventory', title: 'Export govulncheck vulnerability inventory', command: 'zovoGovulncheck.exportGovulncheckInventory' },
  ],
};
