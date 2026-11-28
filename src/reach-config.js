'use strict';
module.exports = {
  prefix: 'zovoDotnetTrace',
  triesKey: 'zovoDotnetTrace.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditDotnetTrace', title: 'Audit .NET trace or benchmark', command: 'zovoDotnetTrace.auditDotnetTrace' },
    { id: 'diffDotnetTrace', title: 'Compare two .NET traces', command: 'zovoDotnetTrace.diffDotnetTrace' },
    { id: 'exportDotnetTraceInventory', title: 'Export .NET trace inventory', command: 'zovoDotnetTrace.exportDotnetTraceInventory' },
  ],
};
