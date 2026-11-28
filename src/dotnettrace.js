'use strict';
// Offline parser and auditor for BenchmarkDotNet JSON, dotnet-trace Speedscope, gcdump and dotnet-counters JSON files.

const SECRET_RE = /(Password\s*=\s*[^;\s'"]{4,}|AccountKey\s*=\s*[A-Za-z0-9+/=]{12,}|SharedAccessKey\s*=\s*[A-Za-z0-9+/=]{12,}|sk_live_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{20,})/i;
const LOCAL_PATH_RE = /(?:\/Users\/[A-Za-z0-9._-]+\/|\/home\/[A-Za-z0-9._-]+\/|[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9._-]+\\{1,2})/;

function fmtNs(ns) {
  const v = Number(ns) || 0;
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} s`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)} ms`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(2)} us`;
  return `${v.toFixed(1)} ns`;
}

function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v >= 1048576) return `${(v / 1048576).toFixed(2)} MB`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${Math.round(v)} B`;
}

function makeFindingAdder(findings) {
  return function addFinding(rule, severity, scope, message, targetRow) {
    const f = { rule, severity, scope, message };
    findings.push(f);
    if (targetRow) {
      targetRow.findings.push(f);
      if (severity === 'error') targetRow.errorCount += 1;
      else targetRow.warningCount += 1;
      targetRow.risk = targetRow.errorCount > 0 ? 'error' : (targetRow.warningCount > 0 ? 'warning' : 'ok');
      targetRow.security = targetRow.errorCount > 0
        ? `${targetRow.errorCount} err${targetRow.warningCount ? `, ${targetRow.warningCount} warn` : ''}`
        : (targetRow.warningCount > 0 ? `${targetRow.warningCount} warn` : 'clean');
    }
  };
}

function parseBenchmarkDotNet(json) {
  const benchmarks = Array.isArray(json.Benchmarks) ? json.Benchmarks : [];
  const host = json.HostEnvironmentInfo && typeof json.HostEnvironmentInfo === 'object' ? json.HostEnvironmentInfo : {};
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  const addFinding = makeFindingAdder(findings);
  let rowIndex = 0;

  let totalMeanNs = 0;
  let totalAllocBytes = 0;
  for (const b of benchmarks) {
    totalMeanNs += Number(b.Statistics && b.Statistics.Mean) || 0;
    totalAllocBytes += Number(b.Memory && b.Memory.BytesAllocatedPerOperation) || 0;
  }

  benchmarks.forEach((b, idx) => {
    const stats = b.Statistics || {};
    const mem = b.Memory || {};
    const mean = Number(stats.Mean) || 0;
    const p95 = Number((stats.Percentiles && stats.Percentiles.P95) || stats.Q3 || mean);
    const stdDev = Number(stats.StandardDeviation) || 0;
    const allocBytes = Number(mem.BytesAllocatedPerOperation) || 0;
    const gen0 = Number(mem.Gen0Collections) || 0;
    const gen1 = Number(mem.Gen1Collections) || 0;
    const gen2 = Number(mem.Gen2Collections) || 0;
    const name = String(b.DisplayInfo || b.FullName || b.MethodTitle || b.Method || `Benchmark#${idx + 1}`);
    const scope = String(b.Type || b.Namespace || 'BenchmarkDotNet');
    const share = totalMeanNs > 0 ? `${((mean / totalMeanNs) * 100).toFixed(1)}%` : '0.0%';

    const row = {
      index: rowIndex,
      line: idx + 1,
      name,
      scope,
      kind: 'hotspot',
      badge: 'BENCH',
      value: `${fmtNs(mean)} · ${fmtBytes(allocBytes)}/op`,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: {
        method: name,
        type: scope,
        mean: fmtNs(mean),
        p95: fmtNs(p95),
        stdDev: fmtNs(stdDev),
        allocatedPerOp: fmtBytes(allocBytes),
        gcCounts: `Gen0=${gen0}, Gen1=${gen1}, Gen2=${gen2}`,
        parameters: String(b.Parameters || '(none)'),
      },
      raw: JSON.stringify(b, null, 2).slice(0, 800),
    };

    if (gen2 > 0) {
      addFinding('GEN2_GC_PRESSURE', 'error', name, `Benchmark "${name}" triggered ${gen2} Gen2 GC collection(s), risking LOH/full-GC pauses.`, row);
    }
    if (allocBytes >= 65536) {
      addFinding('HIGH_ALLOCATION_PER_OP', 'warning', name, `Benchmark "${name}" allocates ${fmtBytes(allocBytes)} per operation.`, row);
    }
    if (mean > 0 && stdDev / mean >= 0.35) {
      addFinding('HIGH_LATENCY_VARIANCE', 'warning', name, `Benchmark "${name}" has high jitter (StdDev ${fmtNs(stdDev)} vs Mean ${fmtNs(mean)}).`, row);
    }
    const rawStr = JSON.stringify(b);
    if (SECRET_RE.test(rawStr)) {
      addFinding('SECRET_IN_TRACE_META', 'error', name, `Potential credential or connection string detected in benchmark parameters/metadata for "${name}".`, row);
    }
    if (LOCAL_PATH_RE.test(rawStr)) {
      addFinding('LOCAL_PATH_LEAK', 'warning', name, `Absolute workstation path leaked inside benchmark metadata for "${name}".`, row);
    }

    rows.push(row);
    hotspots.push({
      index: rowIndex,
      name,
      scope,
      selfSize: fmtNs(mean),
      sharePct: share,
      risk: row.risk,
      meanNs: mean,
      allocBytes,
    });
    rowIndex += 1;
  });

  const hostEntries = [
    ['title', String(json.Title || 'BenchmarkDotNet Report'), 'report'],
    ['runtime_version', String(host.RuntimeVersion || host.DotNetCliVersion || 'unknown'), 'clr'],
    ['os_version', String(host.OsVersion || 'unknown'), 'host'],
    ['architecture', String(host.Architecture || 'unknown'), 'host'],
    ['configuration', String(host.Configuration || 'RELEASE'), 'build'],
    ['has_attached_debugger', String(!!host.HasAttachedDebugger), 'build'],
    ['total_alloc_sum', fmtBytes(totalAllocBytes), 'memory'],
  ];

  for (const [key, val, scope] of hostEntries) {
    const row = {
      index: rowIndex,
      line: rowIndex + 1,
      name: key,
      scope,
      kind: 'runtime',
      badge: 'HOST',
      value: val,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { field: key, value: val, category: scope },
      raw: JSON.stringify({ [key]: val }, null, 2),
    };
    if (key === 'configuration' && /debug/i.test(val)) {
      addFinding('DEBUG_BUILD_BENCHMARK', 'error', 'HostEnvironmentInfo', 'BenchmarkDotNet ran against a DEBUG configuration; timings are unoptimized.', row);
    }
    if (key === 'has_attached_debugger' && val === 'true') {
      addFinding('ATTACHED_DEBUGGER', 'warning', 'HostEnvironmentInfo', 'A debugger was attached during the benchmark run.', row);
    }
    if (SECRET_RE.test(val)) {
      addFinding('SECRET_IN_TRACE_META', 'error', key, `Potential secret or connection string found in host metadata field "${key}".`, row);
    }
    if (LOCAL_PATH_RE.test(val)) {
      addFinding('LOCAL_PATH_LEAK', 'warning', key, `Absolute workstation path found in host metadata field "${key}".`, row);
    }
    rows.push(row);
    runtime.push({ index: rowIndex, badge: 'HOST', name: key, scope, value: val });
    rowIndex += 1;
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format: 'BenchmarkDotNet JSON',
      duration: `${benchmarks.length} benchmarks · ${String(host.RuntimeVersion || '.NET')}`,
      benchmarkCount: benchmarks.length,
      totalAllocBytes,
      totalMeanNs,
    },
    totalLines: benchmarks.length + hostEntries.length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseSpeedscope(json) {
  const frames = (json.shared && Array.isArray(json.shared.frames)) ? json.shared.frames : [];
  const profiles = Array.isArray(json.profiles) ? json.profiles : [];
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  const addFinding = makeFindingAdder(findings);
  let rowIndex = 0;

  const selfWeights = new Map();
  let totalWeight = 0;

  for (const prof of profiles) {
    if (prof.type === 'sampled' && Array.isArray(prof.samples) && Array.isArray(prof.weights)) {
      for (let i = 0; i < prof.samples.length; i += 1) {
        const stack = prof.samples[i];
        const w = Number(prof.weights[i]) || 0;
        totalWeight += w;
        if (Array.isArray(stack) && stack.length) {
          const leaf = stack[stack.length - 1];
          selfWeights.set(leaf, (selfWeights.get(leaf) || 0) + w);
        }
      }
    } else if (prof.type === 'evented' && Array.isArray(prof.events)) {
      const openStack = [];
      for (const ev of prof.events) {
        if (ev.type === 'O') {
          openStack.push({ frame: ev.frame, at: Number(ev.at) || 0, child: 0 });
        } else if (ev.type === 'C' && openStack.length) {
          const top = openStack.pop();
          const dur = Math.max(0, (Number(ev.at) || 0) - top.at);
          const self = Math.max(0, dur - top.child);
          selfWeights.set(top.frame, (selfWeights.get(top.frame) || 0) + self);
          totalWeight += self;
          if (openStack.length) openStack[openStack.length - 1].child += dur;
        }
      }
    }
  }

  const ranked = frames.map((f, idx) => ({
    idx,
    name: String((f && f.name) || `frame#${idx}`),
    file: String((f && f.file) || ''),
    weight: selfWeights.get(idx) || 0,
  })).sort((a, b) => b.weight - a.weight);

  for (const item of ranked) {
    const shareNum = totalWeight > 0 ? (item.weight / totalWeight) * 100 : 0;
    const shareStr = `${shareNum.toFixed(1)}%`;
    const isNative = /ntdll|kernel32|coreclr|pinvoke|\[native\]/i.test(item.name);
    const scope = item.file || (isNative ? 'native/clr' : 'managed');
    const row = {
      index: rowIndex,
      line: item.idx + 1,
      name: item.name,
      scope,
      kind: 'hotspot',
      badge: isNative ? 'NATIVE' : 'FRAME',
      value: `${item.weight.toFixed(1)} (${shareStr})`,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: {
        frameIndex: item.idx,
        symbol: item.name,
        file: item.file || '(none)',
        selfWeight: item.weight,
        sharePct: shareStr,
      },
      raw: JSON.stringify(frames[item.idx] || item, null, 2),
    };
    if (shareNum >= 35) {
      addFinding('HOT_DOTNET_FRAME', 'error', item.name, `Frame "${item.name}" accounts for ${shareStr} of sampled self time.`, row);
    }
    if (LOCAL_PATH_RE.test(item.file) || LOCAL_PATH_RE.test(item.name)) {
      addFinding('LOCAL_PATH_LEAK', 'warning', item.name, `Absolute workstation path leaked in speedscope frame "${item.name}".`, row);
    }
    if (SECRET_RE.test(item.name) || SECRET_RE.test(item.file)) {
      addFinding('SECRET_IN_TRACE_META', 'error', item.name, `Potential secret detected in frame metadata "${item.name}".`, row);
    }
    rows.push(row);
    hotspots.push({
      index: rowIndex,
      name: item.name,
      scope,
      selfSize: `${item.weight.toFixed(1)}`,
      sharePct: shareStr,
      risk: row.risk,
      meanNs: item.weight,
      allocBytes: 0,
    });
    rowIndex += 1;
  }

  const metaEntries = [
    ['exporter', String(json.exporter || 'dotnet-trace'), 'trace'],
    ['trace_name', String(json.name || 'speedscope'), 'trace'],
    ['profile_count', String(profiles.length), 'profiles'],
    ['frame_count', String(frames.length), 'frames'],
    ['total_weight', String(totalWeight.toFixed(1)), 'samples'],
  ];

  for (const [key, val, scope] of metaEntries) {
    const row = {
      index: rowIndex,
      line: rowIndex + 1,
      name: key,
      scope,
      kind: 'runtime',
      badge: 'TRACE',
      value: val,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { field: key, value: val, category: scope },
      raw: JSON.stringify({ [key]: val }, null, 2),
    };
    rows.push(row);
    runtime.push({ index: rowIndex, badge: 'TRACE', name: key, scope, value: val });
    rowIndex += 1;
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format: 'dotnet-trace Speedscope',
      duration: `${profiles.length} profile(s) · ${frames.length} frames`,
      benchmarkCount: frames.length,
      totalAllocBytes: 0,
      totalMeanNs: totalWeight,
    },
    totalLines: frames.length + metaEntries.length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseGenericDotnetCountersOrGc(json, fileName) {
  const events = Array.isArray(json.events) ? json.events : (Array.isArray(json.types) ? json.types : (Array.isArray(json.counters) ? json.counters : []));
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  const addFinding = makeFindingAdder(findings);
  let rowIndex = 0;

  events.forEach((ev, idx) => {
    const name = String(ev.name || ev.type || ev.counter || `entry#${idx + 1}`);
    const scope = String(ev.provider || ev.namespace || 'runtime');
    const valNum = Number(ev.sizeBytes || ev.value || ev.count || 0);
    const valStr = ev.sizeBytes != null ? fmtBytes(valNum) : String(valNum);
    const row = {
      index: rowIndex,
      line: idx + 1,
      name,
      scope,
      kind: 'hotspot',
      badge: 'CLR',
      value: valStr,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { name, scope, value: valStr },
      raw: JSON.stringify(ev, null, 2),
    };
    if (ev.sizeBytes && Number(ev.sizeBytes) >= 10 * 1048576) {
      addFinding('LARGE_GC_TYPE', 'warning', name, `GC type "${name}" retains ${fmtBytes(ev.sizeBytes)}.`, row);
    }
    rows.push(row);
    hotspots.push({ index: rowIndex, name, scope, selfSize: valStr, sharePct: '-', risk: row.risk, meanNs: valNum, allocBytes: Number(ev.sizeBytes) || 0 });
    rowIndex += 1;
  });

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format: /\.gcdump\.json$/i.test(fileName) ? '.NET GC Dump JSON' : '.NET Counters JSON',
      duration: `${events.length} entries`,
      benchmarkCount: events.length,
      totalAllocBytes: 0,
      totalMeanNs: 0,
    },
    totalLines: events.length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseDotnetTrace(input, fileName = 'report.bdn.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
  }
  if (!json || typeof json !== 'object') {
    throw new Error(`Expected a JSON object in ${fileName}.`);
  }
  if (Array.isArray(json.Benchmarks)) {
    return parseBenchmarkDotNet(json, fileName);
  }
  if (json.shared && Array.isArray(json.profiles)) {
    return parseSpeedscope(json, fileName);
  }
  if (Array.isArray(json.events) || Array.isArray(json.types) || Array.isArray(json.counters)) {
    return parseGenericDotnetCountersOrGc(json, fileName);
  }
  throw new Error(`${fileName} does not match BenchmarkDotNet, Speedscope, gcdump or dotnet-counters JSON.`);
}

function buildAuditMarkdown(entries) {
  const lines = ['# .NET Trace & Benchmark Audit', ''];
  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`);
    lines.push(`- Format: ${parsed.meta.format}`);
    lines.push(`- Summary: ${parsed.meta.duration}`);
    lines.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`);
    lines.push('');
    if (parsed.findings.length) {
      lines.push('| Severity | Rule | Scope | Message |');
      lines.push('| --- | --- | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    } else {
      lines.push('No issues flagged.');
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const leftMap = new Map(left.hotspots.map((h) => [h.name, h]));
  const rightMap = new Map(right.hotspots.map((h) => [h.name, h]));
  const added = [...rightMap.keys()].filter((k) => !leftMap.has(k));
  const removed = [...leftMap.keys()].filter((k) => !rightMap.has(k));
  const lines = [
    '# .NET Trace & Benchmark Diff',
    '',
    `- Baseline: **${leftName}** (${left.meta.format}, ${left.meta.benchmarkCount} items)`,
    `- Target: **${rightName}** (${right.meta.format}, ${right.meta.benchmarkCount} items)`,
    `- Findings delta: errors ${left.stats.findingErrors} -> ${right.stats.findingErrors}, warnings ${left.stats.findingWarnings} -> ${right.stats.findingWarnings}`,
    '',
    `## Added Benchmarks / Frames (${added.length})`,
    ...(added.length ? added.map((a) => `- \`${a}\``) : ['- None']),
    '',
    `## Removed Benchmarks / Frames (${removed.length})`,
    ...(removed.length ? removed.map((r) => `- \`${r}\``) : ['- None']),
    '',
  ];
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# .NET Trace Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Summary: ${parsed.meta.duration}`,
    `- Rows: ${parsed.stats.rowCount}`,
    '',
    '| # | Badge | Name | Scope | Value | Status |',
    '| --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.badge} | \`${r.name}\` | ${r.scope} | ${r.value} | ${r.security} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = 'index,line,name,scope,kind,badge,value,risk,security';
  const rows = parsed.rows.map((r) => [
    r.index, r.line, r.name, r.scope, r.kind, r.badge, r.value, r.risk, r.security,
  ].map(csvCell).join(','));
  return [header, ...rows].join('\n') + '\n';
}

module.exports = {
  parseDotnetTrace,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
