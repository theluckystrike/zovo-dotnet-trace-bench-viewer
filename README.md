# .NET Trace & Bench Viewer for VS Code

Inspect BenchmarkDotNet JSON reports (`*-report-full.json`, `*.bdn.json`), `dotnet-trace` Speedscope exports (`*.speedscope.json`), `*.gcdump.json` and `*.dotnet-counters.json` captures locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

.NET performance tools emit deeply nested JSON containing nanosecond timing distributions, Gen0/Gen1/Gen2 GC counts, call-frame tables and host runtime metadata. This extension parses them statically in plain JavaScript without launching Visual Studio Diagnostics or uploading production traces to a web viewer.

![.NET Trace & Bench Viewer showing benchmark latency, GC allocations, runtime metadata and findings](https://github.com/theluckystrike/zovo-dotnet-trace-bench-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- BenchmarkDotNet full JSON exports (`*-report-full.json`, `*.bdn.json`).
- `dotnet-trace convert --format speedscope` profiles (`*.speedscope.json`).
- Exported GC heap summaries and runtime counters (`*.gcdump.json`, `*.nettrace.json`, `*.dotnet-counters.json`).

## The free part

- Summary bar shows capture dialect, runtime version, benchmark or frame count, GC allocation totals and findings.
- Main table lists every benchmark method, hot call frame, GC type or counter with timing, allocations and risk status.
- Hot Methods & Benchmarks view isolates slow operations, high P95/P99 tail variance and heavy per-op byte allocations.
- Runtime & Host Meta view shows CLR version, OS, CPU architecture, GC mode and active event counters.
- Findings view flags Gen2 GC collections during benchmarks, excessive per-operation allocations, high latency jitter, Debug-mode runs, leaked local paths and connection strings or secrets in trace metadata.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown performance and security audit for one trace or benchmark file or a folder, compare two BenchmarkDotNet or speedscope captures in Markdown to spot latency or allocation regressions, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw BenchmarkDotNet JSON and `dotnet-trace` speedscope files pack thousands of raw measurements, numeric frame indices and environment strings into single-line JSON. Opening them in a local table viewer highlights allocation regressions, Gen2 pauses and accidental connection-string leaks immediately without sending trace captures outside your machine.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-dotnet-trace-bench-viewer/](https://vscode.zovo.one/extensions/zovo-dotnet-trace-bench-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [.NET Csproj & Config Viewer](https://open-vsx.org/extension/zovo/zovo-dotnet-csproj-config-viewer)
- [NuGet Package Manager](https://open-vsx.org/extension/zovo/zovo-nuget-package-manager)
- [Chrome Trace & Perf Viewer](https://open-vsx.org/extension/zovo/zovo-chrome-trace-viewer)
