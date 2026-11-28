# Changelog

## 0.1.0

- Offline custom editor for BenchmarkDotNet (`*-report-full.json`, `*.bdn.json`), `dotnet-trace` (`*.speedscope.json`), `*.gcdump.json`, `*.nettrace.json` and `*.dotnet-counters.json` files.
- Parses mean/P95/P99 latency, Gen0/Gen1/Gen2 GC counts, allocated bytes, speedscope sampled/evented hot frames and host runtime metadata.
- Flags Gen2 GC pressure, high allocation bloat, Debug-mode benchmark runs, local workstation path leaks and embedded secrets or SQL connection strings.
- Pro tools (1 free try each): Markdown audit, two-file diff, and local Markdown/CSV inventory export.
