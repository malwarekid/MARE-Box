# Contributing

- One tool per pull request is fine. Add it to `$Catalog` and, if it has a GitHub or direct download, to `$GitHubTools` /
  `$DirectTools`; add its shortcut entry in `Get-ToolCatalog` so `-Verify` can find it.
- Use official sources only (vendor site, GitHub release, winget). No re-hosted binaries.
- Keep the script compatible with Windows PowerShell 5.1.
- Run `Invoke-ScriptAnalyzer -Path MARE-Box.ps1 -Settings PSScriptAnalyzerSettings.psd1` and `Invoke-Pester tests` before opening a PR.
- Note in your PR description if you could not test a tool on a clean Windows image.
- Defensive analysis tooling only: no tools whose purpose is to evade detection or build malware.
