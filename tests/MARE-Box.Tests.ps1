BeforeAll {
    $script:Path = Join-Path $PSScriptRoot '..\MARE-Box.ps1'
    $script:Errors = $null; $script:Tokens = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$script:Tokens, [ref]$script:Errors)

    # Evaluate the catalog tables without running the installer
    function Get-AssignedValue([string]$Name) {
        $a = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $n.Left.Extent.Text -eq "`$$Name" }, $true) | Select-Object -First 1
        & ([scriptblock]::Create($a.Right.Extent.Text))
    }
    $script:Catalog = @(Get-AssignedValue 'Catalog')
    $script:GitHub = @(Get-AssignedValue 'GitHubTools')
    $script:Direct = @(Get-AssignedValue 'DirectTools')
    $script:ProfileKeys = Get-AssignedValue 'ProfileKeys'
}

Describe 'MARE-Box.ps1' {
    It 'parses without errors' { $script:Errors | Should -BeNullOrEmpty }
    It 'declares the v8 parameters' {
        $names = $script:Ast.ParamBlock.Parameters.Name.VariablePath.UserPath
        $names | Should -Contain 'LabProfile'
        $names | Should -Contain 'Packages'
        $names | Should -Contain 'Verify'
        $names | Should -Contain 'Resume'
        $names | Should -Contain 'AllowPhysical'
        $names | Should -Contain 'DefenderExclusions'
    }
    It 'declares the v8.3 parameters' {
        $names = $script:Ast.ParamBlock.Parameters.Name.VariablePath.UserPath
        $names | Should -Contain 'SkipBanner'
    }
    It 'declares the wallpaper style parameter with the eight styles, Assembly (disassembly) as default' {
        $p = $script:Ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'WallpaperStyle' }
        $p | Should -Not -BeNullOrEmpty
        $validate = $p.Attributes | Where-Object { $_.TypeName.Name -like 'ValidateSet*' }
        # ValidateSetAttributeAst exposes ValidValues (not PositionalArguments)
        $values = $(if ($validate.ValidValues) { $validate.ValidValues } else { $validate.PositionalArguments.Value })
        foreach ($s in 'HexWall', 'Terminal', 'Minimal', 'Matrix', 'Circuit', 'Glitch', 'Hive', 'Assembly') {
            $values | Should -Contain $s
        }
        foreach ($gone in 'Centered', 'Dump') {
            $values | Should -Not -Contain $gone        # removed in 8.3.6
        }
        $p.DefaultValue.Extent.Text | Should -Be "'Assembly'"   # default style since 8.4.0
    }
    It 'draws every wallpaper style and saves the style in configs' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match ([regex]::Escape('switch ($Style)'))    # the style dispatcher exists
        foreach ($s in 'HexWall', 'Terminal', 'Minimal', 'Matrix', 'Circuit', 'Glitch', 'Hive', 'Assembly') {
            $text | Should -Match ([regex]::Escape("'$s'"))           # and every branch
        }
        $text | Should -Not -Match ([regex]::Escape("'Centered'"))    # removed in 8.3.6
        $text | Should -Not -Match ([regex]::Escape("'Dump'"))       # removed in 8.3.6
        $text | Should -Match 'WallpaperStyle = \$wStyleKeys\[\$wStyle\.SelectedIndex\]'  # Save config round-trip
        $text | Should -Match 'New-WallpaperPreviewImage \$wStyleKeys'                    # GUI live preview
    }
    It 'draws the split-tone wordmark (upper half red, lower half white) in every style' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match ([regex]::Escape('$drawSplitWordmark'))   # the shared helper exists
        # six styles call the shared helper; HexWall has its own path code and Assembly uses $drawBrand
        ([regex]::Matches($text, [regex]::Escape('$drawSplitWordmark.Invoke('))).Count | Should -Be 6
        $text | Should -Match ([regex]::Escape('FillPath($redBrush, $mPath)'))   # HexWall split fill
        $text | Should -Match ([regex]::Escape('FillPath($whiteBrush, $bPath)'))
    }
    It 'has the FLARE-VM style banner and pre-flight functions' {
        $text = Get-Content $script:Path -Raw
        foreach ($f in 'function Show-MareBanner', 'function Invoke-PreFlightChecks', 'function Write-HexLine',
                      'function Write-MareWordmark', 'function Get-MareBannerLines') {
            $text | Should -Match ([regex]::Escape($f))
        }
    }
    It 'prints the pre-flight checks before anything is installed' {
        $text = Get-Content $script:Path -Raw
        $pre = $text.IndexOf('$warnings = Invoke-PreFlightChecks')
        $pre | Should -BeGreaterThan $text.IndexOf('Request-AdminElevation }')
        $pre | Should -BeLessThan $text.IndexOf("Invoke-Phase 'winget packages'")
    }
    It 'pins the de4dot asset to the verified release file name' {
        $t = $script:GitHub | Where-Object Name -eq 'de4dot'
        $t.Asset | Should -Be 'de4dot-cex.zip'
    }
    It 'pins the 8.3.5 tool assets to their verified release file names' {
        $gocheck = $script:GitHub | Where-Object Name -eq 'gocheck'
        $gocheck.Asset | Should -Be 'gocheck64.exe'
        $khaser = $script:GitHub | Where-Object Name -eq 'al-khaser'
        $khaser.Asset | Should -Be 'al-khaser_x64.7z'
        $memprocfs = $script:GitHub | Where-Object Name -eq 'memprocfs'
        $memprocfs.Asset | Should -Be 'MemProcFS_files_and_binaries_*-win_x64-*.zip'
    }
    It 'writes a banner into the MARE Prompt shortcuts' {
        (Get-Content $script:Path -Raw) | Should -Match 'mare-banner\.cmd'
    }
    It 'checks for a VM before it does anything else' {
        $text = Get-Content $script:Path -Raw
        $main = $text.IndexOf("Write-Log 'MARE-Box'")
        $vm = $text.IndexOf('$vmEvidence = @(Get-VmEvidence)', $main)
        $vm | Should -BeGreaterThan 0
        $vm | Should -BeLessThan $text.IndexOf('Import-ExtraPackages $Packages', $main)
        $vm | Should -BeLessThan $text.IndexOf('Request-AdminElevation }', $main)
    }
    It 'never turns Microsoft Defender off or touches its policies' {
        $text = Get-Content $script:Path -Raw
        foreach ($k in 'Set-MpPreference', 'DisableAntiSpyware', 'DisableRealtimeMonitoring', 'Disable-Defender', 'KeepDefender', 'RestoreDefender') {
            $text | Should -Not -Match $k
        }
        $text | Should -Match 'Add-MpPreference -ExclusionPath'   # the one allowed, additive Defender call
    }
    It 'has unique catalog keys' {
        ($script:Catalog.K | Group-Object | Where-Object Count -gt 1) | Should -BeNullOrEmpty
    }
    It 'gives every catalog entry a source, category and name' {
        foreach ($c in $script:Catalog) {
            $c.Src | Should -BeIn 'winget', 'github', 'direct', 'pip', 'psmodule', 'post'
            $c.Cat | Should -Not -BeNullOrEmpty
            $c.N | Should -Not -BeNullOrEmpty
        }
    }
    It 'has a download definition for every github and direct entry' {
        foreach ($c in $script:Catalog | Where-Object Src -eq 'github') { $script:GitHub.Name | Should -Contain $c.K }
        foreach ($c in $script:Catalog | Where-Object Src -eq 'direct') { $script:Direct.Name | Should -Contain $c.K }
    }
    It 'only uses https download URLs' {
        foreach ($d in $script:Direct) { foreach ($u in $d.Urls) { $u | Should -Match '^https://' } }
    }
    It 'resolves required packages' {
        foreach ($c in $script:Catalog | Where-Object { $_.Req }) {
            foreach ($r in $c.Req) { $script:Catalog.K | Should -Contain $r }
        }
    }
    It 'only lists existing packages in profiles' {
        foreach ($p in $script:ProfileKeys.Keys) {
            foreach ($k in $script:ProfileKeys[$p]) { $script:Catalog.K | Should -Contain $k }
        }
    }
    It 'never applies an arithmetic operator to an array (op_Addition crash class)' {
        # In argument/array context the comma binds tighter than + - * / %, so
        # Point(18 + 78, 10) evaluates 18 + @(78, 10) and crashes at runtime.
        $binOp = [System.Management.Automation.Language.BinaryExpressionAst]
        $arrLit = [System.Management.Automation.Language.ArrayLiteralAst]
        $arith = 'Plus', 'Minus', 'Multiply', 'Divide', 'Rem', 'Mod'
        $bugs = $script:Ast.FindAll({
            param($n)
            ($n -is $binOp) -and ($arith -contains $n.Operator) -and (
                ($n.Left -is $arrLit) -or ($n.Right -is $arrLit)
            )
        }, $true)
        $bugs | Should -BeNullOrEmpty
    }
    It 'never splits a [type] cast from its operand in a command argument (Pen width crash class)' {
        # New-Object Drawing.Pen (...), [float](40 * $k) parses as two arguments, '[float]' and 40,
        # and fails with "A positional parameter cannot be found that accepts argument '40'".
        $cmds = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
        $bad = foreach ($c in $cmds) {
            foreach ($el in @($c.CommandElements | Select-Object -Skip 1)) {
                $last = if ($el -is [System.Management.Automation.Language.ArrayLiteralAst]) { $el.Elements[-1] } else { $el }
                if ($last -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $last.Value -match '^\[[\w\.\[\]]+\]$') {
                    "line $($el.Extent.StartLineNumber): $($c.Extent.Text.Split("`n")[0].Trim())"
                }
            }
        }
        $bad | Should -BeNullOrEmpty
    }
    It 'turns console QuickEdit off so a click cannot freeze the run' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'function Disable-ConsoleQuickEdit'
        $text | Should -Match 'try \{\s*Disable-ConsoleQuickEdit'      # first thing the main block does
        $text | Should -Match 'SetConsoleMode'
    }
    It 'draws every wallpaper from a fixed seed so the preview is stable and matches the result' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'New-Object System\.Random 20260101'
        $text | Should -Not -Match '\$rng = New-Object System\.Random\s*$'
    }
    It 'writes the wallpaper to a new file name on every run and clears the cached copy' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'mare-box-\$stamp\.png'
        $text | Should -Match 'TranscodedWallpaper'
    }
    It 're-applies the taskbar layout on every run (layout copies and stored pins reset)' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'LayoutModification\.xml'
        $text | Should -Match 'Explorer\\Taskband'
    }
    It 'fills wordmark glyph paths with the Winding rule (variable-font overlaps otherwise leave holes)' {
        $text = Get-Content $script:Path -Raw
        ([regex]::Matches($text, 'FillMode = \[Drawing\.Drawing2D\.FillMode\]::Winding')).Count | Should -BeGreaterOrEqual 4
    }
    It 'draws at the screen aspect ratio and keeps the host block above the taskbar' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'WorkingArea'
        $text | Should -Match '\$infoY = '
        $text | Should -Not -Match 'drawHostInfo \(\[float\]\(48 \* \$k\)\)'
    }
    It 'centres the Assembly brand block by its ink bounds' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match '\$drawBrand = \{'
        $text | Should -Match '& \$drawBrand '
    }
    It 'offers to sign out at the end so the taskbar layout is applied' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match '\[switch\]\$SignOut'
        $text | Should -Match 'SignOutNeeded'
        $text | Should -Match 'shutdown\.exe'
    }
    It 'measures the real screen size, not the DPI-virtualised one' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'function Get-PhysicalScreenSize'
        $text | Should -Match 'GetDeviceCaps'
        $text | Should -Match '\$phys = Get-PhysicalScreenSize'
    }
    It 'redraws the wallpaper at sign-in when the screen size changed (-WallpaperOnly + scheduled task)' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match '\[switch\]\$WallpaperOnly'
        $text | Should -Match 'function Invoke-WallpaperRefresh'
        $text | Should -Match 'function Register-WallpaperRefresh'
        $text | Should -Match 'MARE-Box Wallpaper'
        $text | Should -Match 'CurrentUserOnly'
    }
    It 'does not pin shortcuts that point at batch files, and validates every pin' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'function Get-PinProblem'
        $text | Should -Match "'\.bat', '\.cmd'"
    }
    It 'draws the host block bottom-left above the taskbar in every style' {
        $text = Get-Content $script:Path -Raw
        ([regex]::Matches($text, [regex]::Escape('& $drawHostInfo $infoX $infoY'))).Count | Should -BeGreaterOrEqual 8
    }
    It 'reads the real screen size with the right GetDeviceCaps indexes (118 = width, 117 = height)' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match '\$pw = \[MareBox\.ScreenCaps\]::GetDeviceCaps\(\$dc, 118\); \$ph = \[MareBox\.ScreenCaps\]::GetDeviceCaps\(\$dc, 117\)'
    }
    It 'gives 7-Zip the published password for the encrypted al-khaser archive' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match "Name = 'al-khaser'.*Password = '"
        $text | Should -Match '"-p\$Password"'
    }
    It 'reads the curl exit code (process handle) so downloads are not fetched twice' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match '\[void\]\$proc\.Handle'
    }
    It 'offers Brave next to Firefox and can pin it' {
        $script:Catalog.K | Should -Contain 'Brave.Brave'
        $text = Get-Content $script:Path -Raw
        $text | Should -Match "N = 'Brave'; Exe = 'brave\.exe'"
        $text | Should -Match "'Firefox', 'Brave', 'MARE Prompt'"
    }
    It 'pins html tools (CyberChef) through cmd.exe with a generated icon' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match 'function New-ToolIcon'
        $text | Should -Match "'\.html', '\.htm'"
    }
    It 'does not call ConvertTo-SecureString on an empty password box (Install button crash)' {
        $text = Get-Content $script:Path -Raw
        $text | Should -Match '\$state\.AutoLogon -and \$tPass\.Text\) \{ \$result\.Password = ConvertTo-SecureString'
        $text | Should -Match 'Could not start the install'
    }
}
