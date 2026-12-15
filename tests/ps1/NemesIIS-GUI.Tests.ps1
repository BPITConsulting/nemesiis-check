#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Static checks of NemesIIS-GUI.ps1 and unit tests of its result parsing. The window itself is not opened, so this runs anywhere.

BeforeDiscovery {
    $script:HasPssa = [bool](Get-Module -ListAvailable PSScriptAnalyzer)
}

BeforeAll {
    $script:Path = (Resolve-Path (Join-Path $PSScriptRoot '../../NemesIIS-GUI.ps1')).Path
    $script:Text = [IO.File]::ReadAllText($Path)
    $pe = $null
    $script:Ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$pe)
    $script:ParseErrors = $pe
    $script:CheckVerdicts = 'PATCHED', 'NOT_AFFECTED_PLATFORM', 'VULNERABLE_UNPATCHED', 'NO_FIX_AVAILABLE_REVIEW', 'UNKNOWN', 'PATCHED_PENDING_RESTART'
    $script:GuiVerdicts = $CheckVerdicts + 'UNREACHABLE', 'ERROR', 'RUNNING'

    [xml]$script:Xaml = [regex]::Match($Text, "(?s)\[xml\]\`$xaml = @'\r?\n(.*?)\r?\n'@").Groups[1].Value
    $script:XamlNames = @($Xaml.SelectNodes('//*[@*[local-name()="Name"]]') | ForEach-Object {
        ($_.Attributes | Where-Object LocalName -eq 'Name' | Select-Object -First 1).Value })

    # Load the result types and the pure helper functions from the script without opening the window.
    if (-not ('NemesIIS.Row' -as [type])) {
        $addType = $Ast.Find({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-Type' -and $n.Extent.Text -match 'TypeDefinition' }, $true)
        Invoke-Expression $addType.Extent.Text
    }
    foreach ($f in 'Format-Bool', 'Format-Value', 'ConvertTo-Row') {
        $fd = $Ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $f }, $true)
        Invoke-Expression $fd.Extent.Text
    }
    $adviceAst = $Ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:Advice' }, $true)
    $script:Advice = Invoke-Expression $adviceAst.Right.Extent.Text

    function New-Result([string]$Json, [string]$ErrorText, [string]$Kind, $Exit = 1) {
        [pscustomobject]@{ Target = 'web01'; IsLocal = $false; Json = $Json; ExitCode = $Exit; Error = $ErrorText; ErrorKind = $Kind; Seconds = 2.5 }
    }
    $script:SampleJson = @'
{
  "TimestampUtc": "2026-12-15T09:12:44.1234567Z", "Host": "WEB01", "OS": "Microsoft Windows Server 2022 Standard build 20348.4529",
  "PSVersion": "5.1.20348.4294", "Elevated": true, "IISVersion": "10.0", "W3SVC": "Running",
  "AspNetComponents": "ASPNET45,NetFxExtensibility45", "AspNetHandlers": 25, "AspNetInUse": true,
  "LoadedSystemWeb": [ { "Pid": 4242, "Path": "C:\\Windows\\assembly\\NativeImages_v4.0.30319_64\\System.Web\\0\\System.Web.ni.dll", "Version": "4.8.4810.0" } ],
  "SystemWeb": [ { "Path": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll", "Version": "4.8.4810.0", "FixedIn": "4.8.4813.0", "Status": "VULNERABLE" } ],
  "RebootPending": false, "InstalledFixKBs": "", "IisFixCVE2026105519": "MISSING",
  "Sites": [ { "Name": "Default Web Site", "State": "Started", "Bindings": "http/*:80:",
               "Applications": [ { "Path": "/", "PhysicalPath": "C:\\inetpub\\wwwroot", "AppPool": "DefaultAppPool", "Clr": "v4.0", "Bitness": 64,
                                   "Pipeline": "Integrated", "SystemWebStatus": "VULNERABLE", "HttpRuntimeTargetFramework": "4.8", "PrecompiledUpdatable": null } ] } ],
  "SitesError": null, "Verdict": "VULNERABLE_UNPATCHED"
}
'@
}

Describe 'Static' {
    It 'parses without errors' { $ParseErrors | Should -BeNullOrEmpty }
    It 'is ASCII only (Windows PowerShell 5.1 reads BOM-less files as ANSI)' { $Text -cmatch '[^\x00-\x7F]' | Should -BeFalse }
    It 'has well-formed XAML with named controls' { $XamlNames.Count | Should -BeGreaterThan 20 }
    It 'only uses controls that exist in the XAML' {
        $used = [regex]::Matches($Text, '\$ui\.(\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $used | Where-Object { $_ -notin $XamlNames } | Should -BeNullOrEmpty
    }
    It 'calls the check script without changing it (no copy of its logic)' {
        $Text | Should -Not -Match 'Get-FixedBuild|Get-IisOobStatus'
        $Text | Should -Match 'Invoke-Command @prm'
    }
    It 'has advice for verdict <_>' -ForEach @('PATCHED', 'NOT_AFFECTED_PLATFORM', 'VULNERABLE_UNPATCHED', 'NO_FIX_AVAILABLE_REVIEW', 'UNKNOWN', 'PATCHED_PENDING_RESTART', 'UNREACHABLE', 'ERROR', 'RUNNING') {
        $Advice.Keys | Should -Contain $_
    }
    It 'has a badge colour for verdict <_>' -ForEach @('PATCHED', 'NOT_AFFECTED_PLATFORM', 'VULNERABLE_UNPATCHED', 'NO_FIX_AVAILABLE_REVIEW', 'UNKNOWN', 'PATCHED_PENDING_RESTART', 'UNREACHABLE', 'ERROR', 'RUNNING') {
        $Text | Should -Match ('Binding="\{Binding Verdict\}" Value="' + $_ + '"')
    }
    It 'knows every verdict Check-NemesIIS.ps1 can emit' {
        $check = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../Check-NemesIIS.ps1'))
        $emitted = [regex]::Matches($check, "'([A-Z_]{6,})'") | ForEach-Object { $_.Groups[1].Value } |
            Where-Object { $_ -match '^(PATCHED|NOT_|VULNERABLE_UNPATCHED|NO_FIX_AVAILABLE|UNKNOWN)' } | Sort-Object -Unique
        $emitted | Where-Object { $_ -notin $Advice.Keys } | Should -BeNullOrEmpty
    }
    It 'passes PSUseCompatibleSyntax for 5.1 and 7.0' -Skip:(-not $HasPssa) {
        Invoke-ScriptAnalyzer -Path $Path -IncludeRule PSUseCompatibleSyntax -Settings @{ Rules = @{ PSUseCompatibleSyntax = @{ Enable = $true; TargetVersions = '5.1', '7.0' } } } |
            Should -BeNullOrEmpty
    }
}

Describe 'ConvertTo-Row' {
    It 'maps the script output to a grid row' {
        $r = ConvertTo-Row (New-Result $SampleJson)
        $r.Host        | Should -Be 'WEB01'
        $r.Verdict     | Should -Be 'VULNERABLE_UNPATCHED'
        $r.OS          | Should -Match 'Server 2022'
        $r.IIS         | Should -Be '10.0'
        $r.AspNetInUse | Should -Be 'Yes'
        $r.Reboot      | Should -Be 'No'
        $r.FixKBs      | Should -Be '-'
        $r.IisOob      | Should -Be 'MISSING'
        $r.Elevated    | Should -Be 'Yes'
        $r.ExitCode    | Should -Be '1'
        $r.Error       | Should -BeNullOrEmpty
        @($r.Data.Sites)[0].Applications[0].SystemWebStatus | Should -Be 'VULNERABLE'
    }
    It 'ignores text printed around the JSON object' {
        $r = ConvertTo-Row (New-Result ("WARNING: profile noise`n" + $SampleJson + "`ntrailing"))
        $r.Verdict | Should -Be 'VULNERABLE_UNPATCHED'
    }
    It 'shows null AspNetInUse as unknown' {
        $r = ConvertTo-Row (New-Result ($SampleJson -replace '"AspNetInUse": true', '"AspNetInUse": null'))
        $r.AspNetInUse | Should -Be '?'
    }
    It 'gives a WinRM failure its own UNREACHABLE row' {
        $r = ConvertTo-Row (New-Result $null 'Connecting to remote server web01 failed: WinRM cannot complete the operation.' 'UNREACHABLE' $null)
        $r.Verdict  | Should -Be 'UNREACHABLE'
        $r.Error    | Should -Match 'WinRM'
        $r.ExitCode | Should -Be '-'
    }
    It 'reports ERROR for output that is not JSON' {
        $r = ConvertTo-Row (New-Result 'Access is denied.')
        $r.Verdict | Should -Be 'ERROR'
        $r.Error   | Should -Not -BeNullOrEmpty
    }
    It 'reports ERROR for empty output' {
        $r = ConvertTo-Row (New-Result '')
        $r.Verdict | Should -Be 'ERROR'
        $r.Error   | Should -Be 'The script returned no result.'
    }
}
