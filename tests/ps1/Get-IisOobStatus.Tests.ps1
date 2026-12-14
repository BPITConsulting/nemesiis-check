#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Get-IisOobStatus against every Windows MSRC affectedProduct row for CVE-2026-105519 (API, 2026-12-14).

BeforeDiscovery {
    $script:Rows = @'
Platform,OsBuild,Server,KB,Ubr,HotpatchKB,HotpatchUbr
Windows 10 version 1607 / Server 2016,14393,True,KB5143581,9784,,
Windows 10 version 1809 / Server 2019,17763,True,KB5143582,9625,,
Windows 10 version 21H2,19044,False,KB5143583,7943,,
Windows 10 version 22H2,19045,False,KB5143583,7943,,
Windows Server 2022,20348,True,KB5143584,6019,,
Windows Server 2025,26100,True,KB5143580,34034,KB5143588,33922
Windows 11 version 24H2,26100,False,KB5143579,10251,KB5143587,10187
Windows 11 version 25H2,26200,False,KB5143579,10251,KB5143587,10187
Windows 11 version 26H2,26300,False,KB5143579,10251,KB5143587,10187
Windows 11 version 26H1,28000,False,KB5143578,3782,,
'@ | ConvertFrom-Csv | ForEach-Object {
        @{ Platform = $_.Platform; OsBuild = [int]$_.OsBuild; Server = $_.Server -eq 'True'; KB = $_.KB; Ubr = [int]$_.Ubr
           HotpatchKB = $_.HotpatchKB; HotpatchUbr = if ($_.HotpatchUbr) { [int]$_.HotpatchUbr } else { 0 } }
    }
}

BeforeAll {
    $path = Join-Path $PSScriptRoot '../../Check-NemesIIS.ps1'
    $ast  = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
    $fn   = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-IisOobStatus' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
}

Describe 'Get-IisOobStatus: every MSRC row' {
    It '<Platform> (<KB>): UBR <Ubr>' -ForEach $Rows {
        Get-IisOobStatus $OsBuild $Ubr $Server @() | Should -Be 'INSTALLED'
        Get-IisOobStatus $OsBuild ($Ubr + 500) $Server @() | Should -Be 'INSTALLED'
        Get-IisOobStatus $OsBuild ($Ubr - 1) $Server @($KB) | Should -Not -Be 'INSTALLED' -Because 'a cumulative KB counts only after the reboot'
        if ($HotpatchUbr) {
            Get-IisOobStatus $OsBuild ($Ubr - 1) $Server @() | Should -Be 'REVIEW'
            Get-IisOobStatus $OsBuild $HotpatchUbr $Server @() | Should -Be 'REVIEW'
            Get-IisOobStatus $OsBuild $HotpatchUbr $Server @($HotpatchKB) | Should -Be 'INSTALLED'
            Get-IisOobStatus $OsBuild ($HotpatchUbr - 1) $Server @($HotpatchKB) | Should -Be 'MISSING'
        } else {
            Get-IisOobStatus $OsBuild ($Ubr - 1) $Server @() | Should -Be 'MISSING'
        }
    }
}

Describe 'Get-IisOobStatus: named cases' {
    It '<Name>' -ForEach @(
        @{ Name = 'Server 2025, December cumulative only';      OsBuild = 26100; Ubr = 34029; Server = $true;  HotFix = @('KB5134635');  Status = 'REVIEW' }
        @{ Name = 'Server 2025, November build';                 OsBuild = 26100; Ubr = 33900; Server = $true;  HotFix = @();             Status = 'MISSING' }
        @{ Name = 'Win11 24H2 UBR is not a Server 2025 fix';     OsBuild = 26100; Ubr = 10251; Server = $true;  HotFix = @();             Status = 'MISSING' }
        @{ Name = 'Server 2022, December cumulative only';       OsBuild = 20348; Ubr = 6016;  Server = $true;  HotFix = @('KB5133464');  Status = 'MISSING' }
        @{ Name = 'Get-HotFix failed, UBR decides';              OsBuild = 17763; Ubr = 9625;  Server = $true;  HotFix = $null;           Status = 'INSTALLED' }
        @{ Name = '2012 R2';                                     OsBuild = 9600;  Ubr = 99999; Server = $true;  HotFix = @();             Status = 'NO_FIX_LISTED' }
        @{ Name = 'Win11 23H2 (no row)';                         OsBuild = 22631; Ubr = 99999; Server = $false; HotFix = @();             Status = 'NO_FIX_LISTED' }
        @{ Name = 'cumulative OOB KB staged, not rebooted';      OsBuild = 20348; Ubr = 6016;  Server = $true;  HotFix = @('KB5143584');  Status = 'MISSING' }
    ) {
        Get-IisOobStatus $OsBuild $Ubr $Server $HotFix | Should -Be $Status
    }
}
