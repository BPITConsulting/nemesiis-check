<#
.SYNOPSIS
  Graphical front end for Check-NemesIIS.ps1 (CVE-2026-142748): check this computer and/or remote IIS hosts.

.DESCRIPTION
  Runs the unmodified Check-NemesIIS.ps1 and shows its JSON output in a window:
    - this computer: runs the script in a separate Windows PowerShell process (exit code kept)
    - remote hosts:  Invoke-Command -FilePath over WinRM, several hosts in parallel
  Hosts that cannot be reached get their own row (UNREACHABLE) instead of silently missing.
  Results can be exported to CSV (one row per host) or JSON (full script output per host).

  Requirements: Windows, Windows PowerShell 5.1 or PowerShell 7 (WPF), Check-NemesIIS.ps1 next to this file
  or chosen with Browse. Run elevated for a reliable local check. Remote hosts need WinRM and an admin account.

.PARAMETER ComputerName
  Remote hosts to prefill in the host list.
.PARAMETER ScriptPath
  Path to Check-NemesIIS.ps1. Default: the copy next to this file.
.PARAMETER NoLocal
  Do not tick "This computer" at start.

.EXAMPLE
  .\NemesIIS-GUI.ps1
.EXAMPLE
  .\NemesIIS-GUI.ps1 -ComputerName (Get-Content hosts.txt) -NoLocal
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ScriptPath,
    [switch]$NoLocal
)

if ($env:OS -ne 'Windows_NT') { throw 'NemesIIS-GUI needs Windows (WPF).' }

# WPF needs a single-threaded apartment; pwsh started without -STA must relaunch.
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($ComputerName) { $argList += '-ComputerName'; $argList += ($ComputerName -join ',') }
    if ($ScriptPath)   { $argList += '-ScriptPath'; $argList += "`"$ScriptPath`"" }
    if ($NoLocal)      { $argList += '-NoLocal' }
    Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $argList
    return
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

if (-not ('NemesIIS.Row' -as [type])) {
    Add-Type -TypeDefinition @'
namespace NemesIIS {
    public class Row {
        public string Target { get; set; }
        public string Host { get; set; }
        public string Verdict { get; set; }
        public string OS { get; set; }
        public string IIS { get; set; }
        public string W3SVC { get; set; }
        public string AspNetInUse { get; set; }
        public string Reboot { get; set; }
        public string FixKBs { get; set; }
        public string IisOob { get; set; }
        public string Elevated { get; set; }
        public string ExitCode { get; set; }
        public string Duration { get; set; }
        public string Checked { get; set; }
        public string Error { get; set; }
        public bool IsLocal { get; set; }
        public object Data { get; set; }
        public string Raw { get; set; }
    }
    public class KV { public string Key { get; set; } public string Value { get; set; } }
    public class Dll { public string Path { get; set; } public string Version { get; set; } public string FixedIn { get; set; } public string Status { get; set; } }
    public class Loaded { public string Pid { get; set; } public string Path { get; set; } public string Version { get; set; } }
    public class App {
        public string Site { get; set; } public string State { get; set; } public string Bindings { get; set; }
        public string AppPath { get; set; } public string AppPool { get; set; } public string Clr { get; set; }
        public string Bitness { get; set; } public string Pipeline { get; set; } public string SystemWeb { get; set; }
        public string TargetFramework { get; set; } public string Precompiled { get; set; } public string PhysicalPath { get; set; }
    }
}
'@
}

#region Helpers ------------------------------------------------------------------------------------------------------

$script:Advice = [ordered]@{
    PATCHED                 = 'Every System.Web.dll is at or above the fixed build and no IIS worker holds an older copy. Also check the separate IIS out-of-band update (CVE-2026-105519, field "IIS OOB") and the December Windows update for HTTP.sys (CVE-2026-145705).'
    NOT_AFFECTED_PLATFORM   = 'No IIS, or IIS without ASP.NET Framework. Not affected by CVE-2026-142748. Install the December updates anyway.'
    VULNERABLE_UNPATCHED    = 'A System.Web.dll is below the fixed build. Install the December 2026 .NET Framework update for this OS (see "Fixed builds" in the README) and reboot. If the host was exposed, hunt the IIS and HTTPERR logs (hunt_iis_logs.py) and replace the ASP.NET machine keys.'
    NO_FIX_AVAILABLE_REVIEW = 'Microsoft lists no fix for this OS build or .NET line (e.g. Windows Server 2012 R2). Plan an upgrade, restrict exposure (WAF rules from Azure, Akamai, Cloudflare or ET Open) and monitor the logs.'
    UNKNOWN                 = 'Required data could not be read, usually because the check did not run elevated. Run again as administrator (local) or with an administrator account (remote).'
    PATCHED_PENDING_RESTART = 'Patched on disk, but a reboot is pending or an IIS worker still has the old System.Web.dll loaded. Reboot the server (or at least recycle the application pools) and check again.'
    UNREACHABLE             = 'No connection over WinRM. Check that the host is online, PowerShell remoting is enabled (Enable-PSRemoting), TCP 5985/5986 is open and the account is an administrator on the host. This host has NOT been checked.'
    ERROR                   = 'The check did not produce a result. See the error message and the raw output.'
    RUNNING                 = 'Check in progress...'
}

function Test-IsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-IsLocalTarget([string]$Name) {
    $n = $Name.Trim().TrimEnd('.')
    $n -in @('localhost', '127.0.0.1', '::1', $env:COMPUTERNAME) -or $n -eq '' -or
        ($env:USERDNSDOMAIN -and $n -eq "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
}

function Get-TargetList {
    $list = New-Object System.Collections.Generic.List[string]
    if ($ui.chkLocal.IsChecked) { $list.Add($env:COMPUTERNAME) }
    foreach ($line in ($ui.txtHosts.Text -split "`r?`n")) {
        $line = ($line -replace '#.*$', '').Trim()
        foreach ($h in ($line -split '[\s,;]+')) {
            if (-not $h) { continue }
            $name = if (Test-IsLocalTarget $h) { $env:COMPUTERNAME } else { $h }
            if ($list -notcontains $name) { $list.Add($name) }
        }
    }
    , $list
}

function Format-Bool($v, [string]$Yes = 'Yes', [string]$No = 'No') {
    if ($null -eq $v) { '?' } elseif ($v -eq $true) { $Yes } else { $No }
}

function Format-Value($v) { if ($null -eq $v -or "$v" -eq '') { '-' } else { "$v" } }

function New-PendingRow([string]$Target) {
    $r = New-Object NemesIIS.Row
    $r.Target = $Target; $r.Host = $Target; $r.Verdict = 'RUNNING'; $r.IsLocal = ($Target -eq $env:COMPUTERNAME)
    $r.OS = ''; $r.Checked = (Get-Date).ToString('HH:mm:ss')
    $r
}

# Turns a worker result (Target, Json, ExitCode, Error, ErrorKind, Seconds) into a grid row.
function ConvertTo-Row($res) {
    $r = New-Object NemesIIS.Row
    $r.Target   = $res.Target
    $r.Host     = $res.Target
    $r.IsLocal  = [bool]$res.IsLocal
    $r.Raw      = $res.Json
    $r.Error    = $res.Error
    $r.Duration = '{0:N1} s' -f $res.Seconds
    $r.Checked  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $r.ExitCode = if ($null -ne $res.ExitCode) { "$($res.ExitCode)" } else { '-' }

    $data = $null
    if ($res.Json -and $res.Json.Trim()) {
        try {
            # Keep only the JSON object, in case a profile or warning wrote text around it.
            $txt = $res.Json
            $s = $txt.IndexOf('{'); $e = $txt.LastIndexOf('}')
            if ($s -ge 0 -and $e -gt $s) { $txt = $txt.Substring($s, $e - $s + 1) }
            $data = ConvertFrom-Json -InputObject $txt -ErrorAction Stop
        } catch {
            if (-not $r.Error) { $r.Error = "Output is not valid JSON: $($_.Exception.Message)" }
        }
    }

    if ($data -and $data.Verdict) {
        $r.Data        = $data
        $r.Host        = Format-Value $data.Host
        $r.Verdict     = "$($data.Verdict)"
        $r.OS          = Format-Value $data.OS
        $r.IIS         = Format-Value $data.IISVersion
        $r.W3SVC       = Format-Value $data.W3SVC
        $r.AspNetInUse = Format-Bool $data.AspNetInUse
        $r.Reboot      = Format-Bool $data.RebootPending 'Pending' 'No'
        $r.FixKBs      = Format-Value $data.InstalledFixKBs
        $r.IisOob      = Format-Value $data.IisFixCVE2026105519
        $r.Elevated    = Format-Bool $data.Elevated
    } else {
        $r.Verdict = if ($res.ErrorKind -eq 'UNREACHABLE') { 'UNREACHABLE' } else { 'ERROR' }
        if (-not $r.Error) { $r.Error = 'The script returned no result.' }
        $r.OS = ''; $r.IIS = '-'; $r.W3SVC = '-'; $r.AspNetInUse = '-'; $r.Reboot = '-'; $r.FixKBs = '-'; $r.IisOob = '-'; $r.Elevated = '-'
    }
    $r
}

#endregion

#region Worker (runs in a background runspace) ---------------------------------------------------------------------

$script:Worker = {
    param([string]$Target, [bool]$IsLocal, [string]$ScriptPath, $Credential, [bool]$UseSSL, $Sync)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $res = [ordered]@{ Target = $Target; IsLocal = $IsLocal; Json = $null; ExitCode = $null; Error = $null; ErrorKind = $null; Seconds = 0 }
    try {
        if ($IsLocal) {
            # Separate process: $PSCommandPath is set (64-bit relaunch works) and the exit code is kept.
            $psi = New-Object Diagnostics.ProcessStartInfo
            $psi.FileName = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ScriptPath`""
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $p = [Diagnostics.Process]::Start($psi)
            $Sync.Processes[$Target] = $p
            $errTask = $p.StandardError.ReadToEndAsync()
            $res.Json = $p.StandardOutput.ReadToEnd()
            $p.WaitForExit()
            $res.ExitCode = $p.ExitCode
            $stderr = $errTask.Result
            if ($stderr -and $stderr.Trim() -and -not $res.Json.Trim()) { $res.Error = $stderr.Trim() }
        } else {
            $opt = New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 600000
            $prm = @{ ComputerName = $Target; FilePath = $ScriptPath; SessionOption = $opt; ErrorAction = 'Stop' }
            if ($Credential) { $prm.Credential = $Credential }
            if ($UseSSL) { $prm.UseSSL = $true }
            $out = Invoke-Command @prm
            $res.Json = (@($out) | ForEach-Object { "$_" }) -join "`n"
        }
    } catch {
        $ex = $_.Exception
        $res.Error = $ex.Message
        if ($ex -is [System.Management.Automation.Remoting.PSRemotingTransportException] -or
            "$($_.FullyQualifiedErrorId)" -match 'PSSessionStateBroken|WinRM|CannotConnect|AccessDenied|ComputerNotFound') {
            $res.ErrorKind = 'UNREACHABLE'
        }
    } finally {
        $Sync.Processes.Remove($Target)
        $res.Seconds = $sw.Elapsed.TotalSeconds
    }
    [pscustomobject]$res
}

#endregion

#region Window ------------------------------------------------------------------------------------------------------

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="NemesIIS Check" Width="1280" Height="820" MinWidth="980" MinHeight="600"
        WindowStartupLocation="CenterScreen" Background="#F4F5F7" FontFamily="Segoe UI" FontSize="13">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Padding" Value="12,5"/>
      <Setter Property="Margin" Value="0,0,6,0"/>
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#C9CDD4"/>
      <Setter Property="Cursor" Value="Hand"/>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#1F4E8C"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="BorderBrush" Value="#1F4E8C"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style x:Key="SectionTitle" TargetType="TextBlock">
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#374151"/>
      <Setter Property="Margin" Value="0,0,0,6"/>
    </Style>
    <Style x:Key="Badge" TargetType="Border">
      <Setter Property="CornerRadius" Value="3"/>
      <Setter Property="Padding" Value="7,1"/>
      <Setter Property="HorizontalAlignment" Value="Left"/>
      <Setter Property="Background" Value="#E5E7EB"/>
      <Setter Property="TextElement.Foreground" Value="#374151"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Verdict}" Value="PATCHED"><Setter Property="Background" Value="#D1FADF"/><Setter Property="TextElement.Foreground" Value="#05603A"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="NOT_AFFECTED_PLATFORM"><Setter Property="Background" Value="#E0F2FE"/><Setter Property="TextElement.Foreground" Value="#075985"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="VULNERABLE_UNPATCHED"><Setter Property="Background" Value="#FEE4E2"/><Setter Property="TextElement.Foreground" Value="#B42318"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="NO_FIX_AVAILABLE_REVIEW"><Setter Property="Background" Value="#FEF0C7"/><Setter Property="TextElement.Foreground" Value="#93370D"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="PATCHED_PENDING_RESTART"><Setter Property="Background" Value="#FEF7C3"/><Setter Property="TextElement.Foreground" Value="#854A0E"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="UNKNOWN"><Setter Property="Background" Value="#EDE9FE"/><Setter Property="TextElement.Foreground" Value="#5B21B6"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="UNREACHABLE"><Setter Property="Background" Value="#E5E7EB"/><Setter Property="TextElement.Foreground" Value="#374151"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="ERROR"><Setter Property="Background" Value="#374151"/><Setter Property="TextElement.Foreground" Value="White"/></DataTrigger>
        <DataTrigger Binding="{Binding Verdict}" Value="RUNNING"><Setter Property="Background" Value="#F3F4F6"/><Setter Property="TextElement.Foreground" Value="#6B7280"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="#ECEEF1"/>
      <Setter Property="BorderBrush" Value="#D9DCE1"/>
      <Setter Property="Background" Value="White"/>
      <Setter Property="RowBackground" Value="White"/>
      <Setter Property="AlternatingRowBackground" Value="#FAFBFC"/>
      <Setter Property="SelectionMode" Value="Single"/>
      <Setter Property="RowHeight" Value="28"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#F7F8FA"/>
      <Setter Property="Foreground" Value="#4B5563"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="8,6"/>
      <Setter Property="BorderBrush" Value="#E5E7EB"/>
      <Setter Property="BorderThickness" Value="0,0,1,1"/>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="Padding" Value="6,0"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Padding="{TemplateBinding Padding}" Background="{TemplateBinding Background}">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True">
          <Setter Property="Background" Value="#DCE8F7"/>
          <Setter Property="Foreground" Value="#111827"/>
        </Trigger>
      </Style.Triggers>
    </Style>
  </Window.Resources>

  <DockPanel>
    <!-- Header -->
    <Border DockPanel.Dock="Top" Background="#14213D" Padding="18,12">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <StackPanel>
          <TextBlock Text="NemesIIS Check" Foreground="White" FontSize="20" FontWeight="SemiBold"/>
          <TextBlock Foreground="#A9B4C8" FontSize="12" Text="CVE-2026-142748 - ASP.NET Framework patch status of IIS hosts (read-only)"/>
        </StackPanel>
        <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock Text="Script:" Foreground="#A9B4C8" VerticalAlignment="Center" Margin="0,0,6,0"/>
          <TextBox x:Name="txtScript" Width="380" Padding="4,3" VerticalContentAlignment="Center"/>
          <Button x:Name="btnBrowse" Content="Browse..." Margin="6,0,0,0"/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- Elevation banner -->
    <Border x:Name="bannerAdmin" DockPanel.Dock="Top" Background="#FEF7C3" BorderBrush="#F5D90A" BorderThickness="0,0,0,1" Padding="18,8" Visibility="Collapsed">
      <DockPanel>
        <Button x:Name="btnElevate" DockPanel.Dock="Right" Content="Restart as administrator"/>
        <TextBlock VerticalAlignment="Center" Foreground="#854A0E" TextWrapping="Wrap"
                   Text="This window is not running as administrator. The check of this computer will likely end in UNKNOWN. Remote hosts are not affected."/>
      </DockPanel>
    </Border>

    <!-- Status bar -->
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="#D9DCE1" BorderThickness="0,1,0,0" Padding="14,7">
      <DockPanel>
        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
          <Button x:Name="btnExportCsv" Content="Export CSV..." IsEnabled="False"/>
          <Button x:Name="btnExportJson" Content="Export JSON..." IsEnabled="False" Margin="0"/>
        </StackPanel>
        <ProgressBar x:Name="progress" Width="180" Height="8" Margin="0,0,10,0" Minimum="0" Maximum="1" Value="0" DockPanel.Dock="Left"/>
        <TextBlock x:Name="txtStatus" VerticalAlignment="Center" Foreground="#4B5563" Text="Ready."/>
      </DockPanel>
    </Border>

    <Grid Margin="14">
      <Grid.ColumnDefinitions><ColumnDefinition Width="290"/><ColumnDefinition Width="14"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>

      <!-- Left: targets and options -->
      <Border Background="White" BorderBrush="#D9DCE1" BorderThickness="1" CornerRadius="4" Padding="14">
        <DockPanel>
          <StackPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
            <Button x:Name="btnRun" Style="{StaticResource Primary}" Content="Run check" Height="36" Margin="0,0,0,6"/>
            <Button x:Name="btnStop" Content="Stop" Height="30" Margin="0" IsEnabled="False"/>
          </StackPanel>

          <StackPanel DockPanel.Dock="Top">
            <TextBlock Style="{StaticResource SectionTitle}" Text="Targets"/>
            <CheckBox x:Name="chkLocal" IsChecked="True" Margin="0,0,0,10">
              <TextBlock><Run Text="This computer"/><Run x:Name="runLocalName" Foreground="#6B7280"/></TextBlock>
            </CheckBox>
            <TextBlock Text="Remote hosts (one per line, # for comments)" Foreground="#4B5563" FontSize="12" Margin="0,0,0,4"/>
          </StackPanel>

          <StackPanel DockPanel.Dock="Bottom" Margin="0,10,0,0">
            <StackPanel Orientation="Horizontal" Margin="0,0,0,14">
              <Button x:Name="btnImport" Content="Import list..."/>
              <Button x:Name="btnClearHosts" Content="Clear" Margin="0"/>
              <TextBlock x:Name="txtHostCount" VerticalAlignment="Center" Margin="10,0,0,0" Foreground="#6B7280" FontSize="12"/>
            </StackPanel>

            <TextBlock Style="{StaticResource SectionTitle}" Text="Remote connection"/>
            <CheckBox x:Name="chkCred" Content="Use other credentials" Margin="0,0,0,4"/>
            <StackPanel Orientation="Horizontal" Margin="20,0,0,8">
              <Button x:Name="btnCred" Content="Set..." IsEnabled="False" Padding="8,2"/>
              <TextBlock x:Name="txtCredUser" VerticalAlignment="Center" Foreground="#6B7280" FontSize="12" Text="(current user)"/>
            </StackPanel>
            <CheckBox x:Name="chkSsl" Content="Use HTTPS (WinRM over SSL, port 5986)" Margin="0,0,0,8"/>
            <StackPanel Orientation="Horizontal">
              <TextBlock Text="Hosts in parallel" VerticalAlignment="Center" Margin="0,0,8,0"/>
              <TextBox x:Name="txtThrottle" Width="44" Text="16" Padding="3,2" HorizontalContentAlignment="Center"/>
            </StackPanel>
          </StackPanel>

          <TextBox x:Name="txtHosts" AcceptsReturn="True" VerticalScrollBarVisibility="Auto" TextWrapping="NoWrap"
                   FontFamily="Consolas" FontSize="12.5" Padding="4" MinHeight="120"/>
        </DockPanel>
      </Border>

      <!-- Right: results -->
      <Grid Grid.Column="2">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*" MinHeight="140"/>
          <RowDefinition Height="8"/>
          <RowDefinition Height="320" MinHeight="160"/>
        </Grid.RowDefinitions>

        <!-- Summary + filter -->
        <DockPanel Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <TextBlock Text="Filter" VerticalAlignment="Center" Margin="0,0,6,0" Foreground="#4B5563"/>
            <TextBox x:Name="txtFilter" Width="200" Padding="4,3"/>
          </StackPanel>
          <WrapPanel x:Name="pnlSummary" VerticalAlignment="Center"/>
        </DockPanel>

        <DataGrid x:Name="gridHosts" Grid.Row="1">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Host" Binding="{Binding Host}" Width="150" FontWeight="SemiBold"/>
            <DataGridTemplateColumn Header="Verdict" SortMemberPath="Verdict" Width="200">
              <DataGridTemplateColumn.CellTemplate>
                <DataTemplate>
                  <Border Style="{StaticResource Badge}">
                    <TextBlock Text="{Binding Verdict}" FontSize="11.5" FontWeight="SemiBold"/>
                  </Border>
                </DataTemplate>
              </DataGridTemplateColumn.CellTemplate>
            </DataGridTemplateColumn>
            <DataGridTextColumn Header="OS" Binding="{Binding OS}" Width="*" MinWidth="160"/>
            <DataGridTextColumn Header="IIS" Binding="{Binding IIS}" Width="50"/>
            <DataGridTextColumn Header="ASP.NET in use" Binding="{Binding AspNetInUse}" Width="100"/>
            <DataGridTextColumn Header="Reboot" Binding="{Binding Reboot}" Width="70"/>
            <DataGridTextColumn Header="Fix KBs" Binding="{Binding FixKBs}" Width="110"/>
            <DataGridTextColumn Header="IIS OOB" Binding="{Binding IisOob}" Width="90"/>
            <DataGridTextColumn Header="Admin" Binding="{Binding Elevated}" Width="55"/>
            <DataGridTextColumn Header="Time" Binding="{Binding Duration}" Width="60"/>
          </DataGrid.Columns>
        </DataGrid>

        <GridSplitter Grid.Row="2" HorizontalAlignment="Stretch" Background="Transparent" ResizeDirection="Rows"/>

        <!-- Details -->
        <TabControl x:Name="tabs" Grid.Row="3" Background="White">
          <TabItem Header="Overview">
            <ScrollViewer VerticalScrollBarVisibility="Auto">
              <Grid Margin="10">
                <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                <ItemsControl x:Name="lstOverview">
                  <ItemsControl.ItemTemplate>
                    <DataTemplate>
                      <Grid Margin="0,2">
                        <Grid.ColumnDefinitions><ColumnDefinition Width="150"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                        <TextBlock Text="{Binding Key}" Foreground="#6B7280"/>
                        <TextBlock Grid.Column="1" Text="{Binding Value}" TextWrapping="Wrap"/>
                      </Grid>
                    </DataTemplate>
                  </ItemsControl.ItemTemplate>
                </ItemsControl>
                <Border x:Name="boxAdvice" Grid.Column="2" Background="#F7F8FA" BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="4" Padding="12" VerticalAlignment="Top">
                  <StackPanel>
                    <Border x:Name="badgeDetail" Style="{StaticResource Badge}" Margin="0,0,0,8">
                      <TextBlock Text="{Binding Verdict}" FontWeight="SemiBold"/>
                    </Border>
                    <TextBlock x:Name="txtAdvice" TextWrapping="Wrap" Foreground="#374151"/>
                    <TextBlock x:Name="txtError" TextWrapping="Wrap" Foreground="#B42318" Margin="0,8,0,0"/>
                  </StackPanel>
                </Border>
              </Grid>
            </ScrollViewer>
          </TabItem>
          <TabItem Header="System.Web.dll">
            <DataGrid x:Name="gridDll" BorderThickness="0">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="110"/>
                <DataGridTextColumn Header="Version" Binding="{Binding Version}" Width="130"/>
                <DataGridTextColumn Header="Fixed in" Binding="{Binding FixedIn}" Width="130"/>
                <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="*"/>
              </DataGrid.Columns>
            </DataGrid>
          </TabItem>
          <TabItem Header="Loaded in w3wp">
            <DataGrid x:Name="gridLoaded" BorderThickness="0">
              <DataGrid.Columns>
                <DataGridTextColumn Header="PID" Binding="{Binding Pid}" Width="70"/>
                <DataGridTextColumn Header="Version" Binding="{Binding Version}" Width="130"/>
                <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="*"/>
              </DataGrid.Columns>
            </DataGrid>
          </TabItem>
          <TabItem Header="Sites and applications">
            <DataGrid x:Name="gridApps" BorderThickness="0">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Site" Binding="{Binding Site}" Width="140"/>
                <DataGridTextColumn Header="State" Binding="{Binding State}" Width="65"/>
                <DataGridTextColumn Header="App" Binding="{Binding AppPath}" Width="90"/>
                <DataGridTextColumn Header="App pool" Binding="{Binding AppPool}" Width="120"/>
                <DataGridTextColumn Header="CLR" Binding="{Binding Clr}" Width="50"/>
                <DataGridTextColumn Header="Bits" Binding="{Binding Bitness}" Width="40"/>
                <DataGridTextColumn Header="Pipeline" Binding="{Binding Pipeline}" Width="80"/>
                <DataGridTextColumn Header="System.Web" Binding="{Binding SystemWeb}" Width="100"/>
                <DataGridTextColumn Header="targetFramework" Binding="{Binding TargetFramework}" Width="105"/>
                <DataGridTextColumn Header="Bindings" Binding="{Binding Bindings}" Width="180"/>
                <DataGridTextColumn Header="Physical path" Binding="{Binding PhysicalPath}" Width="*"/>
              </DataGrid.Columns>
            </DataGrid>
          </TabItem>
          <TabItem Header="Raw JSON">
            <DockPanel>
              <Button x:Name="btnCopyJson" DockPanel.Dock="Top" HorizontalAlignment="Right" Content="Copy" Margin="6"/>
              <TextBox x:Name="txtRaw" IsReadOnly="True" FontFamily="Consolas" FontSize="12" BorderThickness="0"
                       VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap"/>
            </DockPanel>
          </TabItem>
        </TabControl>
      </Grid>
    </Grid>
  </DockPanel>
</Window>
'@

$window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$ui = @{}
$xaml.SelectNodes('//*[@*[local-name()="Name"]]') | ForEach-Object {
    $n = $_.Attributes | Where-Object LocalName -eq 'Name' | Select-Object -First 1 -ExpandProperty Value
    $ui[$n] = $window.FindName($n)
}

#endregion

#region State and UI logic ------------------------------------------------------------------------------------------

$state = @{
    Rows       = New-Object 'System.Collections.ObjectModel.ObservableCollection[NemesIIS.Row]'
    Jobs       = New-Object System.Collections.ArrayList
    Pool       = $null
    Credential = $null
    Total      = 0
    Done       = 0
    Started    = $null
    Sync       = [hashtable]::Synchronized(@{ Processes = [hashtable]::Synchronized(@{}) })
}

$verdictOrder = 'VULNERABLE_UNPATCHED', 'NO_FIX_AVAILABLE_REVIEW', 'PATCHED_PENDING_RESTART', 'UNKNOWN', 'UNREACHABLE', 'ERROR', 'PATCHED', 'NOT_AFFECTED_PLATFORM', 'RUNNING'

$view = [Windows.Data.CollectionViewSource]::GetDefaultView($state.Rows)
$view.Filter = [Predicate[object]] {
    param($item)
    $f = $ui.txtFilter.Text
    if (-not $f) { return $true }
    $f = $f.Trim()
    "$($item.Host) $($item.Target) $($item.Verdict) $($item.OS) $($item.FixKBs) $($item.IisOob)" -like "*$f*"
}
$ui.gridHosts.ItemsSource = $view

$defaultScript = if ($ScriptPath) { $ScriptPath } else { Join-Path $PSScriptRoot 'Check-NemesIIS.ps1' }
$ui.txtScript.Text = $defaultScript
$ui.runLocalName.Text = "  ($env:COMPUTERNAME)"
$ui.chkLocal.IsChecked = -not $NoLocal
if ($ComputerName) { $ui.txtHosts.Text = ($ComputerName -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join "`r`n" }

function Update-AdminBanner {
    $ui.bannerAdmin.Visibility = if ($ui.chkLocal.IsChecked -and -not (Test-IsAdmin)) { 'Visible' } else { 'Collapsed' }
}

function Update-HostCount {
    $n = (Get-TargetList).Count
    $ui.txtHostCount.Text = if ($n -eq 1) { '1 target' } else { "$n targets" }
}

function Update-Summary {
    $ui.pnlSummary.Children.Clear()
    $groups = $state.Rows | Group-Object Verdict
    foreach ($v in $verdictOrder) {
        $g = $groups | Where-Object Name -eq $v
        if (-not $g) { continue }
        $b = New-Object Windows.Controls.Border
        $b.Style = $window.FindResource('Badge')
        $chip = New-Object NemesIIS.Row; $chip.Verdict = $v
        $b.DataContext = $chip
        $b.Margin = '0,0,6,4'
        $b.Padding = '8,3'
        $b.Cursor = 'Hand'
        $b.ToolTip = "Click to show only $v"
        $t = New-Object Windows.Controls.TextBlock
        $t.Text = "$($g.Count)  $v"
        $t.FontWeight = 'SemiBold'
        $t.FontSize = 12
        $b.Child = $t
        $b.Tag = $v
        $b.Add_MouseLeftButtonUp({ param($s, $e) $ui.txtFilter.Text = if ($ui.txtFilter.Text -eq $s.Tag) { '' } else { $s.Tag } })
        [void]$ui.pnlSummary.Children.Add($b)
    }
    if ($state.Rows.Count -eq 0) {
        $t = New-Object Windows.Controls.TextBlock
        $t.Text = 'No results yet. Choose targets on the left and click Run check.'
        $t.Foreground = '#6B7280'
        [void]$ui.pnlSummary.Children.Add($t)
    }
}

function Show-Details($row) {
    $ui.lstOverview.ItemsSource = $null
    $ui.gridDll.ItemsSource = $null; $ui.gridLoaded.ItemsSource = $null; $ui.gridApps.ItemsSource = $null
    $ui.txtRaw.Text = ''; $ui.txtAdvice.Text = ''; $ui.txtError.Text = ''
    $ui.boxAdvice.DataContext = $row
    if (-not $row) { $ui.boxAdvice.Visibility = 'Collapsed'; return }
    $ui.boxAdvice.Visibility = 'Visible'
    $ui.txtAdvice.Text = $script:Advice[$row.Verdict]
    if ($row.Error) { $ui.txtError.Text = $row.Error }
    $ui.txtRaw.Text = $row.Raw

    $kv = New-Object System.Collections.Generic.List[NemesIIS.KV]
    $add = { param($k, $v) $o = New-Object NemesIIS.KV; $o.Key = $k; $o.Value = Format-Value $v; $kv.Add($o) }
    & $add 'Target' $row.Target
    $d = $row.Data
    if ($d) {
        & $add 'Host' $d.Host
        & $add 'OS' $d.OS
        & $add 'Checked (UTC)' $d.TimestampUtc
        & $add 'PowerShell' $d.PSVersion
        & $add 'Ran as admin' (Format-Bool $d.Elevated)
        & $add 'IIS version' $d.IISVersion
        & $add 'W3SVC' $d.W3SVC
        & $add 'ASP.NET components' $d.AspNetComponents
        & $add 'ASP.NET handlers' $d.AspNetHandlers
        & $add 'ASP.NET in use' (Format-Bool $d.AspNetInUse)
        & $add 'Reboot pending' (Format-Bool $d.RebootPending)
        & $add 'Fix KBs installed' $d.InstalledFixKBs
        & $add 'IIS OOB (CVE-2026-105519)' $d.IisFixCVE2026105519
        if ($d.SitesError) { & $add 'Sites error' $d.SitesError }
        & $add 'Exit code' $row.ExitCode
    } else {
        & $add 'Duration' $row.Duration
    }
    $ui.lstOverview.ItemsSource = $kv
    if (-not $d) { return }

    $ui.gridDll.ItemsSource = @(foreach ($x in @($d.SystemWeb)) {
        if (-not $x) { continue }
        $o = New-Object NemesIIS.Dll; $o.Path = $x.Path; $o.Version = $x.Version; $o.FixedIn = Format-Value $x.FixedIn; $o.Status = $x.Status; $o })
    $ui.gridLoaded.ItemsSource = @(foreach ($x in @($d.LoadedSystemWeb)) {
        if (-not $x) { continue }
        $o = New-Object NemesIIS.Loaded; $o.Pid = "$($x.Pid)"; $o.Path = Format-Value $x.Path; $o.Version = $x.Version; $o })
    $ui.gridApps.ItemsSource = @(foreach ($s in @($d.Sites)) {
        if (-not $s) { continue }
        $apps = @($s.Applications | Where-Object { $_ })
        if (-not $apps) { $apps = @($null) }
        foreach ($a in $apps) {
            $o = New-Object NemesIIS.App
            $o.Site = $s.Name; $o.State = $s.State; $o.Bindings = $s.Bindings
            if ($a) {
                $o.AppPath = $a.Path; $o.AppPool = $a.AppPool; $o.Clr = Format-Value $a.Clr; $o.Bitness = "$($a.Bitness)"
                $o.Pipeline = $a.Pipeline; $o.SystemWeb = Format-Value $a.SystemWebStatus
                $o.TargetFramework = Format-Value $a.HttpRuntimeTargetFramework; $o.Precompiled = Format-Value $a.PrecompiledUpdatable
                $o.PhysicalPath = $a.PhysicalPath
            }
            $o
        }
    })
}

function Set-Running([bool]$running) {
    $ui.btnRun.IsEnabled = -not $running
    $ui.btnStop.IsEnabled = $running
    $ui.btnExportCsv.IsEnabled = (-not $running) -and $state.Rows.Count -gt 0
    $ui.btnExportJson.IsEnabled = (-not $running) -and $state.Rows.Count -gt 0
    foreach ($c in 'txtHosts', 'chkLocal', 'btnImport', 'btnClearHosts', 'txtScript', 'btnBrowse', 'chkCred', 'chkSsl', 'txtThrottle') { $ui[$c].IsEnabled = -not $running }
    $ui.btnCred.IsEnabled = (-not $running) -and $ui.chkCred.IsChecked
}

function Complete-Run([string]$how) {
    $timer.Stop()
    # BeginClose: a stopped Invoke-Command can take a while to unwind; do not block the window on it.
    if ($state.Pool) { [void]$state.Pool.BeginClose($null, $null); $state.Pool = $null }
    $state.Jobs.Clear()
    Set-Running $false
    $bad = @($state.Rows | Where-Object { $_.Verdict -in 'VULNERABLE_UNPATCHED', 'NO_FIX_AVAILABLE_REVIEW', 'PATCHED_PENDING_RESTART', 'UNKNOWN', 'UNREACHABLE', 'ERROR' }).Count
    $secs = ((Get-Date) - $state.Started).TotalSeconds
    $ui.txtStatus.Text = '{0}: {1} of {2} targets checked in {3:N0} s. {4} need attention.' -f $how, $state.Done, $state.Total, $secs, $bad
    Update-Summary
}

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(300)
$timer.Add_Tick({
    foreach ($job in @($state.Jobs)) {
        if (-not $job.Handle.IsCompleted) { continue }
        try {
            $out = $job.PS.EndInvoke($job.Handle)
            $res = @($out)[-1]
            if (-not $res) { $res = [pscustomobject]@{ Target = $job.Target; IsLocal = $job.IsLocal; Json = $null; ExitCode = $null; Seconds = 0
                                                      Error = (@($job.PS.Streams.Error) | ForEach-Object { "$_" }) -join "`n"; ErrorKind = $null } }
        } catch {
            $res = [pscustomobject]@{ Target = $job.Target; IsLocal = $job.IsLocal; Json = $null; ExitCode = $null; Seconds = 0; Error = $_.Exception.Message; ErrorKind = $null }
        }
        $job.PS.Dispose()
        $state.Jobs.Remove($job)
        $row = ConvertTo-Row $res
        $idx = -1
        for ($i = 0; $i -lt $state.Rows.Count; $i++) { if ($state.Rows[$i].Target -eq $job.Target) { $idx = $i; break } }
        $wasSelected = $ui.gridHosts.SelectedItem -and $ui.gridHosts.SelectedItem.Target -eq $job.Target
        if ($idx -ge 0) { $state.Rows[$idx] = $row } else { $state.Rows.Add($row) }
        if ($wasSelected) { $ui.gridHosts.SelectedItem = $row }
        $state.Done++
        $ui.progress.Value = $state.Done
        $ui.txtStatus.Text = "Checking... $($state.Done) of $($state.Total) done"
        Update-Summary
    }
    if ($state.Jobs.Count -eq 0) { Complete-Run 'Done' }
})

function Start-Check {
    $path = $ui.txtScript.Text.Trim('"', ' ')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        [Windows.MessageBox]::Show("Check-NemesIIS.ps1 not found:`n$path`n`nUse Browse to select it.", 'NemesIIS Check', 'OK', 'Warning') | Out-Null
        return
    }
    $path = (Resolve-Path -LiteralPath $path).ProviderPath
    $targets = Get-TargetList
    if ($targets.Count -eq 0) {
        [Windows.MessageBox]::Show('Tick "This computer" or enter at least one remote host.', 'NemesIIS Check', 'OK', 'Information') | Out-Null
        return
    }
    $throttle = 16
    if (-not [int]::TryParse($ui.txtThrottle.Text, [ref]$throttle) -or $throttle -lt 1) { $throttle = 16 }
    $throttle = [Math]::Min($throttle, 64)
    $cred = if ($ui.chkCred.IsChecked) { $state.Credential } else { $null }
    if ($ui.chkCred.IsChecked -and -not $cred) {
        [Windows.MessageBox]::Show('Click "Set..." to enter the credentials, or untick "Use other credentials".', 'NemesIIS Check', 'OK', 'Information') | Out-Null
        return
    }

    $state.Rows.Clear()
    Show-Details $null
    $state.Total = $targets.Count; $state.Done = 0; $state.Started = Get-Date
    $ui.progress.Maximum = $targets.Count; $ui.progress.Value = 0

    $iss = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $state.Pool = [runspacefactory]::CreateRunspacePool(1, $throttle, $iss, $Host)
    $state.Pool.Open()

    foreach ($t in $targets) {
        $isLocal = $t -eq $env:COMPUTERNAME
        $state.Rows.Add((New-PendingRow $t))
        $ps = [powershell]::Create()
        $ps.RunspacePool = $state.Pool
        [void]$ps.AddScript($script:Worker).AddArgument($t).AddArgument($isLocal).AddArgument($path).AddArgument($(if ($isLocal) { $null } else { $cred })).AddArgument([bool]$ui.chkSsl.IsChecked).AddArgument($state.Sync)
        [void]$state.Jobs.Add([pscustomobject]@{ Target = $t; IsLocal = $isLocal; PS = $ps; Handle = $ps.BeginInvoke() })
    }
    Set-Running $true
    $ui.txtStatus.Text = "Checking... 0 of $($targets.Count) done"
    Update-Summary
    $timer.Start()
}

function Stop-Check {
    foreach ($p in @($state.Sync.Processes.Values)) { try { if (-not $p.HasExited) { $p.Kill() } } catch { } }
    foreach ($job in @($state.Jobs)) {
        try { [void]$job.PS.BeginStop($null, $null) } catch { }
        for ($i = 0; $i -lt $state.Rows.Count; $i++) {
            if ($state.Rows[$i].Target -eq $job.Target) {
                $state.Rows[$i] = ConvertTo-Row ([pscustomobject]@{ Target = $job.Target; IsLocal = $job.IsLocal; Json = $null; ExitCode = $null; Seconds = 0; Error = 'Stopped by user.'; ErrorKind = $null })
            }
        }
    }
    Complete-Run 'Stopped'
}

function Export-Results([string]$kind) {
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    if ($kind -eq 'csv') { $dlg.Filter = 'CSV (*.csv)|*.csv'; $dlg.FileName = "nemesiis-$stamp.csv" }
    else { $dlg.Filter = 'JSON (*.json)|*.json'; $dlg.FileName = "nemesiis-$stamp.json" }
    if (-not $dlg.ShowDialog($window)) { return }
    try {
        if ($kind -eq 'csv') {
            $state.Rows | Select-Object Host, Target, Verdict, OS, IIS, W3SVC, AspNetInUse, Reboot, FixKBs,
                @{ n = 'IisFixCVE2026105519'; e = { $_.IisOob } }, Elevated, ExitCode, Checked, Error |
                Export-Csv -LiteralPath $dlg.FileName -NoTypeInformation -Encoding UTF8
        } else {
            $all = @(foreach ($r in $state.Rows) {
                if ($r.Data) { $r.Data | Add-Member -NotePropertyName Target -NotePropertyValue $r.Target -Force -PassThru }
                else { [pscustomobject]@{ Target = $r.Target; Verdict = $r.Verdict; Error = $r.Error } }
            })
            ConvertTo-Json -InputObject $all -Depth 8 | Set-Content -LiteralPath $dlg.FileName -Encoding UTF8
        }
        $ui.txtStatus.Text = "Saved $($dlg.FileName)"
    } catch {
        [Windows.MessageBox]::Show("Export failed: $($_.Exception.Message)", 'NemesIIS Check', 'OK', 'Error') | Out-Null
    }
}

#endregion

#region Events ------------------------------------------------------------------------------------------------------

$ui.btnRun.Add_Click({ Start-Check })
$ui.btnStop.Add_Click({ Stop-Check })
$ui.btnExportCsv.Add_Click({ Export-Results 'csv' })
$ui.btnExportJson.Add_Click({ Export-Results 'json' })
$ui.btnCopyJson.Add_Click({ if ($ui.txtRaw.Text) { [Windows.Clipboard]::SetText($ui.txtRaw.Text) } })
$ui.gridHosts.Add_SelectionChanged({ Show-Details $ui.gridHosts.SelectedItem })
$ui.txtFilter.Add_TextChanged({ $view.Refresh() })
$ui.txtHosts.Add_TextChanged({ Update-HostCount })
$ui.chkLocal.Add_Click({ Update-HostCount; Update-AdminBanner })
$ui.btnClearHosts.Add_Click({ $ui.txtHosts.Clear() })
$ui.chkCred.Add_Click({ $ui.btnCred.IsEnabled = [bool]$ui.chkCred.IsChecked })

$ui.btnBrowse.Add_Click({
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Filter = 'Check-NemesIIS.ps1|Check-NemesIIS.ps1|PowerShell scripts (*.ps1)|*.ps1'
    if ($dlg.ShowDialog($window)) { $ui.txtScript.Text = $dlg.FileName }
})

$ui.btnImport.Add_Click({
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Filter = 'Host lists (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*'
    if (-not $dlg.ShowDialog($window)) { return }
    $lines = Get-Content -LiteralPath $dlg.FileName
    if ($dlg.FileName -like '*.csv') {
        # Take the first column that looks like a host name column, else the first column.
        $csv = Import-Csv -LiteralPath $dlg.FileName
        $col = @($csv[0].PSObject.Properties.Name | Where-Object { $_ -match '^(host|hostname|computer|computername|name|server|fqdn|dnshostname)$' })[0]
        if (-not $col) { $col = @($csv[0].PSObject.Properties.Name)[0] }
        $lines = $csv | ForEach-Object { $_.$col }
    }
    $existing = $ui.txtHosts.Text.TrimEnd()
    $ui.txtHosts.Text = (@($existing) + $lines | Where-Object { $_ }) -join "`r`n"
})

$ui.btnCred.Add_Click({
    $c = Get-Credential -Message 'Account with administrator rights on the remote hosts' -UserName $(if ($state.Credential) { $state.Credential.UserName } else { "$env:USERDOMAIN\" })
    if ($c) { $state.Credential = $c; $ui.txtCredUser.Text = $c.UserName }
})

$ui.btnElevate.Add_Click({
    $exe = (Get-Process -Id $PID).Path
    $argList = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-ScriptPath', "`"$($ui.txtScript.Text)`"")
    $all = Get-TargetList
    $hosts = @($all | Where-Object { $_ -ne $env:COMPUTERNAME })
    if ($hosts) { $argList += '-ComputerName'; $argList += ($hosts -join ',') }
    if (-not $ui.chkLocal.IsChecked) { $argList += '-NoLocal' }
    try { Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs; $window.Close() } catch { }
})

$window.Add_Closing({ if ($state.Jobs.Count) { Stop-Check } })

#endregion

Update-HostCount
Update-AdminBanner
Update-Summary
Show-Details $null
[void]$window.ShowDialog()
