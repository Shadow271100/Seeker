# Windows PowerShell 5.1. Embedded in the signed-in user's client.
# With no explicit operation, only enumerate supported settings.
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$op = $env:SEEKER_ACTION
$key = $env:SEEKER_OPTION
$value = $env:SEEKER_VALUE
$id = [guid]$env:SEEKER_NIC
$nic = $null
try { $nic = Get-NetAdapter -Physical -IncludeHidden | Where-Object { [guid]$_.InterfaceGuid -eq $id } | Select-Object -First 1 } catch { }
$driver = @('*LsoV2IPv4','*LsoV2IPv6','*InterruptModeration','*ReceiveBuffers','*TransmitBuffers','*EEE','PowerSavingMode','EnableGreenEthernet')
function Read-DriverSetting {
    if (!$nic) { throw 'adapter unavailable' }
    Get-NetAdapterAdvancedProperty -Name ([WildcardPattern]::Escape($nic.Name)) -AllProperties |
        Where-Object { $_.RegistryKeyword -in $driver }
}
function Read-Resolvers {
    if (!$nic) { throw 'adapter unavailable' }
    Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4
}
function Read-DnsMode {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'+$id.ToString('B')
    $manual = (Get-ItemProperty -LiteralPath $root -ErrorAction Stop).NameServer
    if ([string]::IsNullOrWhiteSpace($manual)) { return 'dhcp' }
    return ((Read-Resolvers).ServerAddresses -join ',')
}
function Get-PreferredResolvers {
    $servers = @((Read-Resolvers).ServerAddresses)
    if ($servers.Count -lt 2) { return }
    $scores = @()
    foreach ($server in ($servers | Select-Object -First 4)) {
        $times = @()
        foreach ($site in 'ya.ru','speedtest.ru','www.gstatic.com') {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $answers = Resolve-DnsName -Type A -Name $site -Server $server -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
            if (!($answers | Where-Object IPAddress)) { return }
            $times += $watch.Elapsed.TotalMilliseconds
        }
        $scores += ($times | Sort-Object)[1]
    }
    $low = ($scores | Measure-Object -Minimum).Minimum
    if ($low -gt $scores[0]*0.75 -or ($scores[0]-$low) -lt 5) { return }
    $first = $servers[[array]::IndexOf($scores,[double]$low)]
    if ($first -and $first -ne $servers[0]) { (@($first) + @($servers | Where-Object { $_ -ne $first })) -join ',' }
}
function Read-Prefix {
    Get-NetPrefixPolicy | Where-Object Prefix -eq '::ffff:0:0/96' | Select-Object -First 1
}
function Add-Choice($name,$before,$after,$restart=$false) {
    if (![string]::IsNullOrWhiteSpace([string]$before) -and ![string]::IsNullOrWhiteSpace([string]$after) -and [string]$before -ne [string]$after) {
        [pscustomobject]@{ Key=$name; Original=[string]$before; Candidate=[string]$after; Restart=$restart }
    }
}
function Add-EnumChoice($name,$command,$parameter,$current,$targets) {
    try {
        $type=(Get-Command $command -ErrorAction Stop).Parameters[$parameter].ParameterType
        if (!$type.IsEnum) { return }
        $allowed=$type.GetEnumNames()
        if ([string]$current -notin $allowed) { return }
        foreach ($target in $targets) {
            if ($target -in $allowed -and $target -ne [string]$current) {
                Add-Choice $name $current $target
                return
            }
        }
    } catch { }
}
function Get-Choices {
    if (!$nic) { return }
    $escaped=[WildcardPattern]::Escape($nic.Name)
    try {
        $tcp=Get-NetTCPSetting -SettingName Internet -ErrorAction Stop
        if ($tcp.AutoTuningLevelEffective -eq 'Local') {
            Add-EnumChoice Window Set-NetTCPSetting AutoTuningLevelLocal $tcp.AutoTuningLevelLocal @('Normal','Restricted')
        }
        Add-EnumChoice ECN Set-NetTCPSetting EcnCapability $tcp.EcnCapability @('Enabled','Disabled')
        Add-EnumChoice Congestion Set-NetTCPSetting CongestionProvider $tcp.CongestionProvider @('CUBIC','CTCP')
    } catch { }
    $offload=$null
    try { $offload=Get-NetOffloadGlobalSetting -ErrorAction Stop } catch { }
    try {
        if ($offload -and (Get-NetAdapterRss -Name $escaped -ErrorAction Stop).Enabled) {
            Add-EnumChoice RSS Set-NetOffloadGlobalSetting ReceiveSideScaling $offload.ReceiveSideScaling @('Enabled','Disabled')
        }
    } catch { }
    try {
        if ($offload -and (Get-NetAdapterRsc -Name $escaped -ErrorAction Stop).IPv4Enabled) {
            Add-EnumChoice RSC Set-NetOffloadGlobalSetting ReceiveSegmentCoalescing $offload.ReceiveSegmentCoalescing @('Enabled','Disabled')
        }
    } catch { }
    try {
        if (Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '::/0' -ErrorAction Stop) {
            $p=Read-Prefix
            $v6=Get-NetPrefixPolicy | Where-Object Prefix -eq '::/0' | Select-Object -First 1
            if ($null -ne $p.Label -and $null -ne $p.Precedence -and $null -ne $v6.Precedence) {
                $base=[long]$v6.Precedence
                $next=if ([long]$p.Precedence -gt $base) { $base-1 } else { $base+1 }
                if ($next -ge 0 -and $next -le [uint32]::MaxValue) {
                    Add-Choice Family "$($p.Precedence)/$($p.Label)" "$next/$($p.Label)"
                }
            }
        }
    } catch { }
    try {
        if ($op -eq 'profile') {
            $current=Read-DnsMode
            $servers=@((Read-Resolvers).ServerAddresses)
            if ($current -ne 'dhcp') { Add-Choice Dns $current 'dhcp' }
            foreach ($server in ($servers | Select-Object -First 4)) {
                $next=(@($server)+@($servers | Where-Object { $_ -ne $server })) -join ','
                Add-Choice Dns $current $next
            }
        } else {
            $next = Get-PreferredResolvers
            if ($next) { Add-Choice 'Dns' (Read-DnsMode) $next }
        }
    } catch { }
    try { $properties=@(Read-DriverSetting) } catch { return }
    if (!(Get-Command Set-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue) -or
        !(Get-Command Restart-NetAdapter -ErrorAction SilentlyContinue)) { return }
    foreach ($prop in $properties) {
        try {
        $name = $prop.RegistryKeyword
        if ($prop.RegistryValue.Count -ne 1) { continue }
        $v = [string]$prop.RegistryValue[0]
        if ($v -notmatch '^\d{1,7}$') { continue }
        if ($name -in '*ReceiveBuffers','*TransmitBuffers') {
            if ($null -eq $prop.NumericParameterMaxValue -or $null -eq $prop.NumericParameterMinValue) { continue }
            $max = [int]$prop.NumericParameterMaxValue
            $step = [math]::Max(1,[int]$prop.NumericParameterStepValue)
            $target = [int]$v + $step * [math]::Floor(([math]::Min($max,2*[int]$v)-[int]$v)/$step)
            if ($target -eq [int]$v -and $null -ne $prop.NumericParameterMinValue) {
                $min=[int]$prop.NumericParameterMinValue
                $target=[int]$v-$step*[math]::Floor(([int]$v-[math]::Max($min,[int]$v/2))/$step)
            }
            if ($target -gt 0 -and $target -le $max) { Add-Choice $name $v $target $true }
        } elseif ($v -in '0','1' -and $prop.ValidRegistryValues -contains '0' -and $prop.ValidRegistryValues -contains '1') {
            if ($op -eq 'profile' -or $name -like '*LsoV2IPv*' -or $name -eq '*InterruptModeration' -or $v -eq '1') {
                Add-Choice $name $v ([string](1-[int]$v)) $true
            }
        }
        } catch { continue }
    }
}
if ($op -eq 'read') {
    switch ($key) {
        'Window' { [string](Get-NetTCPSetting -SettingName Internet).AutoTuningLevelLocal }
        'ECN' { [string](Get-NetTCPSetting -SettingName Internet).EcnCapability }
        'Congestion' { [string](Get-NetTCPSetting -SettingName Internet).CongestionProvider }
        'RSS' { [string](Get-NetOffloadGlobalSetting).ReceiveSideScaling }
        'RSC' { [string](Get-NetOffloadGlobalSetting).ReceiveSegmentCoalescing }
        'Family' {
            $p=Read-Prefix
            if ($null -eq $p.Precedence -or $null -eq $p.Label) { throw 'policy unavailable' }
            "$($p.Precedence)/$($p.Label)"
        }
        'Dns' { Read-DnsMode }
        default {
            if ($key -notin $driver) { throw 'invalid field' }
            ((Read-DriverSetting | Where-Object RegistryKeyword -eq $key).RegistryValue -join ',')
        }
    }
} elseif ($op -eq 'apply') {
    switch ($key) {
        'Window' { Set-NetTCPSetting -SettingName Internet -AutoTuningLevelLocal $value }
        'ECN' { Set-NetTCPSetting -SettingName Internet -EcnCapability $value }
        'Congestion' { Set-NetTCPSetting -SettingName Internet -CongestionProvider $value }
        'RSS' { Set-NetOffloadGlobalSetting -ReceiveSideScaling $value }
        'RSC' { Set-NetOffloadGlobalSetting -ReceiveSegmentCoalescing $value }
        'Family' {
            if ($value -notmatch '^(\d+)/(\d+)$') { throw 'invalid prefix' }
            $priority=[uint32]$Matches[1]
            $label=[uint32]$Matches[2]
            if ((Read-Prefix).Label -ne $label) { throw 'prefix changed' }
            & (Join-Path ([Environment]::SystemDirectory) 'netsh.exe') interface ipv6 set prefixpolicy '::ffff:0:0/96' $priority $label store=active | Out-Null
            if ($LASTEXITCODE) { throw 'prefix rejected' }
        }
        'Dns' {
            $entry = Read-Resolvers
            if ($value -eq 'dhcp') { Set-DnsClientServerAddress -InputObject $entry -ResetServerAddresses }
            else {
                $next = $value.Split(',')
                if (Compare-Object @($entry.ServerAddresses) $next) { throw 'resolver list changed' }
                Set-DnsClientServerAddress -InputObject $entry -ServerAddresses $next
            }
        }
        default {
            if ($key -notin $driver -or $value -notmatch '^\d{1,7}$') { throw 'invalid field' }
            $prop = Read-DriverSetting | Where-Object RegistryKeyword -eq $key
            if (!$prop) { throw 'field unavailable' }
            Set-NetAdapterAdvancedProperty -InputObject $prop -RegistryValue $value -NoRestart
            Restart-NetAdapter -InputObject $nic -Confirm:$false
            for ($n=0; $n -lt 20; $n++) {
                Start-Sleep -Seconds 1
                if (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -AddressState Preferred -ErrorAction SilentlyContinue) { break }
            }
        }
    }
} else {
    ConvertTo-Json -InputObject @(Get-Choices) -Compress
}
