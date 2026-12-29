#!/usr/bin/env powershell

param(
    [Parameter(Position = 0)]
    [ValidateSet("bootstrap", "service", "service-health", "dex", "dex-health", "admin-ui", "admin-ui-health", "automation-token", "service-client-token", "service-client-secret", "print-initial-password", "rotate-initial-password", "set-initial-password", "forget-initial-password", "add-user", "delete-user")]
    [string]$Action = "",
    [Parameter(Position = 1)]
    [string]$Username = "",
    [Parameter(Position = 2)]
    [string]$Role = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$AppMeshRoot = if ($env:APPMESH_HOME) {
    [System.IO.Path]::GetFullPath($env:APPMESH_HOME)
} else {
    [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
}
$rawWorkDir = ""
if ($env:APPMESH_WORK_DIR -and $env:APPMESH_WORK_DIR.Trim()) {
    $rawWorkDir = $env:APPMESH_WORK_DIR.Trim()
} elseif ($env:APPMESH_BaseConfig_WorkingDirectory -and $env:APPMESH_BaseConfig_WorkingDirectory.Trim()) {
    $rawWorkDir = $env:APPMESH_BaseConfig_WorkingDirectory.Trim()
}
$AppMeshWorkDir = if (-not $rawWorkDir) {
    Join-Path $AppMeshRoot "work"
} elseif ([System.IO.Path]::IsPathRooted($rawWorkDir)) {
    [System.IO.Path]::GetFullPath($rawWorkDir)
} else {
    [System.IO.Path]::GetFullPath((Join-Path $AppMeshRoot $rawWorkDir))
}
$AuthStateDir = Join-Path $AppMeshWorkDir "auth"
$AuthSecretDir = Join-Path $AuthStateDir "secrets"
$AuthStackConfig = Join-Path $AppMeshWorkDir "config\auth-stack.yaml"
if (-not (Test-Path -LiteralPath $AuthStackConfig -PathType Leaf)) {
    $AuthStackConfig = Join-Path $AppMeshRoot "config\auth-stack.yaml"
}
$OidcConfig = Join-Path $AppMeshWorkDir "config\oidc.yaml"
if (-not (Test-Path -LiteralPath $OidcConfig -PathType Leaf)) {
    $OidcConfig = Join-Path $AppMeshRoot "config\oidc.yaml"
}
$DaemonConfig = Join-Path $AppMeshWorkDir "config\config.yaml"
if (-not (Test-Path -LiteralPath $DaemonConfig -PathType Leaf)) {
    $DaemonConfig = Join-Path $AppMeshRoot "config\config.yaml"
}
$DexConfigTemplate = Join-Path $AppMeshRoot "config\dex.yaml"
$DexRuntimeDir = Join-Path $AuthStateDir "dex"
$DexRuntimeConfig = Join-Path $DexRuntimeDir "dex.yaml"
$AdminCredentials = Join-Path $AuthSecretDir "initial-admin-credentials"
$AdminMarker = Join-Path $AuthSecretDir "dex-initial-admin-initialized"
$GuestCredentials = Join-Path $AuthSecretDir "initial-viewer-credentials"
$GuestMarker = Join-Path $AuthSecretDir "dex-initial-guest-initialized"
$AutomationClientFile = Join-Path $AuthSecretDir "automation-client"
$ContainerAgentClientFile = Join-Path $AuthSecretDir "container-agent-client"
$DigitalHumanClientFile = Join-Path $AuthSecretDir "digital-human-client"
$AuthorizationTemplate = Join-Path $AppMeshRoot "config\authorization.yaml"
$AuthorizationRuntime = Join-Path $AppMeshWorkDir "config\authorization.yaml"
$PasshashHelper = Join-Path $AppMeshRoot "bin\passhash.exe"
$DexExecutable = Join-Path $AppMeshRoot "bin\dex.exe"
$AdminUiExecutable = Join-Path $AppMeshRoot "bin\dexuser.exe"
$AuthTlsDir = Join-Path $AppMeshWorkDir "ssl"
$AuthTlsReadDir = $AuthTlsDir
if (-not (Test-Path -LiteralPath (Join-Path $AuthTlsDir "server.pem") -PathType Leaf) -and
    (Test-Path -LiteralPath (Join-Path $AppMeshRoot "ssl\server.pem") -PathType Leaf)) {
    $AuthTlsReadDir = Join-Path $AppMeshRoot "ssl"
}
$GrpcTlsCert = Join-Path $AuthTlsReadDir "server.pem"
$GrpcTlsKey = Join-Path $AuthTlsReadDir "server-key.pem"
$GrpcTlsClientCA = Join-Path $AuthTlsReadDir "ca.pem"
$GrpcClientCert = Join-Path $AuthTlsReadDir "client.pem"
$GrpcClientKey = Join-Path $AuthTlsReadDir "client-key.pem"

$AdminEmail = "admin@appmesh.local"
$AdminUsername = "admin"
$AdminUserId = "2d1c8c38-3898-4c89-a78b-3caa42f203c1"
$GuestEmail = "guest@appmesh.local"
$GuestUsername = "guest"
$GuestUserId = "93ad39b4-eb6f-4945-97a1-3366451867fb"
$GuestSubject = "CiQ5M2FkMzliNC1lYjZmLTQ5NDUtOTdhMS0zMzY2NDUxODY3ZmISBWxvY2Fs"
$AutomationClientId = "appmesh-automation"
$AutomationSubject = "ChJhcHBtZXNoLWF1dG9tYXRpb24"
$AutomationRole = "appmesh-maintenance"
$ContainerAgentClientId = "appmesh-container-agent"
$ContainerAgentSubject = "ChdhcHBtZXNoLWNvbnRhaW5lci1hZ2VudA"
$ContainerAgentRole = "appmesh-agent"
$DigitalHumanClientId = "appmesh-digital-human"
$DigitalHumanSubject = "ChVhcHBtZXNoLWRpZ2l0YWwtaHVtYW4"
$DigitalHumanRole = "digital-human"

function Fail {
    param([string]$Message)
    [Console]::Error.WriteLine($Message)
    exit 1
}

function Assert-PlainFile {
    param([string]$Path, [string]$Description)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description does not exist: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Description must not be a reparse point: $Path"
    }
}

function Protect-PrivatePath {
    param([string]$Path, [switch]$Directory)
    $grant = if ($Directory) { "(OI)(CI)F" } else { "F" }
    $icaclsArgs = @($Path, "/inheritance:r", "/grant:r", "*S-1-5-18:$grant", "*S-1-5-32-544:$grant")
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $currentSid = if ($identity -and $identity.User) { $identity.User.Value } else { "" }
    if ($currentSid -and $currentSid -notin @("S-1-5-18", "S-1-5-32-544")) {
        $icaclsArgs += "*${currentSid}:$grant"
    }
    & icacls.exe @icaclsArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "failed to protect authentication state path: $Path"
    }
}

function Ensure-PrivateDirectory {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (-not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "authentication state directory must be a plain directory: $Path"
        }
    } else {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    Protect-PrivatePath -Path $Path -Directory
}

function Write-PrivateText {
    param([string]$Path, [string]$Content)
    $directory = Split-Path -Parent $Path
    Ensure-PrivateDirectory $directory
    $temporary = Join-Path $directory ("." + [System.IO.Path]::GetFileName($Path) + "." + [Guid]::NewGuid().ToString("N"))
    try {
        [System.IO.File]::WriteAllText($temporary, $Content, (New-Object System.Text.UTF8Encoding($false)))
        Protect-PrivatePath $temporary
        if (Test-Path -LiteralPath $Path) {
            Assert-PlainFile $Path "authentication state file"
            # [System.IO.File]::Replace with a $null backup throws "The path is
            # not of a legal form" under Windows PowerShell 5.1; Move-Item -Force
            # overwrites atomically on the same volume, like mv -f on POSIX.
            Move-Item -LiteralPath $temporary -Destination $Path -Force
        } else {
            [System.IO.File]::Move($temporary, $Path)
        }
        Protect-PrivatePath $Path
    } finally {
        if (Test-Path -LiteralPath $temporary) {
            Remove-Item -LiteralPath $temporary -Force
        }
    }
}

function Read-KeyValueFile {
    param([string]$Path)
    Assert-PlainFile $Path "credential file"
    $result = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        $separator = $line.IndexOf('=')
        if ($separator -gt 0) {
            $result[$line.Substring(0, $separator)] = $line.Substring($separator + 1)
        }
    }
    return $result
}

function Get-YamlScalar {
    param([string]$Path, [string]$Field, [string]$Fallback)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $Fallback
    }
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line -match ('^\s*' + [regex]::Escape($Field) + '\s*:\s*(.*?)\s*$')) {
            $value = $Matches[1].Trim()
            if (($value.StartsWith('"') -and $value.EndsWith('"')) -or
                ($value.StartsWith("'") -and $value.EndsWith("'"))) {
                $value = $value.Substring(1, $value.Length - 2)
            }
            if ($value) { return $value }
        }
    }
    return $Fallback
}

function Get-EnvironmentOrYaml {
    param([string]$EnvironmentName, [string]$Path, [string]$Field, [string]$Fallback)
    $value = [Environment]::GetEnvironmentVariable($EnvironmentName)
    if ($value) { return $value }
    return Get-YamlScalar -Path $Path -Field $Field -Fallback $Fallback
}

function Get-AuthEnvironmentOrYaml {
    param(
        [string]$EnvironmentName,
        [string]$Path,
        [string]$Field,
        [string]$Fallback
    )
    $value = [Environment]::GetEnvironmentVariable($EnvironmentName)
    if ($value) { return $value }
    $value = Get-YamlScalar -Path $Path -Field $Field -Fallback ""
    if ($value) { return $value }
    return $Fallback
}

function New-SecureHex {
    param([int]$ByteCount)
    $bytes = New-Object byte[] $ByteCount
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
        return ([BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        $generator.Dispose()
    }
}

function Get-PasswordHash {
    param([string]$Password)
    Assert-PlainFile $PasshashHelper "passhash helper"
    # The helper trims one trailing '\n' then one '\r' (passhash/src/main.rs);
    # PowerShell's native pipe appends exactly one CRLF, so the manual "`n"
    # would leave a stray newline in the hashed password and break logins.
    $hash = ($Password | & $PasshashHelper) -join ""
    if ($LASTEXITCODE -ne 0 -or $hash -notmatch '^\$2[aby]\$10\$[./A-Za-z0-9]{53}$') {
        throw "passhash helper returned an invalid bcrypt hash"
    }
    return $hash
}

function Write-InitialCredential {
    param(
        [string]$Path,
        [string]$Email,
        [string]$Username,
        [string]$UserId,
        [string]$Password
    )
    $hash = Get-PasswordHash $Password
    $lines = @(
        "username=$Username",
        "email=$Email",
        "user_id=$UserId",
        "password_hash=$hash"
    )
    Write-PrivateText -Path $Path -Content (($lines -join "`n") + "`n")
    $hash = $null
}

function Assert-InitialCredential {
    param([string]$Path, [string]$Email, [string]$Username, [string]$UserId, [string]$Label)
    $credential = Read-KeyValueFile $Path
    if ($credential.email -ne $Email -or $credential.username -ne $Username -or $credential.user_id -ne $UserId -or
        $credential.password_hash -notmatch '^\$2[aby]\$10\$[./A-Za-z0-9]{53}$') {
        throw "The initial $Label credential is invalid"
    }
}

function Ensure-InitialCredential {
    param([string]$Path, [string]$Marker, [string]$Email, [string]$Username, [string]$UserId, [string]$Label)
    if (Test-Path -LiteralPath $Path) {
        Assert-InitialCredential $Path $Email $Username $UserId $Label
        if (-not (Test-Path -LiteralPath $Marker)) { Write-PrivateText $Marker "initialized`n" }
        return
    }
    if (Test-Path -LiteralPath $Marker) {
        throw "The initial $Label credential was removed. rotate-initial-password can create an administrator replacement."
    }
    $password = New-SecureHex 24
    try {
        Write-InitialCredential $Path $Email $Username $UserId $password
        Write-PrivateText $Marker "initialized`n"
    } finally {
        $password = $null
    }
}

function Ensure-ServiceClientFile {
    param([string]$Path, [string]$ClientId, [string]$Label)
    if (Test-Path -LiteralPath $Path) {
        $credential = Read-KeyValueFile $Path
        if ($credential.client_id -ne $ClientId -or $credential.secret -notmatch '^[0-9a-f]{64}$') {
            throw "$Label client credential is invalid"
        }
        return
    }
    $secret = New-SecureHex 32
    try {
        Write-PrivateText $Path "client_id=$ClientId`nsecret=$secret`n"
    } finally {
        $secret = $null
    }
}

function Ensure-ServiceClients {
    Ensure-ServiceClientFile $AutomationClientFile $AutomationClientId "automation"
    Ensure-ServiceClientFile $ContainerAgentClientFile $ContainerAgentClientId "container-agent"
    Ensure-ServiceClientFile $DigitalHumanClientFile $DigitalHumanClientId "digital-human"
}

function Write-ServiceClientSecret {
    param([string]$ClientId)
    Assert-BuiltinOwner
    $path = switch ($ClientId) {
        $AutomationClientId { $AutomationClientFile }
        $ContainerAgentClientId { $ContainerAgentClientFile }
        $DigitalHumanClientId { $DigitalHumanClientFile }
        default { throw "usage: appmesh-auth.ps1 service-client-secret {appmesh-automation|appmesh-container-agent|appmesh-digital-human}" }
    }
    Assert-PlainFile $path "service client credential file"
    [Console]::Out.Write(([System.IO.File]::ReadAllText($path)))
}

function Get-StablePrincipalId {
    param([string]$Issuer, [string]$Subject)
    $issuerBytes = [System.Text.Encoding]::UTF8.GetBytes($Issuer)
    $subjectBytes = [System.Text.Encoding]::UTF8.GetBytes($Subject)
    $material = New-Object byte[] ($issuerBytes.Length + 1 + $subjectBytes.Length)
    [Array]::Copy($issuerBytes, 0, $material, 0, $issuerBytes.Length)
    [Array]::Copy($subjectBytes, 0, $material, $issuerBytes.Length + 1, $subjectBytes.Length)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return "oidc:" + ([BitConverter]::ToString($sha.ComputeHash($material))).Replace("-", "").ToLowerInvariant()
    } finally {
        [Array]::Clear($material, 0, $material.Length)
        $sha.Dispose()
    }
}

function ConvertTo-YamlSingleQuotedScalar {
    param([string]$Value)
    if ($Value.Contains("`r") -or $Value.Contains("`n")) {
        throw "Authentication configuration values must not contain newlines"
    }
    return "'" + $Value.Replace("'", "''") + "'"
}

function ConvertFrom-YamlScalar {
    param([string]$Value)
    $trimmed = $Value.Trim()
    if ($trimmed.Length -ge 2 -and
        (($trimmed.StartsWith("'") -and $trimmed.EndsWith("'")) -or
         ($trimmed.StartsWith('"') -and $trimmed.EndsWith('"')))) {
        return $trimmed.Substring(1, $trimmed.Length - 2)
    }
    return $trimmed
}

function Repair-GuestPrincipal {
    param(
        [System.Collections.Generic.List[string]]$Lines,
        [string]$GuestId,
        [string]$Issuer,
        [string]$IssuerYaml
    )
    $guestIndex = $Lines.IndexOf("    ${GuestId}:")
    if ($guestIndex -lt 0) { return }
    $end = $guestIndex + 1
    while ($end -lt $Lines.Count -and ($Lines[$end] -match '^ {6}' -or $Lines[$end] -eq '')) { $end++ }

    $seen = @{}
    $roles = [System.Collections.Generic.List[string]]::new()
    $extras = [System.Collections.Generic.List[string]]::new()
    $inRoles = $false
    $kindOk = $false
    $issuerOk = $false
    $subjectOk = $false
    $displayOk = $false
    $emailOk = $false
    $statusOk = $false
    $execOk = $false
    $roleOk = $false

    for ($i = $guestIndex + 1; $i -lt $end; $i++) {
        $line = $Lines[$i]
        if ($line -eq '') { continue }
        if ($line -match '^ {6}#') { $extras.Add($line); continue }
        $fieldText = $line.Substring(6)
        if ($inRoles -and $fieldText -match '^\s*-\s*(.+?)\s*$') {
            $roleName = ConvertFrom-YamlScalar $Matches[1]
            if ($roleName) {
                if ($roleName -eq 'appmesh-viewer') { $roleOk = $true }
                if (-not ($roles -contains $roleName)) { [void]$roles.Add($roleName) }
            }
            continue
        }
        if ($fieldText -notmatch '^([^:]+):\s*(.*)$') { $extras.Add($line); continue }
        $key = $Matches[1].Trim()
        $value = $Matches[2]
        if ($seen.ContainsKey($key)) { $seen[$key]++ } else { $seen[$key] = 1 }
        switch ($key) {
            'kind' { $kindOk = ((ConvertFrom-YamlScalar $value) -eq 'user'); $inRoles = $false }
            'issuer' { $issuerOk = ((ConvertFrom-YamlScalar $value) -eq $Issuer); $inRoles = $false }
            'subject' { $subjectOk = ((ConvertFrom-YamlScalar $value) -eq $GuestSubject); $inRoles = $false }
            'display_name' { $displayOk = ((ConvertFrom-YamlScalar $value) -eq $GuestUsername); $inRoles = $false }
            'email' { $emailOk = ((ConvertFrom-YamlScalar $value) -eq $GuestEmail); $inRoles = $false }
            'status' { $statusOk = ((ConvertFrom-YamlScalar $value) -eq 'active'); $inRoles = $false }
            'execution_user' { $execOk = ((ConvertFrom-YamlScalar $value) -eq ''); $inRoles = $false }
            'roles' {
                $trimmed = $value.Trim()
                if ($trimmed.StartsWith('[') -and $trimmed.EndsWith(']')) {
                    $inner = $trimmed.Substring(1, $trimmed.Length - 2)
                    foreach ($part in $inner.Split(',')) {
                        $roleName = ConvertFrom-YamlScalar $part
                        if ($roleName) {
                            if ($roleName -eq 'appmesh-viewer') { $roleOk = $true }
                            if (-not ($roles -contains $roleName)) { [void]$roles.Add($roleName) }
                        }
                    }
                    $inRoles = $false
                } else {
                    $inRoles = $true
                }
            }
            default { $extras.Add($line); $inRoles = $false }
        }
    }

    $complete = $kindOk -and $issuerOk -and $subjectOk -and $displayOk -and
        $emailOk -and $statusOk -and $execOk -and $roleOk
    foreach ($key in $seen.Keys) {
        if ($seen[$key] -gt 1) { $complete = $false }
    }
    if ($complete) { return }

    if (-not ($roles -contains 'appmesh-viewer')) { [void]$roles.Add('appmesh-viewer') }
    $guestNameYaml = ConvertTo-YamlSingleQuotedScalar $GuestUsername
    $guestEmailYaml = ConvertTo-YamlSingleQuotedScalar $GuestEmail
    $replacement = [System.Collections.Generic.List[string]]::new()
    $replacement.Add("      kind: user")
    $replacement.Add("      issuer: $IssuerYaml")
    $replacement.Add("      subject: $GuestSubject")
    $replacement.Add("      display_name: $guestNameYaml")
    $replacement.Add("      email: $guestEmailYaml")
    $replacement.Add("      status: active")
    $replacement.Add("      execution_user: `"`"")
    if ($roles.Count -eq 0) {
        $replacement.Add("      roles: []")
    } else {
        $replacement.Add("      roles:")
        foreach ($roleName in $roles) { $replacement.Add("        - $roleName") }
    }
    foreach ($extra in $extras) { $replacement.Add($extra) }

    $Lines.RemoveRange($guestIndex + 1, $end - $guestIndex - 1)
    $Lines.InsertRange($guestIndex + 1, $replacement)
}

function Seed-BuiltinPrincipals {
    Assert-PlainFile $AuthorizationTemplate "authorization template"
    $issuer = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_ISSUER" $OidcConfig "issuer" "http://127.0.0.1:6065/auth"
    $automationId = Get-StablePrincipalId $issuer $AutomationSubject
    $containerId = Get-StablePrincipalId $issuer $ContainerAgentSubject
    $digitalId = Get-StablePrincipalId $issuer $DigitalHumanSubject
    $guestId = Get-StablePrincipalId $issuer $GuestSubject
    $guestEnabled = Test-GuestEnabled
    $source = if (Test-Path -LiteralPath $AuthorizationRuntime) { $AuthorizationRuntime } else { $AuthorizationTemplate }
    Assert-PlainFile $source "authorization policy"
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.AddRange([System.IO.File]::ReadAllLines($source))
    $retiredIds = [System.Collections.Generic.List[string]]::new()
    if (-not $guestEnabled) { $retiredIds.Add($guestId) }
    if ($issuer -ne "http://127.0.0.1:6065/auth") {
        $retiredIds.Add((Get-StablePrincipalId "http://127.0.0.1:6065/auth" $GuestSubject))
    }
    foreach ($retiredId in $retiredIds) {
        $retiredIndex = $lines.IndexOf("    ${retiredId}:")
        if ($retiredIndex -ge 0) {
            $end = $retiredIndex + 1
            while ($end -lt $lines.Count -and ($lines[$end] -match '^ {6}' -or $lines[$end] -eq '')) { $end++ }
            $start = $retiredIndex
            while ($start -gt 0 -and $lines[$start - 1] -match '^ {4}#') { $start-- }
            $lines.RemoveRange($start, $end - $start)
        }
    }
    $text = $lines -join "`n"
    $issuerYaml = ConvertTo-YamlSingleQuotedScalar $issuer

    foreach ($serviceClient in @(
        @($automationId, $AutomationSubject, $AutomationRole),
        @($containerId, $ContainerAgentSubject, $ContainerAgentRole),
        @($digitalId, $DigitalHumanSubject, $DigitalHumanRole)
    )) {
        $text = $lines -join "`n"
        if ($text -notmatch ('(?m)^\s{4}' + [regex]::Escape($serviceClient[0]) + ':\s*$')) {
            $index = $lines.IndexOf("  principals:")
            if ($index -lt 0) { throw "authorization policy has no principals section" }
            $block = [string[]]@(
                "    $($serviceClient[0]):", "      kind: service", "      issuer: $issuerYaml",
                "      subject: $($serviceClient[1])", "      status: active", "      execution_user: `"`"",
                "      roles: [$($serviceClient[2])]", ""
            )
            $lines.InsertRange($index + 1, $block)
        }
    }
    foreach ($roleEntry in @(
        @($AutomationRole, @("app-control", "app-manage-all", "app-view-all", "config-view", "host-resource-view")),
        @($ContainerAgentRole, @("app-delete", "app-output-view", "app-run-async", "app-view")),
        @($DigitalHumanRole, @("app-run-task", "app-view", "app-output-view"))
    )) {
        $inRoles = $false
        $foundRole = $false
        foreach ($line in $lines) {
            if ($line -eq "  roles:") { $inRoles = $true; continue }
            if ($inRoles -and $line -match '^  [^ ]') { $inRoles = $false }
            if ($inRoles -and $line -eq "    $($roleEntry[0]):") { $foundRole = $true; break }
        }
        if (-not $foundRole) {
            $rolesIndex = $lines.IndexOf("  roles:")
            if ($rolesIndex -lt 0) { throw "authorization policy has no roles section" }
            $insert = [System.Collections.Generic.List[string]]::new()
            $insert.Add("    $($roleEntry[0]):")
            foreach ($permission in $roleEntry[1]) { $insert.Add("      - $permission") }
            $lines.InsertRange($rolesIndex + 1, $insert)
        }
    }
    $text = $lines -join "`n"
    if ($guestEnabled) {
        if ($text -notmatch ('(?m)^\s{4}' + [regex]::Escape($guestId) + ':\s*$')) {
            $index = $lines.IndexOf("  principals:")
            $guestNameYaml = ConvertTo-YamlSingleQuotedScalar $GuestUsername
            $guestEmailYaml = ConvertTo-YamlSingleQuotedScalar $GuestEmail
            $block = [string[]]@(
                "    ${guestId}:", "      kind: user", "      issuer: $issuerYaml",
                "      subject: $GuestSubject", "      display_name: $guestNameYaml", "      email: $guestEmailYaml",
                "      status: active", "      execution_user: `"`"",
                "      roles: [appmesh-viewer]", ""
            )
            $lines.InsertRange($index + 1, $block)
        } else {
            Repair-GuestPrincipal -Lines $lines -GuestId $guestId -Issuer $issuer -IssuerYaml $issuerYaml
        }
    }
    Write-PrivateText $AuthorizationRuntime (($lines -join "`n") + "`n")
}

function Initialize-AuthState {
    Ensure-PrivateDirectory $AuthStateDir
    Ensure-PrivateDirectory $AuthSecretDir
    Ensure-PrivateDirectory $DexRuntimeDir
    Ensure-InitialCredential $AdminCredentials $AdminMarker $AdminEmail $AdminUsername $AdminUserId "administrator"
    if (Test-GuestEnabled) {
        Ensure-InitialCredential $GuestCredentials $GuestMarker $GuestEmail $GuestUsername $GuestUserId "guest"
    } else {
        foreach ($path in @($GuestCredentials, $GuestMarker)) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        }
    }
    Ensure-ServiceClients
    Seed-BuiltinPrincipals
    $ready = Join-Path $AuthStateDir "bootstrap.ready"
    if (-not (Test-Path -LiteralPath $ready)) { Write-PrivateText $ready "ready`n" }
}

function Get-WebRedirectUri {
    $browserEntry = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_BROWSER_ENTRY" $OidcConfig "browser_entry" ""
    if (-not $browserEntry) {
        $address = Get-EnvironmentOrYaml "APPMESH_REST_RestListenAddress" $DaemonConfig "RestListenAddress" "127.0.0.1"
        $port = Get-EnvironmentOrYaml "APPMESH_REST_RestListenPort" $DaemonConfig "RestListenPort" "6060"
        $browserEntry = "https://${address}:${port}"
    }
    $schemeSeparator = $browserEntry.IndexOf("://")
    if ($schemeSeparator -lt 1) {
        throw "browser_entry must be an absolute http(s) URL: $browserEntry"
    }
    $rest = $browserEntry.Substring($schemeSeparator + 3)
    $end = $rest.IndexOfAny([char[]]@("/", "?", "#"))
    if ($end -ge 0) { $rest = $rest.Substring(0, $end) }
    return $browserEntry.Substring(0, $schemeSeparator + 3) + $rest + "/oauth/callback"
}

function Render-DexConfig {
    Assert-PlainFile $DexConfigTemplate "authentication configuration template"
    $admin = Read-KeyValueFile $AdminCredentials
    $guestEnabled = Test-GuestEnabled
    $guest = if ($guestEnabled) { Read-KeyValueFile $GuestCredentials } else { @{ password_hash = "" } }
    $automation = Read-KeyValueFile $AutomationClientFile
    $containerAgent = Read-KeyValueFile $ContainerAgentClientFile
    $digitalHuman = Read-KeyValueFile $DigitalHumanClientFile
    $issuer = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_ISSUER" $OidcConfig "issuer" "http://127.0.0.1:6065/auth"
    $listen = Get-EnvironmentOrYaml "APPMESH_AUTH_LISTEN" $AuthStackConfig "listen" "127.0.0.1:6065"
    $telemetry = Get-EnvironmentOrYaml "APPMESH_AUTH_TELEMETRY_LISTEN" $AuthStackConfig "telemetry_listen" "127.0.0.1:6066"
    $webRedirectUri = Get-WebRedirectUri

    $content = [System.IO.File]::ReadAllText($DexConfigTemplate)
    $webTls = $listen -notmatch '^(127\.0\.0\.1|localhost|\[::1\]):'
    if ($webTls) {
        foreach ($file in @($GrpcTlsCert, $GrpcTlsKey)) {
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
                throw "A non-loopback APPMESH_AUTH_LISTEN requires TLS material: $file"
            }
        }
        if ($issuer -match '^http://' -and $issuer -notmatch '^http://(127\.0\.0\.1|localhost|\[::1\]):') {
            throw "The OIDC issuer must use https when Dex listens on a non-loopback address: $issuer"
        }
        $content = $content.Replace("  http: __APPMESH_AUTH_LISTEN__", "  https: __APPMESH_AUTH_LISTEN__`r`n  tlsCert: __APPMESH_AUTH_TLS_CERT__`r`n  tlsKey: __APPMESH_AUTH_TLS_KEY__")
    }
    $refreshToken = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_REFRESH_TOKEN" $OidcConfig "refresh_token" "true"
    $refreshTokenDisabled = $false
    if ($refreshToken -match '^(?i)(0|false|off|disabled)$') {
        $refreshTokenDisabled = $true
    }
    elseif ($refreshToken -notmatch '^(?i)(1|true)$') {
        throw "APPMESH_AUTH_REFRESH_TOKEN must be true or false"
    }
    if ($refreshTokenDisabled) {
        $updated = $content -replace '(?m)^  grantTypes: \["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code", "client_credentials"\]\r?$', '  grantTypes: ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code", "client_credentials"]'
        if ($updated -eq $content) { throw "The authentication configuration template grantTypes line does not match; cannot drop the refresh_token grant" }
        $content = $updated
    }
    $refreshMaxLifetime = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_REFRESH_TOKEN_MAX_LIFETIME" $OidcConfig "refresh_token_max_lifetime" "168h"
    if ($refreshMaxLifetime -notmatch '^[0-9]+(s|m|h)$') {
        throw "APPMESH_AUTH_REFRESH_TOKEN_MAX_LIFETIME must be a duration like 30m or 168h"
    }
    if ($refreshMaxLifetime -ne "168h") {
        $renderedLifetime = ConvertTo-YamlSingleQuotedScalar $refreshMaxLifetime
        $updated = $content -replace '(?m)^    absoluteLifetime: 168h\r?$', "    absoluteLifetime: $renderedLifetime"
        if ($updated -eq $content) { throw "The authentication configuration template absoluteLifetime line does not match; cannot set the refresh-token maximum lifetime" }
        $content = $updated
    }
    if ($guestEnabled) {
        $content = $content -replace "(?m)^# __APPMESH_AUTH_GUEST_BEGIN__\r?\n", ""
        $content = $content -replace "(?m)^# __APPMESH_AUTH_GUEST_END__\r?\n", ""
    } else {
        $content = $content -replace "(?ms)^# __APPMESH_AUTH_GUEST_BEGIN__\r?\n.*?^# __APPMESH_AUTH_GUEST_END__\r?\n", ""
    }
    $grpcEnabled = (-not (Test-AdminUiDisabled)) -and
        (Test-Path -LiteralPath $GrpcTlsCert -PathType Leaf) -and
        (Test-Path -LiteralPath $GrpcTlsKey -PathType Leaf) -and
        (Test-Path -LiteralPath $GrpcTlsClientCA -PathType Leaf)
    if ($grpcEnabled) {
        $content = $content -replace "(?m)^# __APPMESH_AUTH_GRPC_BEGIN__\r?\n", ""
        $content = $content -replace "(?m)^# __APPMESH_AUTH_GRPC_END__\r?\n", ""
    } else {
        $content = $content -replace "(?ms)^# __APPMESH_AUTH_GRPC_BEGIN__\r?\n.*?^# __APPMESH_AUTH_GRPC_END__\r?\n", ""
    }
    $grpcListen = if ($env:APPMESH_AUTH_GRPC_LISTEN) { $env:APPMESH_AUTH_GRPC_LISTEN } else { "127.0.0.1:6067" }
    if ($grpcEnabled -and $grpcListen -notmatch '^(127\.0\.0\.1|localhost|\[::1\]):') {
        throw "APPMESH_AUTH_GRPC_LISTEN must bind to loopback (127.0.0.1, localhost, or [::1]): $grpcListen"
    }
    $replacements = [ordered]@{
        "__APPMESH_AUTH_ISSUER__" = $issuer
        "__APPMESH_AUTH_LISTEN__" = $listen
        "__APPMESH_AUTH_TELEMETRY_LISTEN__" = $telemetry
        # Same location as appmesh-auth.sh (work/auth/dex/dex.db): the dex
        # build stores SQLite here through the pure-Go modernc.org/sqlite
        # driver, so identities and refresh tokens survive restarts.
        "__APPMESH_AUTH_STORAGE_PATH__" = (Join-Path $DexRuntimeDir "dex.db")
        "__APPMESH_AUTH_WEB_CALLBACK__" = $webRedirectUri
        "__APPMESH_AUTH_INITIAL_ADMIN_EMAIL__" = $AdminEmail
        "__APPMESH_AUTH_INITIAL_ADMIN_PASSWORD_HASH__" = $admin.password_hash
        "__APPMESH_AUTH_INITIAL_ADMIN_USERNAME__" = $AdminUsername
        "__APPMESH_AUTH_INITIAL_ADMIN_USER_ID__" = $AdminUserId
        "__APPMESH_AUTH_INITIAL_GUEST_EMAIL__" = $GuestEmail
        "__APPMESH_AUTH_INITIAL_GUEST_PASSWORD_HASH__" = $guest.password_hash
        "__APPMESH_AUTH_INITIAL_GUEST_USERNAME__" = $GuestUsername
        "__APPMESH_AUTH_INITIAL_GUEST_USER_ID__" = $GuestUserId
        "__APPMESH_AUTH_AUTOMATION_SECRET__" = $automation.secret
        "__APPMESH_AUTH_CONTAINER_AGENT_SECRET__" = $containerAgent.secret
        "__APPMESH_AUTH_DIGITAL_HUMAN_SECRET__" = $digitalHuman.secret
    }
    if ($webTls) {
        $replacements["__APPMESH_AUTH_TLS_CERT__"] = $GrpcTlsCert
        $replacements["__APPMESH_AUTH_TLS_KEY__"] = $GrpcTlsKey
    }
    if ($grpcEnabled) {
        $replacements["__APPMESH_AUTH_GRPC_LISTEN__"] = $grpcListen
        $replacements["__APPMESH_AUTH_GRPC_TLS_CERT__"] = $GrpcTlsCert
        $replacements["__APPMESH_AUTH_GRPC_TLS_KEY__"] = $GrpcTlsKey
        $replacements["__APPMESH_AUTH_GRPC_TLS_CLIENT_CA__"] = $GrpcTlsClientCA
    }
    foreach ($marker in $replacements.Keys) {
        $content = $content.Replace($marker, (ConvertTo-YamlSingleQuotedScalar ([string]$replacements[$marker])))
    }

    if ($content.Contains("__APPMESH_")) { throw "The authentication configuration template contains an unresolved marker" }
    Write-PrivateText $DexRuntimeConfig $content
}

function Get-AuthMode {
    if ($env:APPMESH_AUTH_MODE) { return $env:APPMESH_AUTH_MODE }
    return "builtin"
}

function Get-AuthRole {
    return Get-EnvironmentOrYaml "APPMESH_AUTH_ROLE" $AuthStackConfig "role" "standalone"
}

function Test-AuthOwner {
    $role = Get-AuthRole
    if ($role -notin @("standalone", "owner", "follower")) { throw "invalid AuthStack.role" }
    return $role -in @("standalone", "owner")
}

function Assert-BuiltinOwner {
    if ((Get-AuthMode) -ne "builtin" -or -not (Test-AuthOwner)) {
        throw "the requested action is available only from the built-in auth owner"
    }
}

function Request-ServiceClientToken {
    param([string]$ClientId, [switch]$PassThru)
    Assert-BuiltinOwner
    $path = switch ($ClientId) {
        $AutomationClientId { $AutomationClientFile }
        $ContainerAgentClientId { $ContainerAgentClientFile }
        $DigitalHumanClientId { $DigitalHumanClientFile }
        default { throw "usage: appmesh-auth.ps1 service-client-token {appmesh-automation|appmesh-container-agent|appmesh-digital-human}" }
    }
    $credential = Read-KeyValueFile $path
    $accessUrl = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_ACCESS_URL" $OidcConfig "access_url" "http://127.0.0.1:6065/auth"
    $tlsVerify = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_TLS_VERIFY" $OidcConfig "tls_verify" "true"
    $caPath = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_CA_PATH" $OidcConfig "ca_path" ""
    if (-not $caPath -and $accessUrl -like "https://*" -and (Test-Path -LiteralPath $GrpcTlsClientCA -PathType Leaf)) {
        $caPath = $GrpcTlsClientCA
    }
    $curlArguments = @("--fail", "--silent", "--show-error", "--connect-timeout", "2", "--max-time", "8", "--request", "POST")
    if ($tlsVerify -in @("false", "False", "FALSE", "0")) { $curlArguments += "--insecure" }
    if ($caPath) {
        if (Test-Path -LiteralPath $caPath -PathType Container) {
            $curlArguments += @("--capath", $caPath)
        } else {
            $curlArguments += @("--cacert", $caPath)
        }
    }
    $body = "grant_type=client_credentials&client_id=$ClientId&client_secret=$($credential.secret)&scope=audience%3Aserver%3Aclient_id%3Aappmesh-api"
    # Pass the body as an argument: piping a string into a native command under
    # Windows PowerShell 5.1 appends CRLF, and the trailing newline in the last
    # form field makes dex reject the token request with 400.
    $curlArguments += @("--header", "Content-Type: application/x-www-form-urlencoded", "--data", $body, "--url", ($accessUrl.TrimEnd('/') + "/token"))
    $response = (& curl.exe @curlArguments) -join ""
    $body = $null
    if ($LASTEXITCODE -ne 0) { throw "The token request failed" }
    $token = ($response | ConvertFrom-Json).access_token
    $response = $null
    if (-not $token) { throw "The token response has no access_token" }
    if ($PassThru) { return $token }
    [Console]::Out.Write($token)
}

function Request-AutomationToken {
    param([switch]$PassThru)
    Request-ServiceClientToken -ClientId $AutomationClientId -PassThru:$PassThru
}

function Print-InitialPassword {
    Assert-BuiltinOwner
    Assert-InitialCredential $AdminCredentials $AdminEmail $AdminUsername $AdminUserId "administrator"
    $credential = Read-KeyValueFile $AdminCredentials
    if (-not $credential.password) {
        throw "The initial administrator password is not recoverable. rotate-initial-password can create a new one."
    }
    [Console]::Out.WriteLine($credential.password)
}

function Rotate-InitialPassword {
    Assert-BuiltinOwner
    Ensure-PrivateDirectory $AuthSecretDir
    $password = New-SecureHex 24
    try {
        Write-InitialCredential $AdminCredentials $AdminEmail $AdminUsername $AdminUserId $password
        if (-not (Test-Path -LiteralPath $AdminMarker)) { Write-PrivateText $AdminMarker "initialized`n" }
        [Console]::Out.WriteLine($password)
    } finally {
        $password = $null
    }
    [Console]::Error.WriteLine("The initial administrator password was rotated. The password is printed once above and is not stored on disk; restart App Mesh to apply it.")
}

function Set-InitialPassword {
    Assert-BuiltinOwner
    $password = [Console]::In.ReadLine()
    if ([string]::IsNullOrEmpty($password)) {
        throw "Provide the initial administrator password on standard input"
    }
    if ($null -ne [Console]::In.ReadLine()) {
        throw "The initial administrator password must be a single line"
    }
    # bcrypt rejects inputs past 72 bytes; fail early with a clear message.
    if ([System.Text.Encoding]::UTF8.GetByteCount($password) -gt 72) {
        throw "The initial administrator password must be at most 72 bytes"
    }
    Ensure-PrivateDirectory $AuthSecretDir
    try {
        Write-InitialCredential $AdminCredentials $AdminEmail $AdminUsername $AdminUserId $password
        if (-not (Test-Path -LiteralPath $AdminMarker)) { Write-PrivateText $AdminMarker "initialized`n" }
    } finally {
        $password = $null
    }
    [Console]::Error.WriteLine("The initial administrator password was updated. Restart App Mesh to apply it.")
}

function Forget-InitialPassword {
    Assert-BuiltinOwner
    Assert-InitialCredential $AdminCredentials $AdminEmail $AdminUsername $AdminUserId "administrator"
    $credential = Read-KeyValueFile $AdminCredentials
    $content = "username=$AdminUsername`nemail=$AdminEmail`nuser_id=$AdminUserId`npassword_hash=$($credential.password_hash)`n"
    Write-PrivateText $AdminCredentials $content
    [Console]::Error.WriteLine("Removed the initial administrator plaintext password. The existing password hash remains configured.")
}

function Test-AdminUiDisabled {
    $flag = if ($env:APPMESH_AUTH_ADMIN_UI) { $env:APPMESH_AUTH_ADMIN_UI.ToLowerInvariant() } else { "off" }
    return $flag -notin @("on", "true", "1", "enabled")
}

function Test-GuestEnabled {
    $value = if ($env:APPMESH_AUTH_GUEST) { $env:APPMESH_AUTH_GUEST.ToLowerInvariant() } else { "off" }
    if ($value -in @("off", "false", "0", "disabled", "")) { return $false }
    if ($value -in @("on", "true", "1", "enabled")) { return $true }
    throw "APPMESH_AUTH_GUEST must be on or off"
}

function Start-AdminUi {
    Assert-PlainFile $AdminUiExecutable "administration UI executable"
    foreach ($file in @($GrpcTlsCert, $GrpcTlsKey, $GrpcTlsClientCA, $GrpcClientCert, $GrpcClientKey)) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "The administration UI is unavailable because the TLS material is incomplete in $AuthTlsReadDir"
        }
    }
    $listen = if ($env:APPMESH_AUTH_ADMIN_LISTEN) { $env:APPMESH_AUTH_ADMIN_LISTEN } else { "127.0.0.1:6068" }
    $issuer = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_ISSUER" $OidcConfig "issuer" "http://127.0.0.1:6065/auth"
    $grpcListen = if ($env:APPMESH_AUTH_GRPC_LISTEN) { $env:APPMESH_AUTH_GRPC_LISTEN } else { "127.0.0.1:6067" }
    foreach ($entry in @(@("APPMESH_AUTH_ADMIN_LISTEN", $listen), @("APPMESH_AUTH_GRPC_LISTEN", $grpcListen))) {
        if ($entry[1] -notmatch '^(127\.0\.0\.1|localhost|\[::1\]):') {
            throw "$($entry[0]) must bind to loopback (127.0.0.1, localhost, or [::1]): $($entry[1])"
        }
    }
    $env:APP_MESH_DEXUSER_ISSUER = $issuer
    if (-not $env:APP_MESH_DEXUSER_ENGINE_URL) { $env:APP_MESH_DEXUSER_ENGINE_URL = "https://127.0.0.1:6063" }
    & $AdminUiExecutable --listen "http://$listen" --issuer $issuer --issuer-root-ca $GrpcTlsClientCA --grpc-addr $grpcListen --grpc-ca $GrpcTlsClientCA --grpc-client-cert $GrpcClientCert --grpc-client-key $GrpcClientKey
    exit $LASTEXITCODE
}

function Test-AdminUiHealth {
    $listen = if ($env:APPMESH_AUTH_ADMIN_LISTEN) { $env:APPMESH_AUTH_ADMIN_LISTEN } else { "127.0.0.1:6068" }
    & curl.exe --fail --silent --show-error --max-time 2 "http://$listen/" | Out-Null
    exit $LASTEXITCODE
}

function Get-AuthorizationPolicySource {
    if (Test-Path -LiteralPath $AuthorizationRuntime) {
        Assert-PlainFile $AuthorizationRuntime "authorization runtime policy"
        return $AuthorizationRuntime
    }
    Assert-PlainFile $AuthorizationTemplate "authorization template"
    return $AuthorizationTemplate
}

function Test-PolicyDefinesRole {
    param([string]$RoleName)
    $source = Get-AuthorizationPolicySource
    $inRoles = $false
    foreach ($line in [System.IO.File]::ReadAllLines($source)) {
        if ($line -eq "  roles:") { $inRoles = $true; continue }
        if ($line -match '^  [^ ]') { $inRoles = $false }
        if ($inRoles -and $line -eq "    ${RoleName}:") { return $true }
    }
    return $false
}

function Add-PrincipalBinding {
    param([string]$PrincipalId, [string]$Issuer, [string]$Subject, [string]$RoleName)
    $source = Get-AuthorizationPolicySource
    if (-not (Test-PolicyDefinesRole $RoleName)) {
        throw "The authorization policy does not define the role $RoleName"
    }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.AddRange([System.IO.File]::ReadAllLines($source))
    if (($lines -join "`n") -match ('(?m)^\s{4}' + [regex]::Escape($PrincipalId) + ':\s*$')) {
        [Console]::Error.WriteLine("The authorization policy already lists $PrincipalId")
        return
    }
    $index = $lines.IndexOf("  principals:")
    if ($index -lt 0) { throw "authorization policy has no principals section" }
    $issuerYaml = ConvertTo-YamlSingleQuotedScalar $Issuer
    $block = [string[]]@(
        "    ${PrincipalId}:", "      kind: user", "      issuer: $issuerYaml",
        "      subject: $Subject", "      status: active", "      execution_user: `"`"",
        "      roles: [$RoleName]", ""
    )
    $lines.InsertRange($index + 1, $block)
    Write-PrivateText $AuthorizationRuntime (($lines -join "`n") + "`n")
}

function Remove-PrincipalBinding {
    param([string]$PrincipalId)
    $source = Get-AuthorizationPolicySource
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.AddRange([System.IO.File]::ReadAllLines($source))
    if (($lines -join "`n") -notmatch ('(?m)^\s{4}' + [regex]::Escape($PrincipalId) + ':\s*$')) {
        [Console]::Error.WriteLine("The authorization policy does not list $PrincipalId")
        return
    }
    $out = [System.Collections.Generic.List[string]]::new()
    $removing = $false
    foreach ($line in $lines) {
        if ($line -eq "    ${PrincipalId}:") { $removing = $true; continue }
        if ($removing -and $line -match '^      ') { continue }
        if ($removing) { $removing = $false }
        $out.Add($line)
    }
    Write-PrivateText $AuthorizationRuntime (($out -join "`n") + "`n")
}

function Get-OidcSubjectForUserId {
    param([string]$UserId)
    $userBytes = [System.Text.Encoding]::UTF8.GetBytes($UserId)
    $connBytes = [System.Text.Encoding]::UTF8.GetBytes("local")
    $bytes = [byte[]]@(0x0A, $userBytes.Length) + $userBytes + [byte[]]@(0x12, $connBytes.Length) + $connBytes
    return [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
}

function Invoke-AdminUiPost {
    param([string]$Path, [string]$Body, [string]$PasswordFile = "")
    $listen = if ($env:APPMESH_AUTH_ADMIN_LISTEN) { $env:APPMESH_AUTH_ADMIN_LISTEN } else { "127.0.0.1:6068" }
    try { $token = Request-AutomationToken -PassThru } catch { $token = "" }
    $curlArguments = @("--silent", "--show-error", "--max-time", "10", "--request", "POST",
        "--output", "NUL", "--dump-header", "-", "--write-out", "\n%{http_code}", "--data-raw", $Body)
    if ($PasswordFile) { $curlArguments += @("--data-urlencode", "password@$PasswordFile") }
    if ($token) { $curlArguments += @("--header", "Authorization: Bearer $token") }
    $headers = & curl.exe @curlArguments "http://$listen$Path"
    if ($LASTEXITCODE -ne 0) {
        throw "The administration UI is not reachable at http://${listen}; enable it with APPMESH_AUTH_ADMIN_UI=on and restart"
    }
    $status = @($headers)[-1].Trim()
    $location = ""
    foreach ($line in ($headers -split "`r?`n")) {
        if ($line -match '^[Ll]ocation:\s*(.+?)\s*$') { $location = $Matches[1] }
    }
    if ($location -match '^[^?]*\?notice=') { return }
    if ($location -match '^[^?]*\?error=([^&]*)') {
        $detail = [System.Net.WebUtility]::UrlDecode($Matches[1])
        throw "The administration UI rejected the request: $detail"
    }
    throw "The administration UI did not confirm the request (HTTP $status)"
}

function Add-User {
    param([string]$Email, [string]$RoleName)
    Assert-BuiltinOwner
    if (-not $Email) { throw "usage: appmesh-auth.ps1 add-user <email> [role]" }
    if (-not $RoleName) { $RoleName = "appmesh-viewer" }
    # Dex compares static emails case-insensitively, so this guard does too.
    if ($Email.ToLowerInvariant() -in @($AdminEmail, $GuestEmail)) {
        # Dex serves these from its static list, which is read-only through the
        # administrative API.
        throw "The $Email identity is a static entry in the authentication configuration. Dex cannot change it through the administrative API."
    }
    # A malformed address would create a stray identity, because Dex keys
    # password users by email. Reject it before creation.
    if ($Email -notmatch '.+@.+') { throw "The user address must be an email address: $Email" }
    if (-not (Test-PolicyDefinesRole $RoleName)) {
        throw "The authorization policy does not define the role $RoleName"
    }

    $password = [Console]::In.ReadLine()
    if ([string]::IsNullOrEmpty($password)) { throw "Provide the user password on standard input" }
    if ($null -ne [Console]::In.ReadLine()) { throw "The user password must be a single line" }
    if ([System.Text.Encoding]::UTF8.GetByteCount($password) -gt 72) {
        throw "The user password must be at most 72 bytes"
    }

    Ensure-PrivateDirectory $AuthSecretDir
    $hex = New-SecureHex 16
    $userId = $hex.Substring(0, 8) + "-" + $hex.Substring(8, 4) + "-" + $hex.Substring(12, 4) + "-" + $hex.Substring(16, 4) + "-" + $hex.Substring(20, 12)
    $username = $Email.Split('@')[0]

    $passwordFile = Join-Path $AuthSecretDir (".add-user-" + [Guid]::NewGuid().ToString("N"))
    try {
        Write-PrivateText -Path $passwordFile -Content $password
        $password = $null
        $body = "email=" + [System.Net.WebUtility]::UrlEncode($Email) +
            "&username=" + [System.Net.WebUtility]::UrlEncode($username) +
            "&user_id=" + [System.Net.WebUtility]::UrlEncode($userId)
        Invoke-AdminUiPost "/admin/password/create" $body $passwordFile
    } finally {
        $password = $null
        if (Test-Path -LiteralPath $passwordFile) { Remove-Item -LiteralPath $passwordFile -Force }
    }

    $issuer = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_ISSUER" $OidcConfig "issuer" "http://127.0.0.1:6065/auth"
    $subject = Get-OidcSubjectForUserId $userId
    $principalId = Get-StablePrincipalId $issuer $subject
    Add-PrincipalBinding $principalId $issuer $subject $RoleName

    [Console]::Error.WriteLine("Created the Dex password user $Email")
    [Console]::Error.WriteLine("  user_id:      $userId")
    [Console]::Error.WriteLine("  OIDC subject: $subject")
    [Console]::Error.WriteLine("  Principal ID: $principalId")
    [Console]::Error.WriteLine("  role:         $RoleName")

    [Console]::Error.WriteLine("Note: this user persists in the authentication service's SQLite database (work\auth\dex\dex.db) and survives restarts.")
    $engineRunning = $null -ne (Get-Process -Name "appmesh" -ErrorAction SilentlyContinue)
    if ($engineRunning) {
        [Console]::Error.WriteLine("Note: a running Engine adopts this binding on the user's first request. If the user already authenticated before, the Engine holds a role-less record; apply the role through the REST API instead:")
        [Console]::Error.WriteLine("  PATCH /appmesh/principals/${principalId}  {`"roles`": [`"$RoleName`"]}")
    }
    [Console]::Out.WriteLine($principalId)
}

function Remove-User {
    param([string]$Email)
    Assert-BuiltinOwner
    if (-not $Email) { throw "usage: appmesh-auth.ps1 delete-user <email>" }
    if ($Email.ToLowerInvariant() -in @($AdminEmail, $GuestEmail)) {
        throw "The $Email identity is a static entry in the authentication configuration. Dex cannot delete it through the administrative API."
    }

    # column layout mirrors the fork's admin.html passwords table.
    $listen = if ($env:APPMESH_AUTH_ADMIN_LISTEN) { $env:APPMESH_AUTH_ADMIN_LISTEN } else { "127.0.0.1:6068" }
    try { $token = Request-AutomationToken -PassThru } catch { $token = "" }
    $curlArguments = @("--fail", "--silent", "--show-error", "--max-time", "10")
    if ($token) { $curlArguments += @("--header", "Authorization: Bearer $token") }
    $page = (& curl.exe @curlArguments "http://$listen/admin?section=passwords") -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "The administration UI is not reachable at http://${listen}; enable it with APPMESH_AUTH_ADMIN_UI=on and restart"
    }
    $userId = ""
    $rowPattern = [regex]('(?s)<td class="mono">' + [regex]::Escape($Email) + '</td>\s*<td[^>]*>[^<]*</td>\s*<td class="mono small">([^<]+)</td>')
    $rowMatch = $rowPattern.Match($page)
    if ($rowMatch.Success) { $userId = $rowMatch.Groups[1].Value }

    $principalId = ""
    if ($userId) {
        $issuer = Get-AuthEnvironmentOrYaml "APPMESH_AUTH_ISSUER" $OidcConfig "issuer" "http://127.0.0.1:6065/auth"
        $principalId = Get-StablePrincipalId $issuer (Get-OidcSubjectForUserId $userId)
    }

    Invoke-AdminUiPost "/admin/password/delete" ("email=" + [System.Net.WebUtility]::UrlEncode($Email))

    if ($principalId) { Remove-PrincipalBinding $principalId }

    [Console]::Error.WriteLine("Removed the Dex password user $Email")
    if ($userId) { [Console]::Error.WriteLine("  user_id:      $userId") }
    if ($principalId) {
        [Console]::Error.WriteLine("  Principal ID: $principalId")
    } else {
        [Console]::Error.WriteLine("  The user identifier is unknown, so no Principal record was removed.")
    }

    $engineRunning = $null -ne (Get-Process -Name "appmesh" -ErrorAction SilentlyContinue)
    if ($principalId -and $engineRunning) {
        [Console]::Error.WriteLine("Warning: the Engine owns the authorization policy and rewrites it from memory. Remove the Principal through the REST API when the Engine is running:")
        [Console]::Error.WriteLine("  DELETE /appmesh/principals/${principalId}")
    }
    if ($principalId) { [Console]::Out.WriteLine($principalId) }
}

try {
    switch ($Action) {
        "bootstrap" {
            if ((Get-AuthMode) -eq "builtin" -and (Test-AuthOwner)) {
                Initialize-AuthState
                Render-DexConfig
                [Console]::Error.WriteLine("App Mesh authentication state initialized")
            }
        }
        { $_ -in @("service", "dex") } {
            if ((Get-AuthMode) -ne "builtin" -or -not (Test-AuthOwner)) {
                while ($true) { Start-Sleep -Seconds 3600 }
            }
            Initialize-AuthState
            Render-DexConfig
            Assert-PlainFile $DexExecutable "authentication service executable"
            $env:DEX_CLIENT_CREDENTIAL_GRANT_ENABLED_BY_DEFAULT = "true"
            & $DexExecutable serve $DexRuntimeConfig
            exit $LASTEXITCODE
        }
        { $_ -in @("service-health", "dex-health") } {
            if ((Get-AuthMode) -ne "builtin" -or -not (Test-AuthOwner)) { exit 0 }
            $listen = Get-EnvironmentOrYaml "APPMESH_AUTH_TELEMETRY_LISTEN" $AuthStackConfig "telemetry_listen" "127.0.0.1:6066"
            & curl.exe --fail --silent --show-error --max-time 2 "http://$listen/healthz" | Out-Null
            exit $LASTEXITCODE
        }
        "admin-ui" {
            if ((Get-AuthMode) -ne "builtin" -or -not (Test-AuthOwner) -or (Test-AdminUiDisabled)) {
                while ($true) { Start-Sleep -Seconds 3600 }
            }
            Start-AdminUi
        }
        "admin-ui-health" {
            if ((Get-AuthMode) -ne "builtin" -or -not (Test-AuthOwner) -or (Test-AdminUiDisabled)) { exit 0 }
            Test-AdminUiHealth
        }
        "automation-token" { Request-AutomationToken }
        "service-client-token" { Request-ServiceClientToken -ClientId $Username }
        "service-client-secret" { Write-ServiceClientSecret $Username }
        "print-initial-password" { Print-InitialPassword }
        "rotate-initial-password" { Rotate-InitialPassword }
        "set-initial-password" { Set-InitialPassword }
        "forget-initial-password" { Forget-InitialPassword }
        "add-user" { Add-User $Username $Role }
        "delete-user" { Remove-User $Username }
        default { throw "usage: appmesh-auth.ps1 {bootstrap|service|service-health|admin-ui|admin-ui-health|automation-token|service-client-token|service-client-secret|print-initial-password|rotate-initial-password|set-initial-password|forget-initial-password|add-user|delete-user} [arg] [role]" }
    }
} catch {
    Fail $_.Exception.Message
}
