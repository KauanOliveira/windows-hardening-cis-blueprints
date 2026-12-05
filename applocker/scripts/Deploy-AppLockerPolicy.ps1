<#
.SYNOPSIS
    Applies an AppLocker XML policy safely with AuditOnly or Enabled enforcement control.
.DESCRIPTION
    Validates the target XML file, checks whether the Application Identity (AppIDSvc) service
    is running, and applies the policy using Set-AppLockerPolicy with -Merge and -WhatIf support.
.EXAMPLE
    .\Deploy-AppLockerPolicy.ps1 -XmlPath "..\allow-all-deny-pip\applocker-allow-all-deny-pip.xml" -Mode AuditOnly -WhatIf
.EXAMPLE
    .\Deploy-AppLockerPolicy.ps1 -XmlPath "..\allow-all-deny-pip\applocker-allow-all-deny-pip.xml" -Mode Enabled -Merge
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$XmlPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet("AuditOnly", "Enabled")]
    [string]$Mode = "AuditOnly",

    [Parameter(Mandatory = $false)]
    [switch]$Merge
)

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Error "Administrator privileges are required. Re-run PowerShell as Administrator."
    return
}

$appIdSvc = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
if ($null -eq $appIdSvc -or $appIdSvc.Status -ne "Running") {
    Write-Warning "Application Identity service (AppIDSvc) is not running. AppLocker rules will not take effect until it is started."
}

try {
    [xml]$policyXml = Get-Content -Path $XmlPath -ErrorAction Stop
    foreach ($collection in $policyXml.AppLockerPolicy.RuleCollection) {
        $collection.SetAttribute("EnforcementMode", $Mode)
    }

    $tempXml = Join-Path -Path $env:TEMP -ChildPath "applocker-effective-policy.xml"
    $policyXml.Save($tempXml)
}
catch {
    Write-Error "Failed to parse or prepare AppLocker XML: $_"
    return
}

$actionDesc = "Apply AppLocker policy ($Mode) from '$XmlPath' (Merge=$($Merge.IsPresent))"
if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, $actionDesc)) {
    if ($Merge) {
        Set-AppLockerPolicy -XmlPolicy $tempXml -Merge
    }
    else {
        Set-AppLockerPolicy -XmlPolicy $tempXml
    }
    Write-Host "[OK] AppLocker policy applied in '$Mode' mode." -ForegroundColor Green
}

Remove-Item -Path $tempXml -Force -ErrorAction SilentlyContinue
