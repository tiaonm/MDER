[CmdletBinding()]
param([Parameter(Mandatory)][string]$WorkspaceRoot,[Parameter(Mandatory)][string]$BaselinePath,
      [Parameter(Mandatory)][string]$KitPath,[Parameter(Mandatory)][string]$KitBaselinePath,
      [Parameter(Mandatory)][string]$PythonExe,[Parameter(Mandatory)][string[]]$D8Archives,
      [Parameter(Mandatory)][string[]]$D8Sha256,[Parameter(Mandatory)][string]$OutputDirectory,
      [switch]$AllowOfflineFixture,[string]$ProducerRelease,[string]$ProducerBaseline)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'SecurityV2.psm1') -Force
& (Get-Module SecurityV2) {param($d,$b) Assert-V2Files $d $b} $PSScriptRoot $BaselinePath
New-SecurityV2Preview -WorkspaceRoot $WorkspaceRoot -KitPath $KitPath -KitBaselinePath $KitBaselinePath -PythonExe $PythonExe -D8Archives $D8Archives -D8Sha256 $D8Sha256 -OutputDirectory $OutputDirectory -AllowOfflineFixture:$AllowOfflineFixture -ProducerRelease $ProducerRelease -ProducerBaseline $ProducerBaseline | ConvertTo-Json -Depth 20
