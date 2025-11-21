function Invoke-LDAPSentry {
<#
.SYNOPSIS
LDAP-based AD audit for common misconfigurations – without external modules.

.OUTPUTS
Returns an object with partial results and can optionally write CSVs.
#>
[CmdletBinding()]
param(
  [string]$Domain,
  [string]$Server,
  [pscredential]$Credential = [pscredential]::Empty,
  [switch]$SaveOutput
)

# ---------- Helpers  ----------
function Get-DomainSearcher {
  [CmdletBinding()]
  param(
    [string]$Domain, [string]$Server, [string]$SearchBase,
    [string]$LDAPFilter, [string[]]$Properties, [switch]$GC,
    [pscredential]$Credential = [pscredential]::Empty,
    [ValidateSet('Base','OneLevel','Subtree')]$SearchScope='Subtree',
    [int]$ResultPageSize=1000, [int]$ServerTimeLimit=120
  )
  $bind = 'LDAP://'
  if ($Server) { $bind += $Server + '/' }
  if ($SearchBase) {
    if ($SearchBase -match '^LDAP://') { $bind = $SearchBase } else { $bind += $SearchBase }
  } elseif ($Domain) {
    $bind += ('DC=' + $Domain.Replace('.',',DC='))
  } else {
    $env:USERDNSDOMAIN | Out-Null
    $d = $env:USERDNSDOMAIN
    if ($d) { $bind += ('DC=' + $d.Replace('.',',DC=')) }
  }
  if ($Credential -ne [pscredential]::Empty){
    $root = New-Object DirectoryServices.DirectoryEntry($bind,$Credential.UserName,$Credential.GetNetworkCredential().Password)
    $s = New-Object DirectoryServices.DirectorySearcher($root)
  } else {
    $s = New-Object DirectoryServices.DirectorySearcher([ADSI]$bind)
  }
  $s.PageSize = $ResultPageSize
  $s.SearchScope = $SearchScope
  $s.CacheResults = $false
  $s.ReferralChasing = [System.DirectoryServices.ReferralChasingOption]::All
  $s.ServerTimeLimit = [timespan]::FromSeconds($ServerTimeLimit)
  if ($LDAPFilter) { $s.Filter = $LDAPFilter }
  if ($Properties) { $null = $s.PropertiesToLoad.AddRange($Properties) }
  return $s
}

function Convert-LDAPProperty {
  param([Parameter(ValueFromPipeline=$true)][ValidateNotNull()]$Properties)
  process {
    $o=@{}
    foreach($p in $Properties.PropertyNames){
      if ($p -in @('adspath')){ continue }
      elseif ($p -in 'accountexpires','lastlogon','lastlogontimestamp','pwdlastset','lastlogoff','badPasswordTime') {
        try { $o[$p] = [datetime]::FromFileTime($Properties[$p][0]) } catch { $o[$p]=$Properties[$p][0] }
      } elseif ($Properties[$p].Count -eq 1) {
        $o[$p] = $Properties[$p][0]
      } else {
        $o[$p] = $Properties[$p]
      }
    }
    [pscustomobject]$o
  }
}

function Resolve-Sid {
  param([string]$Sid)
  try { (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value }
  catch { $Sid }
}

# -------- Bitmask helper for msDS-SupportedEncryptionTypes --------
function Test-EncType {
  param([int]$Value,[int]$Bit)
  return (($Value -band $Bit) -ne 0)
}
$EncBits = [ordered]@{
  DES_CBC_CRC = 1
  DES_CBC_MD5 = 2
  RC4_HMAC    = 4
  AES128_HMAC = 8
  AES256_HMAC = 16
}

# -------------------- Checks --------------------
$results = [ordered]@{}

# Kerberoastable (users with SPN, not disabled)
$kerb = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server -LDAPFilter '(&(samAccountType=805306368)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Properties @('distinguishedName','samAccountName','servicePrincipalName')
$s.FindAll() | ForEach-Object { $kerb += (Convert-LDAPProperty $_.Properties) }
$results.Kerberoastable = $kerb

# AS-REP roastable (DONT_REQ_PREAUTH)
$asrep=@()
$s = Get-DomainSearcher -Domain $Domain -Server $Server -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Properties @('distinguishedName','samAccountName','userAccountControl')
$s.FindAll() | ForEach-Object { $asrep += (Convert-LDAPProperty $_.Properties) }
$results.ASREPRoastable = $asrep

# Unconstrained delegation (user & computer)
$uncon=@()
$filters = @(
  '(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=524288))',
  '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))'
)
foreach($f in $filters){
  $s = Get-DomainSearcher -Domain $Domain -Server $Server -LDAPFilter $f -Properties @('distinguishedName','samAccountName','userAccountControl','dNSHostName')
  $s.FindAll() | ForEach-Object { $uncon += (Convert-LDAPProperty $_.Properties) }
}
$results.UnconstrainedDelegation = $uncon

# Constrained delegation (KCD) – msDS-AllowedToDelegateTo
$kcd=@()
$s = Get-DomainSearcher -Domain $Domain -Server $Server -LDAPFilter '(|(&(objectCategory=person)(objectClass=user))(objectCategory=computer))(msDS-AllowedToDelegateTo=*)' -Properties @('distinguishedName','samAccountName','dNSHostName','msDS-AllowedToDelegateTo')
$s.FindAll() | ForEach-Object {
  $o = Convert-LDAPProperty $_.Properties
  $kcd += [pscustomobject]@{
    DistinguishedName = $o.distinguishedName
    Name = $o.samAccountName
    Host = $o.dNSHostName
    AllowedToDelegateTo = @($o.'msds-allowedtodelegateto')
  }
}
$results.ConstrainedDelegation = $kcd

# RBCD: msDS-AllowedToActOnBehalfOfOtherIdentity (on resources, typically computer objects)
$rbcd=@()
$s = Get-DomainSearcher -Domain $Domain -Server $Server -LDAPFilter '(&(objectCategory=computer)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))' -Properties @('distinguishedName','dNSHostName','msDS-AllowedToActOnBehalfOfOtherIdentity')
$s.FindAll() | ForEach-Object {
  $raw = $_.Properties
  $dn  = $raw.distinguishedname[0]
  $host = $raw.dnshostname[0]
  # Parse SD -> extract DACL SIDs
  $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ($raw.'msds-allowedtoactonbehalfofotheridentity'[0]), 0
  $aces = @()
  foreach($ace in $sd.DiscretionaryAcl){ $aces += $ace.SecurityIdentifier.Value }
  $rbcd += [pscustomobject]@{
    ResourceDN = $dn
    ResourceHost = $host
    PrincipalsSIDs = $aces | Sort-Object -Unique
    Principals = $aces | Sort-Object -Unique | ForEach-Object { Resolve-Sid $_ }
  }
}
$results.RBCD = $rbcd

# Pre-2k / legacy crypto:
# a) USE_DES_KEY_ONLY
$desOnly=@()
$s = Get-DomainSearcher -Domain $Domain -Server $Server -LDAPFilter '(|(&(objectCategory=person)(objectClass=user))(objectCategory=computer))(userAccountControl:1.2.840.113556.1.4.803:=2097152)' -Properties @('distinguishedName','samAccountName','dNSHostName','userAccountControl')
$s.FindAll() | ForEach-Object { $desOnly += (Convert-LDAPProperty $_.Properties) }

# b) msDS-SupportedEncryptionTypes: DES bits set OR AES bits missing
$weakEnc=@()
$s = Get-DomainSearcher -Domain $Domain -Server $Server -LDAPFilter '(|(&(objectCategory=person)(objectClass=user))(objectCategory=computer))' -Properties @('distinguishedName','samAccountName','dNSHostName','msDS-SupportedEncryptionTypes')
$s.FindAll() | ForEach-Object {
  $o = Convert-LDAPProperty $_.Properties
  $val = 0
  if ($o.'msds-supportedencryptiontypes') { $val = [int]$o.'msds-supportedencryptiontypes' }
  $hasDES = (Test-EncType $val $EncBits.DES_CBC_CRC) -or (Test-EncType $val $EncBits.DES_CBC_MD5)
  $hasAES = (Test-EncType $val $EncBits.AES128_HMAC) -or (Test-EncType $val $EncBits.AES256_HMAC)
  if ($hasDES -or -not $hasAES) {
    $weakEnc += [pscustomobject]@{
      DistinguishedName = $o.distinguishedName
      Name = $o.samAccountName
      Host = $o.dNSHostName
      SupportedEncryptionTypes = $val
      HasDES = $hasDES
      HasAES = $hasAES
    }
  }
}
$results.Pre2k_LegacyCrypto = [pscustomobject]@{
  UseDESOnly = $desOnly
  WeakOrNoAES = $weakEnc
}

# "Pre-Windows 2000 Compatible Access" group members
$pre2k=@()
try {
  $base = if ($Domain) { 'DC=' + $Domain.Replace('.',',DC=') } else { (Get-DomainSearcher).SearchRoot.distinguishedName }
  $s = Get-DomainSearcher -SearchBase "CN=Pre-Windows 2000 Compatible Access,CN=Builtin,$base" -LDAPFilter '(objectClass=*)' -Properties @('member')
  $r = $s.FindOne()
  if ($r -and $r.Properties.member){
    foreach($m in $r.Properties.member){ $pre2k += $m }
  }
} catch {}
$results.PreWindows2000CompatibleAccess = $pre2k

# 1) Password-Never-Expires (UAC bit 65536)
$pwdNeverExp = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server `
     -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=65536))' `
     -Properties @('distinguishedName','samAccountName','userAccountControl')
$s.FindAll() | ForEach-Object { $pwdNeverExp += (Convert-LDAPProperty $_.Properties) }
$results.PasswordNeverExpires = $pwdNeverExp

# 2) Password-Not-Required (UAC bit 32)
$pwdNotReq = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server `
     -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=32))' `
     -Properties @('distinguishedName','samAccountName','userAccountControl')
$s.FindAll() | ForEach-Object { $pwdNotReq += (Convert-LDAPProperty $_.Properties) }
$results.PasswordNotRequired = $pwdNotReq

# 3) Trusted-To-Auth-For-Delegation (Strict KDC – UAC bit 16777216)
$ttaf = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server `
     -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' `
     -Properties @('distinguishedName','samAccountName','userAccountControl')
$s.FindAll() | ForEach-Object { $ttaf += (Convert-LDAPProperty $_.Properties) }
$results.TrustedToAuthForDelegation = $ttaf

# 4) AdminSDHolder-protected objects (adminCount=1)
$adminSD = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server `
     -LDAPFilter '(adminCount=1)' `
     -Properties @('distinguishedName','samAccountName','adminCount')
$s.FindAll() | ForEach-Object { $adminSD += (Convert-LDAPProperty $_.Properties) }
$results.AdminSDHolderObjects = $adminSD

# 5) Shadow credentials (msDS-KeyCredentialLink)
$shadow = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server `
     -LDAPFilter '(msDS-KeyCredentialLink=*)' `
     -Properties @('distinguishedName','samAccountName','msDS-KeyCredentialLink')
$s.FindAll() | ForEach-Object {
    $o = Convert-LDAPProperty $_.Properties
    $shadow += [pscustomobject]@{
        DistinguishedName = $o.distinguishedName
        Name              = $o.samAccountName
        KeyCredCount      = ($o.'msds-keycredentiallink' | Measure-Object).Count
    }
}
$results.ShadowCredentials = $shadow

# 6) sIDHistory entries
$sidHist = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server `
     -LDAPFilter '(sIDHistory=*)' `
     -Properties @('distinguishedName','samAccountName','sIDHistory')
$s.FindAll() | ForEach-Object { $sidHist += (Convert-LDAPProperty $_.Properties) }
$results.SIDHistory = $sidHist

# -- A “light” query with local date comparison --------------------

# 7) Stale accounts (no logon > 90 days)
$StaleThreshold = (Get-Date).AddDays(-90)
$stale = @()
$s = Get-DomainSearcher -Domain $Domain -Server $Server `
     -LDAPFilter '(|(objectCategory=person)(objectCategory=computer))' `
     -Properties @('distinguishedName','samAccountName','dNSHostName',
                   'lastLogonTimestamp','lastLogon')
$s.FindAll() | ForEach-Object {
    $o = Convert-LDAPProperty $_.Properties

    # Fallback logic without ternary operator
    $ll = $null
    if ($o.lastLogonTimestamp)       { $ll = $o.lastLogonTimestamp }
    elseif ($o.lastLogon)            { $ll = $o.lastLogon }

    if ($ll -and $ll -lt $StaleThreshold) {
        $stale += [pscustomobject]@{
            DistinguishedName = $o.distinguishedName
            Name              = $o.samAccountName
            Host              = $o.dNSHostName
            LastLogon         = $ll
        }
    }
}
$results.StaleAccounts = $stale

# Output / CSV
if ($SaveOutput){
  $out = Join-Path (Get-Location) ""
  $results.Kerberoastable | Export-Csv -NoTypeInformation Kerberoastable.csv
  $results.ASREPRoastable | Export-Csv -NoTypeInformation ASREPRoastable.csv
  $results.UnconstrainedDelegation | Export-Csv -NoTypeInformation UnconstrainedDelegation.csv
  $results.ConstrainedDelegation | Export-Csv -NoTypeInformation ConstrainedDelegation.csv
  $results.RBCD | Export-Csv -NoTypeInformation RBCD.csv
  $results.Pre2k_LegacyCrypto.UseDESOnly | Export-Csv -NoTypeInformation UseDESOnly.csv
  $results.Pre2k_LegacyCrypto.WeakOrNoAES | Export-Csv -NoTypeInformation WeakOrNoAES.csv
  $results.PreWindows2000CompatibleAccess | ForEach-Object { [pscustomobject]@{MemberDN=$_} } | Export-Csv -NoTypeInformation PreWin2kCompatibleAccess.csv
  $results.PasswordNeverExpires        | Export-Csv -NoTypeInformation PasswordNeverExpires.csv
  $results.PasswordNotRequired         | Export-Csv -NoTypeInformation PasswordNotRequired.csv
  $results.TrustedToAuthForDelegation  | Export-Csv -NoTypeInformation TrustedToAuthForDelegation.csv
  $results.AdminSDHolderObjects        | Export-Csv -NoTypeInformation AdminSDHolderObjects.csv
  $results.ShadowCredentials           | Export-Csv -NoTypeInformation ShadowCredentials.csv
  $results.SIDHistory                  | Export-Csv -NoTypeInformation SIDHistory.csv
  $results.StaleAccounts               | Export-Csv -NoTypeInformation StaleAccounts.csv
}
return [pscustomobject]$results
}
