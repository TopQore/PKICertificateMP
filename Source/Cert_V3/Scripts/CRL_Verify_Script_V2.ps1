# CRL-only discovery/monitoring for the supplied PKI Certificate MP.
# New implementation, 2026-12-01. Project license: LGPL v3.
# Windows PowerShell 5.1 / .NET Framework. No store writes or chain validation.
param(
  [ValidateSet('Discovery','Monitor','Inventory')][string]$Mode = 'Monitor',
  [string]$StoreName = 'CA',
  [ValidateSet('SystemRegistry','System')][string]$StoreProvider = 'SystemRegistry',
  [ValidateSet('LocalMachine','CurrentUser','Services','Users')][string]$StoreType = 'LocalMachine',
  [string]$IssuerIncludeRegEx = '^.*$',
  [string]$IssuerExcludeRegEx = '^$',
  [string]$DebugParam = 'false',
  [string]$SourceId = '00000000-0000-0000-0000-000000000000',
  [string]$ManagedEntityId = '00000000-0000-0000-0000-000000000000',
  [string]$ComputerPrincipalName = '-',
  [string]$StoreDisplayName = '-'
)
$ErrorActionPreference = 'Stop'
$scriptName = 'CRL_Verify_Script_V2.ps1'
$nativeSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
namespace SCC.CrlV2 {
 public sealed class Record {
  public int Version; public string Issuer; public byte[] IssuerDer;
  public string Algorithm; public DateTime ThisUpdateUtc; public DateTime? NextUpdateUtc;
  public uint EntryCount; public string ContentHash;
  public Dictionary<string,byte[]> Extensions = new Dictionary<string,byte[]>();
 }
 [StructLayout(LayoutKind.Sequential)] public struct Blob { public uint Size; public IntPtr Data; }
 [StructLayout(LayoutKind.Sequential)] public struct Algorithm { public IntPtr Oid; public Blob Parameters; }
 [StructLayout(LayoutKind.Sequential)] public struct Time {
  public uint Low, High;
  public long Value { get { return ((long)High << 32) | Low; } }
 }
 [StructLayout(LayoutKind.Sequential)] public struct Context {
  public uint Encoding; public IntPtr Encoded; public uint EncodedSize; public IntPtr Info, Store;
 }
 [StructLayout(LayoutKind.Sequential)] public struct Info {
  public uint Version; public Algorithm Signature; public Blob Issuer;
  public Time ThisUpdate, NextUpdate; public uint EntryCount; public IntPtr Entries;
  public uint ExtensionCount; public IntPtr Extensions;
 }
 [StructLayout(LayoutKind.Sequential)] public struct Extension {
  public IntPtr Oid; [MarshalAs(UnmanagedType.Bool)] public bool Critical; public Blob Value;
 }
 public static class Native {
  [DllImport("crypt32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, string name);
  [DllImport("crypt32.dll", SetLastError=true)]
  static extern IntPtr CertEnumCRLsInStore(IntPtr store, IntPtr previous);
  [DllImport("crypt32.dll")] static extern bool CertFreeCRLContext(IntPtr context);
  [DllImport("crypt32.dll")] static extern bool CertCloseStore(IntPtr store, uint flags);
  static byte[] Copy(IntPtr p, uint length) {
   if (length > Int32.MaxValue) throw new InvalidOperationException("Native blob is too large.");
   if (length > 0 && p == IntPtr.Zero) throw new InvalidOperationException("Invalid native blob pointer.");
   byte[] bytes = new byte[(int)length];
   if (length > 0) Marshal.Copy(p, bytes, 0, bytes.Length);
   return bytes;
  }
  public static Record Parse(IntPtr pointer) {
   if (pointer == IntPtr.Zero) throw new ArgumentException("Null CRL context.");
   Context c = (Context)Marshal.PtrToStructure(pointer, typeof(Context));
   Info i = (Info)Marshal.PtrToStructure(c.Info, typeof(Info));
   Record r = new Record();
   r.Version = checked((int)i.Version + 1); r.EntryCount = i.EntryCount;
   r.IssuerDer = Copy(i.Issuer.Data, i.Issuer.Size);
   r.Issuer = new X500DistinguishedName(r.IssuerDer).Format(false);
   string oid = Marshal.PtrToStringAnsi(i.Signature.Oid);
   r.Algorithm = new Oid(oid).FriendlyName ?? oid;
   r.ThisUpdateUtc = DateTime.FromFileTimeUtc(i.ThisUpdate.Value);
   if (i.NextUpdate.Value != 0) r.NextUpdateUtc = DateTime.FromFileTimeUtc(i.NextUpdate.Value);
   int size = Marshal.SizeOf(typeof(Extension));
   if (i.ExtensionCount > 10000) throw new InvalidOperationException("Invalid CRL extension count.");
   for (int n=0; n<i.ExtensionCount; n++) {
    Extension e = (Extension)Marshal.PtrToStructure(IntPtr.Add(i.Extensions, checked(n*size)), typeof(Extension));
    r.Extensions.Add(Marshal.PtrToStringAnsi(e.Oid), Copy(e.Value.Data, e.Value.Size));
   }
   using (SHA256 sha = SHA256.Create()) r.ContentHash = BitConverter.ToString(sha.ComputeHash(Copy(c.Encoded,c.EncodedSize))).Replace("-", "");
   return r;
  }
  public static Record[] EnumerateHandle(IntPtr store) {
   List<Record> records = new List<Record>(); IntPtr current = IntPtr.Zero;
   try {
    while (true) {
     IntPtr previous = current; current = IntPtr.Zero;
     // CertEnumCRLsInStore releases previous, even when returning an error.
     current = CertEnumCRLsInStore(store, previous);
     int error = Marshal.GetLastWin32Error();
     if (current == IntPtr.Zero) {
      if (error != unchecked((int)0x80092004)) throw new Win32Exception(error,"CRL enumeration failed.");
      break;
     }
     try { records.Add(Parse(current)); }
     catch (Exception ex) { throw new InvalidOperationException("CRL #"+(records.Count+1)+" parse failed; snapshot suppressed.",ex); }
    }
   } finally { if (current != IntPtr.Zero) CertFreeCRLContext(current); }
   return records.ToArray();
  }
  public static Record[] Read(string name, string provider, string location) {
   int p = provider == "System" ? 10 : provider == "SystemRegistry" ? 13 : 0;
   if (p == 0) throw new ArgumentException("Unsupported store provider.");
   uint loc;
   switch(location) {
    case "LocalMachine": loc=0x20000; break; case "CurrentUser": loc=0x10000; break;
    case "Services": loc=0x50000; break; case "Users": loc=0x60000; break;
    default: throw new ArgumentException("Unsupported store location.");
   }
   IntPtr store = CertOpenStore(new IntPtr(p),0,IntPtr.Zero,loc | 0xC000,name);
   int error = Marshal.GetLastWin32Error();
   if (store == IntPtr.Zero) throw new Win32Exception(error,"Cannot open existing store read-only: "+name);
   try { return EnumerateHandle(store); }
   finally { CertCloseStore(store,0); }
  }
 }
}
'@

function Read-DerItem {
  param([byte[]]$Bytes,[int]$Offset=0)
  if ($Offset -lt 0 -or $Offset+2 -gt $Bytes.Length) { throw 'Truncated DER value.' }
  $tag=[int]$Bytes[$Offset]; $cursor=$Offset+1; $length=[int]$Bytes[$cursor]; $cursor++
  if (($length -band 128) -ne 0) {
    $count=$length -band 127
    if ($count -eq 0 -or $count -gt 4 -or $cursor+$count -gt $Bytes.Length) { throw 'Invalid DER length.' }
    [long]$length=0
    for($n=0;$n -lt $count;$n++){ $length=$length*256+$Bytes[$cursor]; $cursor++ }
  }
  if ($length -gt [int]::MaxValue -or $cursor+$length -gt $Bytes.Length) { throw 'DER value exceeds buffer.' }
  $data=New-Object byte[] ([int]$length)
  [Array]::Copy($Bytes,$cursor,$data,0,[int]$length)
  [pscustomobject]@{Tag=$tag;Data=$data;Next=($cursor+[int]$length)}
}
function Get-PositiveDerInteger {
  param([byte[]]$Bytes)
  $item=Read-DerItem $Bytes
  if($item.Tag -ne 2 -or $item.Next -ne $Bytes.Length -or $item.Data.Length -eq 0 -or ($item.Data[0] -band 128)) { throw 'Invalid nonnegative DER integer.' }
  $offset=0
  while($offset -lt $item.Data.Length-1 -and $item.Data[$offset] -eq 0){$offset++}
  return ,([byte[]]$item.Data[$offset..($item.Data.Length-1)])
}
function Convert-Hex { param([byte[]]$Bytes) [BitConverter]::ToString($Bytes).Replace('-','') }
function Get-CrlMetadata {
  param($Crl)
  $ext=$Crl.Extensions; $caVersion='n/a'; $keyIndex='unknown'
  if($ext.ContainsKey('1.3.6.1.4.1.311.21.1')) {
    $integer=Get-PositiveDerInteger $ext['1.3.6.1.4.1.311.21.1']
    if($integer.Length -gt 4){throw 'CA Version exceeds a DWORD.'}
    [uint64]$value=0; foreach($b in $integer){$value=$value*256+$b}
    $certificateIndex=$value -band 65535; $keyIndex=$value -shr 16
    $caVersion='{0}.{1}' -f $certificateIndex,$keyIndex
  }
  $authority='missing-aki:key-index='+$keyIndex; $hasKeyId=$false
  if($ext.ContainsKey('2.5.29.35')) {
    $raw=$ext['2.5.29.35']; $sequence=Read-DerItem $raw
    if($sequence.Tag -ne 48 -or $sequence.Next -ne $raw.Length){throw 'Invalid Authority Key Identifier.'}
    $authority='aki-der:'+(Convert-Hex $raw); $offset=0
    while($offset -lt $sequence.Data.Length) {
      $part=Read-DerItem $sequence.Data $offset; $offset=$part.Next
      if($part.Tag -eq 128){$authority='key-id:'+(Convert-Hex $part.Data);$hasKeyId=$true;break}
    }
  }
  $type=if($ext.ContainsKey('2.5.29.27')){'Delta'}else{'Base'}
  $idp=if($ext.ContainsKey('2.5.29.28')){Convert-Hex $ext['2.5.29.28']}else{'none'}
  $number=if($ext.ContainsKey('2.5.29.20')){Convert-Hex (Get-PositiveDerInteger $ext['2.5.29.20'])}else{''}
  $identity='v2|issuer:'+(Convert-Hex $Crl.IssuerDer)+'|authority:'+$authority+'|type:'+$type+'|idp:'+$idp
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$key='V2-'+(Convert-Hex ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity))))}finally{$sha.Dispose()}
  [pscustomobject]@{Crl=$Crl;Key=$key;Type=$type;CAVersion=$caVersion;Number=$number;HasKeyIdentifier=$hasKeyId}
}
function Select-CrlRecords {
  param([object[]]$Records,[string]$Include,[string]$Exclude)
  $options=[Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [Text.RegularExpressions.RegexOptions]::CultureInvariant
  $includeRx=New-Object Text.RegularExpressions.Regex($Include,$options,[TimeSpan]::FromSeconds(5))
  $excludeRx=New-Object Text.RegularExpressions.Regex($Exclude,$options,[TimeSpan]::FromSeconds(5))
  $selected=@{}
  foreach($record in $Records) {
    if(!$includeRx.IsMatch($record.Issuer) -or $excludeRx.IsMatch($record.Issuer)){continue}
    $candidate=Get-CrlMetadata $record
    $old=$selected[$candidate.Key]; $replace=($null -eq $old)
    if($null -ne $old) {
      # Latest publication in each issuer/key/type/IDP group; numeric CRL number breaks time ties.
      $compare=[DateTime]::Compare($candidate.Crl.ThisUpdateUtc,$old.Crl.ThisUpdateUtc)
      if($compare -eq 0){$compare=$candidate.Number.Length.CompareTo($old.Number.Length)}
      if($compare -eq 0){$compare=[String]::CompareOrdinal($candidate.Number,$old.Number)}
      if($compare -eq 0){$compare=[String]::CompareOrdinal($candidate.Crl.ContentHash,$old.Crl.ContentHash)}
      $replace=($compare -gt 0)
    }
    if($replace){$selected[$candidate.Key]=$candidate}
  }
  $selected.Values | Sort-Object Key
}
function Get-CrlValues {
  param($Item,[DateTime]$NowUtc,[string]$Account)
  $crl=$Item.Crl
  $hasNext=$null -ne $crl.NextUpdateUtc
  # A missing NextUpdate must be below every Int32 monitor threshold.
  $days=if($hasNext){($crl.NextUpdateUtc-$NowUtc).TotalDays}else{-2147483649.0}
  $next=if($hasNext){$crl.NextUpdateUtc.ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{'not specified'}
  @{
    InstanceType='CRL'; CRLHash=$Item.Key; CRLType=$Item.Type; UserContext=$Account
    CRLVersion=[string]$crl.Version; CRLSigAlg=$crl.Algorithm; CRLIssuedBy=$crl.Issuer
    CRLThisUpdate=$crl.ThisUpdateUtc.ToString('o',[Globalization.CultureInfo]::InvariantCulture)
    CRLNextUpdate=$next; CRLEntries=[string]$crl.EntryCount; CRLCAVersion=$Item.CAVersion
    CRLDaysUntilUpdate=[double]$days; CRLNeedsUpdate=[string]($days -le 0)
  }
}
function New-CrlDiscovery {
  param($Api,[object[]]$Items,[DateTime]$NowUtc,[string]$Account)
  $data=$Api.CreateDiscoveryData(0,$SourceId,$ManagedEntityId)
  foreach($item in $Items) {
    $v=Get-CrlValues $item $NowUtc $Account
    $instance=$data.CreateClassInstance('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]$')
    $instance.AddProperty('$MPElement[Name="Windows!Microsoft.Windows.Computer"]/PrincipalName$',$ComputerPrincipalName)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CertificateStore"]/CertStoreID$',$StoreName)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLThumbprint$',$v.CRLHash)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLVersion$',$v.CRLVersion)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLSignatureAlgo$',$v.CRLSigAlg)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLIssuer$',$v.CRLIssuedBy)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLThisUpdate$',$v.CRLThisUpdate)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLNextUpdate$',$v.CRLNextUpdate)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLEntries$',$v.CRLEntries)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLNeedsUpdate$',$v.CRLNeedsUpdate)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CRLCAVersion$',$v.CRLCAVersion)
    $instance.AddProperty('$MPElement[Name="SystemCenterCentral.Utilities.Certificates.CRL"]/CertStore$',$StoreDisplayName)
    $instance.AddProperty('$MPElement[Name="System!System.Entity"]/DisplayName$',('CRL {0} {1} [{2}]' -f $item.Type,$v.CRLIssuedBy,$item.Key.Substring(3,12)))
    $data.AddInstance($instance)
  }
  # A successful empty enumeration returns an actual empty snapshot.
  $data
}
function New-CrlInventory {
  param([object[]]$Items,[int]$Enumerated,[DateTime]$NowUtc,[string]$Account)
  $rows=@(foreach($item in $Items) {
    $values=Get-CrlValues $item $NowUtc $Account
    $hasNext=$null -ne $item.Crl.NextUpdateUtc
    [pscustomobject]@{
      Key=$item.Key
      Issuer=$item.Crl.Issuer
      Type=$item.Type
      HasKeyIdentifier=$item.HasKeyIdentifier
      ThisUpdateUtc=$values.CRLThisUpdate
      NextUpdateUtc=if($hasNext){$values.CRLNextUpdate}else{$null}
      DaysUntilUpdate=if($hasNext){$values.CRLDaysUntilUpdate}else{$null}
    }
  })
  [pscustomobject]@{
    ComputerName=$env:COMPUTERNAME
    Account=$Account
    StoreType=$StoreType
    StoreProvider=$StoreProvider
    StoreName=$StoreName
    IssuerIncludeRegEx=$IssuerIncludeRegEx
    IssuerExcludeRegEx=$IssuerExcludeRegEx
    ScanTimeUtc=$NowUtc.ToString('o',[Globalization.CultureInfo]::InvariantCulture)
    Enumerated=$Enumerated
    Selected=$rows.Count
    Items=$rows
  }
}
function Main {
  $api=$null
  $account=[Security.Principal.WindowsIdentity]::GetCurrent().Name
  $context='Mode={0}; Store={1}\{2}\{3}; Account={4}' -f $Mode,$StoreType,$StoreProvider,$StoreName,$account
  try {
    if($Mode -ne 'Inventory') {
      $api=New-Object -ComObject 'MOM.ScriptAPI'
      $api.LogScriptEvent($scriptName,130,4,'Starting CRL scan. '+$context)
    }
    if(-not ('SCC.CrlV2.Native' -as [type])){Add-Type -TypeDefinition $nativeSource -ErrorAction Stop}
    $records=@([SCC.CrlV2.Native]::Read($StoreName,$StoreProvider,$StoreType))
    $items=@(Select-CrlRecords $records $IssuerIncludeRegEx $IssuerExcludeRegEx)
    $now=[DateTime]::UtcNow
    if($Mode -eq 'Inventory') {
      New-CrlInventory -Items $items -Enumerated $records.Count -NowUtc $now -Account $account
      return
    }
    if(@($items | Where-Object {!$_.HasKeyIdentifier}).Count -gt 0){$api.LogScriptEvent($scriptName,133,2,'One or more CRLs lack an AKI keyIdentifier; fallback identity is in use. '+$context)}
    $api.LogScriptEvent($scriptName,131,4,('CRL scan complete. Enumerated={0}; Selected={1}; Include={2}; Exclude={3}; {4}' -f $records.Count,$items.Count,$IssuerIncludeRegEx,$IssuerExcludeRegEx,$context))
    if($DebugParam -ieq 'true'){foreach($item in $items){$api.LogScriptEvent($scriptName,134,4,('Selected {0}; Issuer={1}; CA={2}; Key={3}; {4}' -f $item.Type,$item.Crl.Issuer,$item.CAVersion,$item.Key,$context))}}
    if($Mode -eq 'Discovery') { New-CrlDiscovery $api $items $now $account }
    else {
      # Prepare all bags before output; failure must not be reported as partial success.
      $bags=@(foreach($item in $items){
        $bag=$api.CreatePropertyBag(); $values=Get-CrlValues $item $now $account
        foreach($name in $values.Keys){$bag.AddValue($name,$values[$name])}
        $bag
      })
      if($bags.Count){$bags}else{$api.CreatePropertyBag()}
    }
  } catch {
    if($null -ne $api){
      try{$api.LogScriptEvent($scriptName,132,1,('CRL scan failed; no discovery snapshot returned. {0}; Error={1}' -f $context,$_.Exception.ToString()))}catch{}
    }
    throw
  }
}
Main
