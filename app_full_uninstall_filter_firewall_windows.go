//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

var fullFilterFirewallNames = [...]string{"XProxy-EmbeddedFilter-TCP", "XProxy-EmbeddedFilter-UDP"}

type fullFilterFirewallProof struct {
	Name, Description, Program, Protocol, Digest string
	Stock, Local                                 bool
}

func fullFilterFirewallName(name string) bool {
	return name == fullFilterFirewallNames[0] || name == fullFilterFirewallNames[1]
}

func fullFilterRulePath(rule fullFilterFirewallProof, image string) bool {
	if !rule.Stock || !rule.Local || !strings.EqualFold(rule.Program, image) {
		return false
	}
	return rule.Name == fullFilterFirewallNames[0] && (rule.Protocol == "TCP" || rule.Protocol == "6") ||
		rule.Name == fullFilterFirewallNames[1] && (rule.Protocol == "UDP" || rule.Protocol == "17")
}

func fullFilterPSLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

const fullFilterFirewallFunctions = `
$ErrorActionPreference='Stop'
$names=@('XProxy-EmbeddedFilter-TCP','XProxy-EmbeddedFilter-UDP')
function KnownRules {
    # Query the local persistent store, not effective policies or a domain GPO.
    Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -cin $names }
}
function DescribeRule($rule) {
    $app=@($rule | Get-NetFirewallApplicationFilter)
    $port=@($rule | Get-NetFirewallPortFilter)
    $address=@($rule | Get-NetFirewallAddressFilter)
    $security=@($rule | Get-NetFirewallSecurityFilter)
    $service=@($rule | Get-NetFirewallServiceFilter)
    $iface=@($rule | Get-NetFirewallInterfaceFilter)
    $type=@($rule | Get-NetFirewallInterfaceTypeFilter)
    if ($app.Count -ne 1 -or $port.Count -ne 1 -or $address.Count -ne 1 -or $security.Count -ne 1 -or
        $service.Count -ne 1 -or $iface.Count -ne 1 -or $type.Count -ne 1) { throw 'Unexpected firewall filters' }
    $p=[ordered]@{
        Name=[string]$rule.Name; ID=[string]$rule.InstanceID; Description=[string]$rule.Description;
        DisplayName=[string]$rule.DisplayName; Group=[string]$rule.Group;
        Profile=[string]$rule.Profile; Direction=[string]$rule.Direction; Action=[string]$rule.Action;
        Edge=[string]$rule.EdgeTraversalPolicy; Enabled=[string]$rule.Enabled; LooseSource=[string]$rule.LooseSourceMapping;
        LocalOnly=[string]$rule.LocalOnlyMapping; Owner=[string]$rule.Owner; Platform=@($rule.Platform);
        SourceType=[string]$rule.PolicyStoreSourceType; Source=[string]$rule.PolicyStoreSource;
        Program=[string]$app[0].Program; Package=[string]$app[0].Package;
        Protocol=[string]$port[0].Protocol; LocalPort=@($port[0].LocalPort); RemotePort=@($port[0].RemotePort);
        IcmpType=@($port[0].IcmpType); DynamicTarget=[string]$port[0].DynamicTarget;
        LocalAddress=@($address[0].LocalAddress); RemoteAddress=@($address[0].RemoteAddress);
        Authentication=[string]$security[0].Authentication; Encryption=[string]$security[0].Encryption;
        Override=[string]$security[0].OverrideBlockRules; LocalUser=@($security[0].LocalUser);
        RemoteUser=@($security[0].RemoteUser); RemoteMachine=@($security[0].RemoteMachine);
        Service=[string]$service[0].Service; InterfaceAlias=@($iface[0].InterfaceAlias); InterfaceType=@($type[0].InterfaceType);
    }
    $stock=($p.Direction -eq 'Inbound' -and $p.Action -eq 'Allow' -and $p.Edge -eq 'Block' -and $p.Enabled -eq 'True')
    # DescribeRule is only called on objects freshly read from the explicit
    # local PersistentStore. A provider can omit its source annotation.
    $local=($p.SourceType -eq 'Local' -or $p.SourceType -eq '' -or $p.SourceType -eq 'Unknown')
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $raw=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $p -Depth 4 -Compress))
        $digest=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
    [pscustomobject]@{Name=$p.Name; Description=$p.Description; Program=$p.Program; Protocol=$p.Protocol; Stock=$stock; Local=$local; Digest=$digest}
}
`

func runFullFilterFirewallPS(script string) ([]byte, error) {
	sys, err := externalFilterSystemDir()
	if err != nil {
		return nil, err
	}
	psDir := filepath.Join(sys, "WindowsPowerShell", "v1.0")
	modules := filepath.Join(psDir, "Modules")
	exe := filepath.Join(psDir, "powershell.exe")
	manifest := filepath.Join(modules, "NetSecurity", "NetSecurity.psd1")
	for _, dir := range []string{filepath.Dir(psDir), psDir, modules, filepath.Dir(manifest)} {
		if err := appUpdatePathCheck(dir, true); err != nil {
			return nil, err
		}
	}
	for _, file := range []string{exe, manifest} {
		if err := appUpdatePathCheck(file, false); err != nil {
			return nil, err
		}
	}
	preamble := "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); " +
		"$env:PSModulePath=" + fullFilterPSLiteral(modules) + "; Import-Module " + fullFilterPSLiteral(manifest) + "\n"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := hidden(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", preamble+fullFilterFirewallFunctions+script)
	cmd.Dir = psDir
	return cmd.Output()
}

func fullFilterFirewallResult(script string) (map[string]fullFilterFirewallProof, error) {
	out, err := runFullFilterFirewallPS(script)
	var entries []fullFilterFirewallProof
	if err != nil || len(out) > 32768 || json.Unmarshal(out, &entries) != nil || len(entries) > 2 {
		return nil, errors.New("не удалось подтвердить локальные правила брандмауэра XProxy")
	}
	r := make(map[string]fullFilterFirewallProof, len(entries))
	for _, rule := range entries {
		if !fullFilterFirewallName(rule.Name) || r[rule.Name].Name != "" || !filterComponentHash.MatchString(rule.Digest) {
			return nil, errors.New("неоднозначная запись локального брандмауэра XProxy")
		}
		r[rule.Name] = rule
	}
	return r, nil
}

func fullFilterReadFirewall() (map[string]fullFilterFirewallProof, error) {
	return fullFilterFirewallResult(`
$result=@(KnownRules | ForEach-Object { DescribeRule $_ })
ConvertTo-Json -InputObject $result -Depth 4 -Compress
`)
}

func fullFilterDeleteFirewall(name, digest, token, image string) error {
	if !fullFilterFirewallName(name) || !filterComponentHash.MatchString(digest) || !filterComponentToken.MatchString(token) {
		return errors.New("не подтверждена принадлежность правила брандмауэра")
	}
	script := "$expectedName=" + fullFilterPSLiteral(name) + "\n$expectedDigest=" + fullFilterPSLiteral(digest) +
		"\n$expectedDescription=" + fullFilterPSLiteral(fullFilterDescriptionPrefix+token) + "\n$expectedImage=" + fullFilterPSLiteral(image)
	_, err := runFullFilterFirewallPS(script + `
$current=@(KnownRules | Where-Object Name -ceq $expectedName)
if ($current.Count -ne 1) { throw 'Firewall rule not unique' }
$check=DescribeRule $current[0]
if ($check.Digest -cne $expectedDigest -or $check.Description -cne $expectedDescription -or
    $check.Program -ine $expectedImage -or !$check.Stock -or !$check.Local) { throw 'Firewall receipt mismatch' }
$current[0] | Remove-NetFirewallRule
if (@(KnownRules | Where-Object Name -ceq $expectedName).Count -ne 0) { throw 'Firewall rule still present' }
`)
	if err != nil {
		return fmt.Errorf("локальное правило %s изменилось или Windows не удалила его", name)
	}
	return nil
}
