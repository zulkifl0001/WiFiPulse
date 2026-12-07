#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Opens Windows Firewall for WiFi Pulse's local LAN DNS logger (UDP & TCP port 53, LocalSubnet only).
#>

$LegacyRule = "WiFiPulse-LAN-DNS"
$RuleUdp = "WiFiPulse-LAN-DNS-UDP"
$RuleTcp = "WiFiPulse-LAN-DNS-TCP"

Write-Host "Configuring LAN-only Windows Firewall rules for WiFi Pulse DNS logger..." -ForegroundColor Cyan

foreach ($name in @($LegacyRule, $RuleUdp, $RuleTcp)) {
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

New-NetFirewallRule `
    -DisplayName $RuleUdp `
    -Direction Inbound `
    -Action Allow `
    -Protocol UDP `
    -LocalPort 53 `
    -RemoteAddress LocalSubnet `
    -Profile Private,Domain `
    -Description "Allow local subnet devices to send UDP DNS queries to WiFi Pulse." | Out-Null

New-NetFirewallRule `
    -DisplayName $RuleTcp `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 53 `
    -RemoteAddress LocalSubnet `
    -Profile Private,Domain `
    -Description "Allow local subnet devices to send TCP DNS queries to WiFi Pulse." | Out-Null

Write-Host "Firewall rules '$RuleUdp' and '$RuleTcp' created (UDP+TCP 53, RemoteAddress=LocalSubnet)." -ForegroundColor Green

# Detect active LAN interface, IP, MAC, and Default Gateway
$route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Sort-Object RouteMetric, InterfaceMetric |
    Select-Object -First 1

$lanIp = "<YOUR_PC_LAN_IP>"
$gwIp = "<YOUR_ROUTER_IP>"
$macAddr = "<YOUR_PC_MAC>"
$ifAlias = $null

if ($route) {
    $ifIndex = $route.InterfaceIndex
    $gwIp = $route.NextHop
    $ipObj = Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "169.254.*" } |
        Select-Object -First 1
    if ($ipObj) { $lanIp = $ipObj.IPAddress }
    $adapter = Get-NetAdapter -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue
    if ($adapter) {
        $macAddr = ($adapter.MacAddress -replace "-", ":").ToUpper()
        $ifAlias = $adapter.Name
    }
    $profile = Get-NetConnectionProfile -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue
    if ($profile -and $profile.NetworkCategory -eq "Public") {
        Write-Host ""
        Write-Host "WARNING: Your network profile '$($profile.Name)' ($ifAlias) is set to PUBLIC." -ForegroundColor Yellow
        Write-Host "Windows Firewall blocks LocalSubnet rules on Public networks. Change it to Private:" -ForegroundColor Yellow
        Write-Host "  Settings -> Network & internet -> Wi-Fi/Ethernet -> Network profile type -> Private" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "Next steps (in WiFi Pulse UI or your router at http://$gwIp):" -ForegroundColor Yellow
Write-Host "  1. (Recommended) Reserve $lanIp for MAC $macAddr in DHCP Address Reservation."
Write-Host "  2. In WiFi Pulse -> Websites & Servers, select 'Safe Fallback (PC -> Router)'"
Write-Host "     or manually set DHCP Server DNS to:"
Write-Host "       Primary DNS   : $lanIp"
Write-Host "       Secondary DNS : $gwIp  (Do NOT use 8.8.8.8 / 1.1.1.1 - phones/browsers auto-upgrade to DoH/DoT)"
Write-Host "  3. Toggle Wi-Fi off/on on phones/devices so they pick up the new DNS."

# HOW TO UNDO:
#   Remove-NetFirewallRule -DisplayName "WiFiPulse-LAN-DNS-UDP","WiFiPulse-LAN-DNS-TCP"
