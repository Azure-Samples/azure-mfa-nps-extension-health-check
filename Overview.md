Overview

Added robust fallbacks for network tests, standardized logging, and simplified module handling.
Major improvements

Network tests: added TCP and DNS fallbacks and a scheduled-job wrapper to make connectivity checks resilient when Test-NetConnection or ICMP is unavailable.

Introduced a single Write-Message helper to standardize colored output, inline messages, and error/info formatting.

Module management: consolidated Microsoft Graph module checks, automatic install/import, and a simple uninstall helper.

Graph connectivity: added Connect-MgGraphEndpoint to validate/install libraries and connect to the proper Microsoft Graph cloud (Commercial - C/Gov - G/China - V).

New functions

Write-Message

Centralized, colorized messaging with optional inline/no-newline output.

Replaces ad-hoc Write-Host calls for consistent user feedback.

Connect-MgGraphEndpoint

Calls Manage_Script_Libraries to validate/install libraries and connect to the proper Microsoft Graph
Test-TcpConnection

TCP connectivity test using System.Net.Sockets.TcpClient as a fallback.
Test-DnsResolution

DNS resolution test using Resolve-DnsName as a fallback.
Updated functions

Manage_Script_Libraries

Simplified: checks for each required Microsoft.Graph module, installs and imports missing modules, and reports status