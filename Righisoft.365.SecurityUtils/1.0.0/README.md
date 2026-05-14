# Righisoft.365.SecurityUtils

Righisoft.365.SecurityUtils is a PowerShell module designed to apply Microsoft 365 security standards and Righisoft security conventions across Entra ID, Exchange Online, Teams, SharePoint, and authentication policies.

## Overview

This module includes utilities for:
- Secure Score reporting
- Exchange Online spam/phish/attachment and mailbox security configuration
- Entra ID security baseline settings
- Teams meeting and guest access standards
- SharePoint access/session configuration
- Authentication Methods reporting and enforcement
- Partner tenant connection helpers for delegated tenant management
- Conditional Access policy creation for Righisoft accounts
- Duo EAM integration helpers

## Requirements

- PowerShell 7.0 or newer
- `Righisoft.365Utils` module available in the same environment
- Microsoft Graph authentication and required Graph modules installed
- Exchange Online PowerShell module installed
- Administrative access to target Microsoft 365 tenant(s)
- A valid Partner Center app registration and client secret when connecting to delegated tenants

## Installation

Copy the module folder into a location in your PowerShell module path or import it directly from the folder:

```powershell
Import-Module 'C:\path\to\Righisoft.365.SecurityUtils\1.0.0\Righisoft.365.SecurityUtils.psm1'
```

If you need to dot-source the file instead:

```powershell
. 'C:\path\to\Righisoft.365.SecurityUtils\1.0.0\Righisoft.365.SecurityUtils.psm1'
```

## Usage

Import the module, then invoke commands directly.

```powershell
Import-Module .\Righisoft.365.SecurityUtils.psm1
Get-SecureScore -DelegatedOrganization 'contoso.com'
Set-ExchangeSecurityStandards
Set-EntraIDSecurityStandards
```

### Partner tenant connection

```powershell
$contract = Connect-PartnerAccount -DelegatedOrganization 'customer.onmicrosoft.com'
Disconnect-PartnerAccount
```

### Exchange Online delegated tenant access

```powershell
Connect-PartnerExchangeOnline -DelegatedOrganization 'customer.onmicrosoft.com'
Disconnect-PartnerExchangeOnline
```

## Key Commands

- `Confirm-Action`
- `Get-SecureScore`
- `Set-ExchangeSecurityStandards`
- `Set-EntraIDSecurityStandards`
- `Set-TeamsSecurityStandards`
- `Set-SharePointSecurityStandards`
- `Get-AuthenticationMethods`
- `Set-AuthenticationMethods`
- `Connect-PartnerAccount`
- `Disconnect-PartnerAccount`
- `Connect-PartnerExchangeOnline`
- `Disconnect-PartnerExchangeOnline`
- `Add-ConditionalAccessPolicyForRighisoftAccounts`
- `Add-RighisoftUnprivilegedUser`
- `Get-PrivilegedUsers`
- `Get-LicensedActiveUsers`
- `Update-AdminUser`
- `New-Password`
- `Disable-MicrosoftAuthenticator`
- `Add-DuoEAMGroupAndUsers`
- `Update-DuoEAMMethods`
- `Add-DuoEAMConditionalAccessPolicies`
- `Set-DuoEAMUserPreferredAuthMethod`

## Notes

- Several functions depend on Microsoft Graph and delegated tenant authentication.
- Some policies require eligible licensing in the target tenant.
- If you encounter `403 Forbidden` errors when calling Graph, sign in to Entra ID and ensure token validity.

## Author

Ulisses Righi

## Module Metadata

- Module version: `1.0.0`
- Root module: `Righisoft.365.SecurityUtils.psm1`
- PowerShell version: `7.0`
