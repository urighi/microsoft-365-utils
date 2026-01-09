<#
.SYNOPSIS
    Righisoft.365.SecurityUtils.ps1 - A collection of functions to set up Righisoft Security standards, based on Microsoft recommendations. Those settings include:
    - Exchange phishing, mailbox intelligence, spam and ATP policies
    - SharePoint log-in and session standards
    - Entra ID password and permission standards
    - Teams meeting standards
    - Authentication Methods management
    - Secure Score tracking

.DESCRIPTION
.NOTES
    This script requires the Righisoft.365Utils module. This module is available at the Engineering\Microsoft 365\Modules\Righisoft.365Utils folder.
    If running this script from the Engineering\Microsoft 365\Security folder, you can import the module by running
        Import-Module ..\Modules\Righisoft.365Utils\
    Dot-import this file before calling the functions.
        . .\Righisoft.365.SecurityUtils.ps1
    If you run into issues when calling Get-MgUser, initiate a new session and import the Microsoft.Graph.Users module.
    You may then call the function passing along a list of customers domains to the pipeline, or using the
    403 forbidden errors may be related to MFA authentication - log in to entra.microsoft.com before authenticating to this app to ensure you have a valid session token.
    -DelegatedOrganizations parameter. See examples.
    A client secret is required to run this script. If you don't have one, create a new secret on the Partner Center app registration (Righisoft Security Defaults)
    The client secret should be stored as a credential on the same location where the script is executed

.AUTHOR
Ulisses Righi (ulisses@ulisoft.com.br)
#>

function Confirm-Action {
    param(
        [string]$Message = "Are you sure you want to continue?"
    )

    $choice = Read-Host "$Message [y/N]"
    return ($choice -match '^(y|yes)$')

}

#region Security Reporting
# Gets a report of the secure score for a tenant.
function Get-SecureScore {
    [CmdletBinding()]
    param (
        [Parameter()]
        [string]
        $DelegatedOrganization
    )
    $TenantSecureScore = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/security/secureScores?`$top=1"
    return [PSCustomObject]@{
                        Organization = $DelegatedOrganization
                        CurrentScore = "{0:N2}" -f ($TenantSecureScore.value.currentScore / $TenantSecureScore.value.maxScore * 100)
                        CurrentScorePoints = $TenantSecureScore.value.currentScore
                        MaxScorePoints = $TenantSecureScore.value.maxScore
                    }
}
#endregion

#region Righisoft Standards
function Set-ExchangeSecurityStandards {
    try {
        # Enable impersonated user protection
        # Enable impersonated domain protection
        # Move messages that are detected as impersonated users by mailbox intelligence
        # Ensure that mailbox intelligence is enabled
        # Ensure that intelligence for impersonation protection is enabled
        # Quarantine messages that are detected from impersonated users
        # Quarantine messages that are detected from impersonated domains
        # Enable the user impersonation unusual characters safety tip
        # Enable the user impersonation safety tip
        # Enable the domain impersonation safety tip
        # Set the phishing email level threshold at 2 or higher
        Get-AntiPhishPolicy | Set-AntiPhishPolicy `
                        -EnableTargetedUserProtection $true `
                        -EnableTargetedDomainsProtection $true `
                        -MailboxIntelligenceProtectionAction MoveToJmf `
                        -EnableMailboxIntelligence $true `
                        -EnableMailboxIntelligenceProtection $true `
                        -TargetedUserProtectionAction Quarantine `
                        -TargetedDomainProtectionAction Quarantine `
                        -EnableUnusualCharactersSafetyTips $true `
                        -EnableSimilarUsersSafetyTips $true `
                        -EnableSimilarDomainsSafetyTips $true `
                        -PhishThresholdLevel 2 `
                        -AuthenticationFailAction MoveToJmf `
                        -EnableFirstContactSafetyTips $true

        Write-Host "Current anti-phish policy:" -ForegroundColor Cyan
        Get-AntiPhishPolicy
    }
    catch {
        Write-Host "Failed to set anti-phish policy. Tenant is likely not licensed for mailbox intelligence." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }

    try {
        # Set action to take on high confidence spam detection
        # Ensure Exchange Online Spam Policies are set to notify administrators
        # Ensure that no sender domains are allowed for anti-spam policies
        # Set the email bulk complaint level (BCL) threshold to be 6 or lower
        # Set action to take on spam detection
        # Set action to take on high confidence phishing detection
        # Set action to take on phishing detection
        # Set action to take on bulk spam detection
        # Retain spam in quarantine for 30 days

        Get-HostedContentFilterPolicy | Set-HostedContentFilterPolicy `
                            -HighConfidenceSpamAction Quarantine `
                            -EnableEndUserSpamNotifications $true `
                            -AllowedSenderDomains @() `
                            -AllowedSenders @() `
                            -BulkThreshold 6 `
                            -SpamAction Quarantine `
                            -HighConfidencePhishAction Quarantine `
                            -PhishSpamAction Quarantine `
                            -BulkSpamAction Quarantine `
                            -QuarantineRetentionPeriod 30

        Write-Host "Current hosted content filter policy:" -ForegroundColor Cyan
        Get-HostedContentFilterPolicy

        # Ensure the Common Attachment Types Filter is enabled

        Get-MalwareFilterPolicy | Set-MalwareFilterPolicy `
                            -EnableFileFilter $true
        
        Write-Host "Current malware filter policy:" -ForegroundColor Cyan
        Get-MalwareFilterPolicy
    }
    catch {
        Write-Host "Unable to get hosted content filter and malware filter policies." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }
    
    try {
        if ($null -eq (Get-SafeLinksPolicy "CIS SafeLinks Policy" -ErrorAction SilentlyContinue))
        {
            # Ensure Safe Links for Office Applications is Enabled
            # Ensure Safe Links for emails is Enabled
            # Ensure Safe Links for Teams is Enabled

            $params = @{

            Name = "CIS SafeLinks Policy"
            EnableSafeLinksForEmail = $true
            EnableSafeLinksForTeams = $true
            EnableSafeLinksForOffice = $true
            TrackClicks = $true
            AllowClickThrough = $false
            ScanUrls = $true
            EnableForInternalSenders = $true
            DeliverMessageAfterScan = $true
            DisableUrlRewrite = $false
            }

            New-SafeLinksPolicy @params
            # Create the rule for all users in all valid domains and associate with Policy
            New-SafeLinksRule -Name "CIS SafeLinks" -SafeLinksPolicy "CIS SafeLinks Policy" -RecipientDomainIs (Get-AcceptedDomain).Name -Priority 0
        }

            Write-Host "Current safe links policy:" -ForegroundColor Cyan
            Get-SafelinksPolicy
    }
    catch {
        Write-Host "Unable to retrieve safe links policy. Tenant is likely not licensed for safe links." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }
    
    try {
        # Don't add allowed IP addresses in the connection filter policy 

        Get-HostedConnectionFilterPolicy | Set-HostedConnectionFilterPolicy `
                            -IPAllowList @()

        Write-Host "Current hosted connection filter policy:" -ForegroundColor Cyan
        Get-HostedConnectionFilterPolicy

        # Turn on Safe Attachments in block mode
        # Ensure Safe Attachments policy is enabled
    }
    catch {
        Write-Host "Unable to get the hosted connection filter policy." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }
    
    try {
        Get-SafeAttachmentPolicy | Set-SafeAttachmentPolicy `
                            -Action Block -Enable $true

        Write-Host "Current safe attachment policy:" -ForegroundColor Cyan
        Get-SafeAttachmentPolicy
    }
    catch {
        Write-Host "Unable to get the safe attachment policy." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }
    try {
        # Ensure additional storage providers are restricted in Outlook on the web

        Get-OwaMailboxPolicy | Set-OwaMailboxPolicy -AdditionalStorageProvidersAvailable $false

        Write-Host "Current OWA mailbox policy:" -ForegroundColor Cyan
        Get-OwaMailboxPolicy
    }
    catch {
        Write-Host "Unable to get the OWA mailbox policy." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }

    try {
        # Ensure 'External sharing' of calendars is not available

        Get-SharingPolicy | Set-SharingPolicy -Enabled $false
        Write-Host "Current sharing policy:" -ForegroundColor Cyan
        Get-SharingPolicy
    }
    catch {
        Write-Host "Unable to get the sharing policy." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }

    try {
        Set-OrganizationConfig `
                                -MailTipsAllTipsEnabled $true `
                                -MailTipsExternalRecipientsTipsEnabled $true `
                                -MailTipsGroupMetricsEnabled $true `
                                -MailTipsLargeAudienceThreshold '25' `
                                -OAuth2ClientProfileEnabled $true `
                                -RejectDirectSend $true

            Write-Host "Current organization config:" -ForegroundColor Cyan
            Get-OrganizationConfig
    }
    catch {
        Write-Host "Unable to set the organization config." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }

    try {
        # Ensure MailTips are enabled for end users
        # Ensure modern authentication for Exchange Online is enabled
        # Disable direct send

        # Ensure Exchange Online Spam Policies are set to notify administrators
        # Block users who reached the message limit

        Get-HostedOutboundSpamFilterPolicy | Set-HostedOutboundSpamFilterPolicy `
                            -BccSuspiciousOutboundAdditionalRecipients "spamreport@Righisoft.com" `
                            -BccSuspiciousOutboundMail $true `
                            -NotifyOutboundSpam $true `
                            -NotifyOutboundSpamRecipients "alerts@Righisoft.com" `
                            -RecipientLimitExternalPerHour 400 `
                            -RecipientLimitInternalPerHour 800 `
                            -RecipientLimitPerDay 800 `
                            -ActionWhenThresholdReached BlockUser

        Write-Host "Current outbound spam filter policy:" -ForegroundColor Cyan
        Get-HostedOutboundSpamFilterPolicy
    }
    catch {
        Write-Host "Unable to set the hosted outbound spam filter policy." -ForegroundColor Red
        Write-Host $_.Exception -ForegroundColor Red
    }
    
    <#

    ### DISABLED SETTINGS
        Set-RemoteDomain Default -AutoForwardEnabled $false                     # Ensure all forms of mail forwarding are blocked and/or disabled

        Get-HostedOutboundSpamFilterPolicy | Set-HostedOutboundSpamFilterPolicy `
                            -AutoForwardingMode Automatic                       # Set automatic email forwarding rules to be system controlled

        Get-CASMailbox | Set-CASMailbox `
                            -OWAEnabled $true -OWAExtensionList @()             # Ensure users installing Outlook add-ins is not allowed

        New-TransportRule -Name "Block SCL Domains" -HeaderMatchesMessageHeader "SCL" `
                            -HeaderMatchesPatterns "5|6|7|8|9"                  # Ensure Spam confidence level (SCL) is configured in mail transport rules with specific domains
        #>
}

function Set-EntraIDSecurityStandards {

    try {
        # Ensure the 'Password expiration policy' is set to 'Set passwords to never expire (recommended)'
        foreach ($User in (Get-MgUser)) {
            Update-MgUser -UserId $User.Id -PasswordPolicies "DisablePasswordExpiration"
        }
    } catch {
        Write-Host "Unable to set password expiration policy." -ForegroundColor Red
    }

    try {
        # Ensure user consent to apps accessing company data on their behalf is not allowed
        # Ensure that users cannot access the Msol PowerShell module
        Update-MgPolicyAuthorizationPolicy `
                        -AllowUserConsentForRiskyApps $false `
                        -BlockMsolPowerShell $true 
    }
    catch {
        Write-Host "Unable to set Entra ID security standards." -ForegroundColor Red
        Write-Host $_.Exception.Message
    }
                    
    <#
    ### DISABLED SETTINGS

    # Ensure 'Self service password reset enabled' is set to 'All'
    # NEEDS TESTING WITH DUO, CA AND EAM
    Update-MgBetaAuthenticationMethodsPolicy -IsSelfServicePasswordResetEnabled $true -UserType "all"

    # Ensure DLP policies are enabled
    Set-DlpCompliancePolicy -Identity "DLP Default" -Enabled $true

    # Publish M365 sensitivity label data classification policies
    New-LabelPolicy -Name "Default Label Policy" -LabelIds @("<label-guid>") -Enabled $true

    # Ensure that Auto-labeling data classification policies are set up and used
    Enable-AutoSensitivityLabelPolicy -Identity "<PolicyName>"
    #>
}

function Set-TeamsSecurityStandards {
    try {
    # Configure which users are allowed to present in Teams meetings
    Set-CsTeamsMeetingPolicy -Identity Global -WhoCanPresent "PeopleInMyOrganization"

    # Only invited users should be automatically admitted to Teams meetings
    Set-CsTeamsMeetingPolicy -Identity Global -AutoAdmittedUsers "InvitedUsers"

    # Restrict anonymous users from starting Teams meetings
    Set-CsTeamsMeetingPolicy -Identity Global -AllowAnonymousUsersToStartMeeting $false

    # Limit external participants from having control in a Teams meeting
    Set-CsTeamsMeetingPolicy -Identity Global -AllowExternalParticipantsToGiveRequestControl $false

    # Restrict dial-in users from bypassing a meeting lobby 
    Set-CsTeamsMeetingPolicy -Identity Global -DialInBypassLobbyEnabled $false

    # Restrict anonymous users from joining meetings
    Set-CsTeamsMeetingPolicy -Identity Global -AllowAnonymousUsersToJoinMeeting $false
    }
    catch {
        Write-Host "Unable to set Teams standards."
        Write-Host $_.Exception.Message
    }
    
}

function Set-SharePointSecurityStandards {
    try {
        # Modern authentication (disable legacy auth protocols)

        # Idle session sign-out — e.g., sign out after 900s, warn after 840s
        Update-MgAdminSharepointSetting `
            -IdleSessionSignOut @{ isEnabled = $true; signOutAfterInSeconds = 900; warnAfterInSeconds = 840 } `
            -AdditionalProperties @{
                isLegacyAuthProtocolsEnabled = $false
        }

    }
    catch {
        Write-Host "Unable to set SharePoint standards." -ForegroundColor Red
        Write-Host $_.Exception.Message
    }
}

#Lists all authentication methods and returns the methods policy object.
function Get-AuthenticationMethods {
    $AuthMethodsPolicy = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/beta/policies/authenticationMethodsPolicy"
    return $AuthMethodsPolicy.authenticationMethodConfigurations
}

#endregion

# Configures authentication methods according to Righisoft's policy.
function Set-AuthenticationMethods {

    $AuthMethodsPolicy = Get-AuthenticationMethods
    $Methods = @{
        "#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration" = "enabled"
        "#microsoft.graph.softwareOathAuthenticationMethodConfiguration" = "enabled"
        "#microsoft.graph.fido2AuthenticationMethodConfiguration" = "enabled"
        "#microsoft.graph.smsAuthenticationMethodConfiguration" = "disabled"
        "#microsoft.graph.voiceAuthenticationMethodConfiguration" = "disabled"
    }

    foreach ($Method in $Methods.Keys) {
        if (($AuthMethodsPolicy | Where-Object {$_.'@odata.type' -eq "$Method"}).state -eq $Methods[$Method]) {
            Write-Host "Skipping $Method as it is already aligned to policy."
            continue
        }
        $Body = @{
            "@odata.type" = $Method
            "state"       = $Methods[$Method]
        } | ConvertTo-Json -Depth 10

        $MethodId = ($Method.Split('.'))[-1].Replace('AuthenticationMethodConfiguration','')

        try {
            Write-Host "Configuring $MethodId"
            Invoke-MgGraphRequest -Method PATCH `
                -Uri "https://graph.microsoft.com/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$MethodId" `
                -Body $Body -ContentType "application/json"    
        }
        catch {
            Write-Host "Unable to configure $MethodId."
            Write-Host $_.Exception
        }
    }
    
    if ($AuthMethodsPolicy.policyMigrationState -ne "migrationComplete") {
        if (Confirm-Action "Migrate authentication methods?") {
            try {
                $body = @{
                    "policyMigrationState" = "migrationComplete"
                } | ConvertTo-Json
                Invoke-MgGraphRequest -Method PATCH `
                    -Uri "https://graph.microsoft.com/beta/policies/authenticationMethodsPolicy" `
                    -Body $body -ContentType "application/json"
                Write-Host "Successfully migrated authentication methods."
            }
            catch {
                Write-Host "Unable to migrate authentication methods."
                Write-Host $_.Exception
            }
        }
    }
    else {
        Write-Host "Authentication methods migration already completed."
    }
}

#region Account Connection
function Connect-PartnerAccount {
    param (
        [string]
        [Parameter(Mandatory=$true)]
        $DelegatedOrganization
    )
    
    try {
        # Grab organization license information
        $PartnerContract = Get-PCCustomer -Domain $DelegatedOrganization -AccessToken $partnerAccessToken
        $customerGraphAccessToken, $customerGraphRefreshToken = Get-365AccessToken -CustomerID $PartnerContract.tenantId -Scope 'https://graph.microsoft.com/.default' -RefreshToken $partnerRefreshToken

        Connect-MgGraph -AccessToken ($customerGraphAccessToken | ConvertTo-SecureString -AsPlainText) -NoWelcome
        Write-Host "Connected to $DelegatedOrganization" -ForegroundColor Cyan
    }
    catch {
        Write-Host "Unable to connect to $DelegatedOrganization. Check if the primary domain name is correct."
        continue
    }
    return $PartnerContract
}

function Disconnect-PartnerAccount {
    Write-Host "Disconnecting from Entra ID account..."
    Disconnect-MgGraph | Out-Null
}

function Connect-PartnerExchangeOnline {
    param (
        [string]
        [Parameter(Mandatory=$true)]
        $DelegatedOrganization
    )
    $PartnerContract = Get-PCCustomer -Domain $DelegatedOrganization -AccessToken $partnerAccessToken
    $PartnerDomain = (Get-MgDomain | Where-Object { $_.Id -like "*.onmicrosoft.com" -and $_.Id -notlike "*.mail.onmicrosoft.com" }).Id
    Write-Host "Connecting to Exchange Online on $DelegatedOrganization ($PartnerDomain)`r`n" `
        -ForegroundColor Yellow -BackgroundColor DarkBlue

    $customerExchangeAccessToken, $customerExchangeRefreshToken = Get-365AccessToken -CustomerID $PartnerContract.tenantId -Scope 'https://outlook.office365.com/.default' -RefreshToken $partnerRefreshToken
    Connect-ExchangeOnline -AccessToken $customerExchangeAccessToken -DelegatedOrganization $PartnerDomain -ShowBanner:$false

    Write-Host "Connecting to Security & Compliance Center on $DelegatedOrganization ($PartnerDomain)`r`n" `
        -ForegroundColor Yellow -BackgroundColor DarkBlue
    Connect-ExchangeOnline -AccessToken $customerExchangeAccessToken -DelegatedOrganization $PartnerDomain -ConnectionUri 'https://ps.compliance.protection.outlook.com/powershell-liveid/' -ShowBanner:$false
}

function Disconnect-PartnerExchangeOnline {
    Write-Host "Disconnecting from Exchange Online and IPP accounts..."
    Disconnect-ExchangeOnline -Confirm:$false | Out-Null
}

#endregion

#region Righisoft Management Setup
function Add-ConditionalAccessPolicyForRighisoftAccounts {
    $SecDefaults = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy"

    if ($secDefaults.isEnabled) {
        Write-Host "Security Defaults are enabled. Conditional Access policies cannot be used."
        return
    }

    try {
        $pol = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"
        if ($pol.value.Count -eq 0) {
            Write-Host "Security Defaults are not enabled and tenant does not have any Conditional Access Policies!" -BackgroundColor Red
            Write-Host "Confirm that tenant has the licensing available for Conditional Access."
         }
        $policyName = "Require MFA for Righisoft Accounts"

        $existing = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?`$filter=displayName eq '$policyName'"

        if ($existing.value.Count -gt 0) {
            Write-Host "Policy '$policyName' already exists with Id $($existing.value[0].id)."
            return
        } 

        $User = Get-MgUser -All | Where-Object { $_.UserPrincipalName -like "Righisoftsupport@*" }

        # Policy will require MFA and 1-day reauth. Can be improved to limit log-ins to Righisoft IP addresses only.
        $policy = @{
            displayName = $policyName
            state       = "enabled"
            conditions  = @{
                users = @{
                    includeUsers = @($user.Id)
                }
                applications = @{
                    includeApplications = @("all")
            }
            }
            grantControls = @{
                operator = "OR"
                builtInControls = @("mfa")
                }

            sessionControls = @{
            signInFrequency = @{
                    value     = 1
                    type      = "days"
                    isEnabled = $true
                }
            }

            } | ConvertTo-Json -Depth 10

        Invoke-MgGraphRequest -Method POST `
            -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" `
            -Body $policy -ContentType "application/json"
            Write-Output "Conditional Access policy successfully created."

        }
    catch {
        Write-Host "Security Defaults are not enabled!"  -BackgroundColor Red
        Write-Host "Unable to configure Conditional Access Policy." -BackgroundColor Red
        Write-Host "Confirm that tenant has the licensing available for Conditional Access."
    }

}

function Add-RighisoftUnprivilegedUser ($PartnerContract) {

    # Generate new password and password profile
    $NewPassword = New-Password
    $PasswordProfile = @{
            Password = $NewPassword
            forceChangePasswordNextSignIn = $false
    }

    #Create account    
    $DefaultDomain = Get-MgDomain | Where-Object { $_.IsDefault }
    $UPN = "Righisoftsupport@$($DefaultDomain.Id)"
    New-MgUser -DisplayName "Righisoft Technology Solutions" -PasswordProfile $PasswordProfile -AccountEnabled -MailNickname 'Righisoftsupport' `
        -UserPrincipalName $UPN -UsageLocation "US" -OtherMails "support@Righisoft.com" | Out-Null

    #Assign license to account
    #TODO Check license availability
    #TODO Call PAX8 to provision license if not available
    #$O365F3Sku = Get-MgSubscribedSku -All | ? { $_.SkuPartNumber -eq "Office_365_F3_EEA_(no_Teams)" }
    #Set-MgUserLicense -UserId (Get-MgUser $UPN).userId -AddLicenses $O365F3Sku

    return [PSCustomObject]@{
        Username = $UPN
        Password = $NewPassword
        Tenant = $PartnerContract.companyName
    }

}

<#
.PARAMETER ProductNames
A list of licenses and their descriptions, obtained from Microsoft. Requires the following columnns:
Product_Display_Name	String_Id	GUID	Service_Plan_Name	Service_Plan_Id	Service_Plans_Included_Friendly_Names
Obtained from
https://download.microsoft.com/download/e/3/e/e3e9faf2-f28b-490a-9ada-c6089a1fc5b0/Product%20names%20and%20service%20plan%20identifiers%20for%20licensing.csv
.EXAMPLE
Get-PrivilegedUsers ProductNames (Import-CSV '.\Product names and service plan identifiers for licensing.csv')
#>
function Get-PrivilegedUsers {
    param (
        $ProductNames,
        $DelegatedOrganization
    )
    $AdminUsers = Get-MgUser -All -Property UserPrincipalName,DisplayName,Id,AssignedLicenses,LicenseDetails | Where-Object { `
        $_.UserPrincipalName -like "*admin*" -or `
        $_.UserPrincipalName -like "*Righisoft*" -or `
        $_.DisplayName -like "*Righisoft*" -and `
        $_.UserPrincipalName -notlike "Righisoftsupport*" -and `
        $_.UserPrincipalName -notlike "*EXT*"
        }
    
    $AdminUsersFormatted = @()
    foreach ($AdminUser in $AdminUsers) {
        foreach ($License in $AdminUser.AssignedLicenses)
        {
            $AdminUser.Skills += ($ProductNames | Where-Object { $_.Guid -eq $License.SkuId }).Product_Display_Name | Select-Object -First 1
        }
        $AdminUsersFormatted += [PSCustomObject]@{
            DisplayName = $AdminUser.DisplayName
            UserPrincipalName = $AdminUser.UserPrincipalName
            Id = $AdminUser.Id
            Organization = $DelegatedOrganization
        }
    }

    $roles = Get-MgDirectoryRole
    $privilegedRoles = @(
        "Global Administrator",
        "Privileged Role Administrator",
        "User Administrator",
        "Security Administrator",
        "Security Reader",
        "Helpdesk Administrator",
        "Exchange Administrator",
        "SharePoint Administrator",
        "Conditional Access Administrator",
        "Authentication Administrator",
        "Billing Administrator",
        "Application Administrator",
        "Cloud Application Administrator")
    
    $PrivilegedUsers = @()

    foreach ($Role in $Roles) {
        if ($PrivilegedRoles -contains $Role.DisplayName) {
            $Members = Get-MgDirectoryRoleMember -DirectoryRoleId $Role.Id -All
            foreach ($Member in $Members) {
                    $PrivilegedUsers += [PSCustomObject]@{
                        Role = $Role.DisplayName
                        DisplayName = $Member.AdditionalProperties.displayName
                        UserPrincipalName = $Member.AdditionalProperties.userPrincipalName
                    }
            }
        }
    }
    return $AdminUsersFormatted, $PrivilegedUsers
    
}

<#
.PARAMETER ProductNames
A list of licenses and their descriptions, obtained from Microsoft. Requires the following columnns:
Product_Display_Name	String_Id	GUID	Service_Plan_Name	Service_Plan_Id	Service_Plans_Included_Friendly_Names
Obtained from
https://download.microsoft.com/download/e/3/e/e3e9faf2-f28b-490a-9ada-c6089a1fc5b0/Product%20names%20and%20service%20plan%20identifiers%20for%20licensing.csv
.EXAMPLE
Get-LicensedActiveUsers -ProductNames (Import-CSV '.\Product names and service plan identifiers for licensing.csv')
#>
function Get-LicensedActiveUsers {
    param (
        $ProductNames,
        $DelegatedOrganization
    )
    $Users = Get-MgUser -All -Filter 'accountEnabled eq true' -Property UserPrincipalName,DisplayName,Id,AssignedLicenses,LicenseDetails
    
    $UsersFormatted = @()
    foreach ($User in $Users | Where-Object { $null -ne $_.AssignedLicenses } ) {
        foreach ($License in $User.AssignedLicenses)
        {
            $User.Skills += ($ProductNames | Where-Object { $_.Guid -eq $License.SkuId }).Product_Display_Name | Select-Object -First 1
        }
        $UsersFormatted += [PSCustomObject]@{
            DisplayName = $User.DisplayName
            UserPrincipalName = $User.UserPrincipalName
            License = $User.Skills
            Id = $User.Id
            Organization = $DelegatedOrganization
        }
    }

    return $UsersFormatted
    
}

function Update-AdminUser ($PartnerContract) {
    try {
        $InitialDomain = Get-MgDomain | Where-Object { $_.IsInitial }
        $AdminUser = Get-MgUser -All | Where-Object { $_.UserPrincipalName -eq "admin@$($InitialDomain.Id)"}
        Update-MgUser -UserId $AdminUser.Id -DisplayName "Righisoft Administrator" -GivenName "Righisoft" -Surname "Administrator" -OtherMails "support@Righisoft.com"

        $AdminUser = Get-MgUser -All -Property DisplayName,UserPrincipalName,GivenName,Surname,OtherMails | Where-Object { $_.UserPrincipalName -eq "admin@$($InitialDomain.Id)"}
        $AdminUser | Format-Table DisplayName,UserPrincipalName,GivenName,Surname,OtherMails
    }
    catch {
        # TODO Fix property name
        Write-Host "Unable to update the admin user on $($PartnerContract.companyName)."
    }
    
}

function New-Password {
    param (
        $Dictionary,
        [int]
        $WordCount = 3
    )
    $WordList = $Dictionary.Content.Split([Environment]::NewLine, [StringSplitOptions]::RemoveEmptyEntries)
    $RandomChars = @('-','#','@','!','_','&')
    $RandomChar = $RandomChars[(Get-Random -Maximum $RandomChars.Count)]

    $NewPassword = ""
    for ($i = 0; $i -lt $WordCount; $i++) {
        $NewPassword += $WordList[(Get-Random -Maximum $WordList.Count)] + $RandomChar
    }
    $NewPassword += (Get-Random -Maximum 99999)
    return $NewPassword
}

#endregion

#region Cisco Duo Management

# Disables MS Authenticator for the tenant if tenant has a conditional access policy that requires Cisco Duo.
function Disable-MicrosoftAuthenticator {
    $pol = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"

            Write-Host "Current Policies:"
            Write-Host $pol.Values.displayName
    if ( "Require Duo MFA - Desktop" -in $pol.Value.displayName) {
        try {
            Write-Host "Disabling MS Authenticator"
            $Body = @{
                "@odata.type" = "#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration"
                "state"       = "disabled"
                } | ConvertTo-Json -Depth 10
            Invoke-MgGraphRequest -Method PATCH `
                -Uri "https://graph.microsoft.com/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/microsoftAuthenticator" `
                -Body $Body -ContentType "application/json"    
        }
        catch {
            Write-Host "Unable to disable Microsoft Authenticator."
            Write-Host $_.Exception
        }
    }
}

# Add Cisco Duo EAM group and members
function Add-DuoEAMGroupAndUsers {
    param (
        [Parameter(Mandatory=$true)]
        [string[]]$Users
    )

    $DuoUsersEAMGroupId = (Get-MgGroup | Where-Object { $_.DisplayName -eq "Duo Users - EAM" } ).Id

    if ($null -eq (Get-MgGroup | Where-Object { $_.DisplayName -eq "Duo Users - EAM" } )) {
        $DuoUsersEAMGroupId = (New-MGGroup -DisplayName "Duo Users - EAM" -MailEnabled:$false -SecurityEnabled:$true -MailNickname "DuoUsersEAM").Id
    }

    foreach ($User in $Users) {
        try {
                $UserId = (Get-MgUser -UserId $User).Id
                New-MgGroupMember -GroupId $DuoUsersEAMGroupId -DirectoryObjectId $UserId -ErrorAction Stop
        }
        catch {
            if ($_.Exception.Message -eq "[Request_BadRequest] : One or more added object references already exist for the following modified properties: 'members'.") {
                Write-Host "$User is already a member of the Duo EAM Users group."
            }
            else {
                Write-Host $_.Exception.Message
            }
        }
    }

    return $DuoUsersEAMGroupId
}

function Update-DuoEAMMethods {
    param (
        [Parameter(Mandatory=$true)]
        [string]
        $DuoUsersEAMGroupId
    )

    # Edit Cisco Duo EAM to include the Cisco Duo EAM group only
    $ExternalAuthMethods = Get-AuthenticationMethods | Where-Object { $_.'@odata.type' -eq "#microsoft.graph.externalAuthenticationMethodConfiguration"}
    $CiscoDuoMethod = $ExternalAuthMethods | Where-Object { $_.displayName -eq "Cisco Duo" }

    if ($null -eq $CiscoDuoMethod) {
        Write-Host "Cisco Duo method not found. Unable to update." -ForegroundColor Red
        return $null
    }

    $DuoMethodBody = @{
        "@odata.type" = "#microsoft.graph.externalAuthenticationMethodConfiguration"
        "state"       = "enabled"
        "includeTargets" = @(
            @{
                "targetType" = "group"
                "id" = $DuoUsersEAMGroupId
            }
        )
    } | ConvertTo-Json -Depth 10

    try {
        Invoke-MgGraphRequest -Method PATCH `
        -Uri "https://graph.microsoft.com/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$($CiscoDuoMethod.Id)" `
        -Body $DuoMethodBody -ContentType "application/json"
    }
    catch {
        Write-Host "Unable to update the Cisco Duo authentication method." -ForegroundColor Red
        Write-Host $_.Exception.Message
    }
    

    # Remove the Duo EAM group from MS authenticator and Software OATH
    $Methods = @(
            "#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration",
            "#microsoft.graph.softwareOathAuthenticationMethodConfiguration"
    )

    foreach ($Method in $Methods) {
        $Body = @{
                    "@odata.type" = $Method
                    "excludeTargets" = @(
                        @{
                        "targetType" = "group"
                        "id" = $DuoUsersEAMGroupId
                    })
                } | ConvertTo-Json -Depth 10

        $MethodId = ($Method.Split('.'))[-1].Replace('AuthenticationMethodConfiguration','')

        try {
            Write-Host "Configuring $MethodId"
            Invoke-MgGraphRequest -Method PATCH `
            -Uri "https://graph.microsoft.com/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$MethodId" `
            -Body $Body -ContentType "application/json" | Out-Null
        }
        catch {
            Write-Host "Unable to configure $MethodId." -ForegroundColor Red
            Write-Host $_.Exception.Message
        }
        
    }
}

# Add Conditional Access Policies (Cisco Duo EAM group only)
function Add-DuoEAMConditionalAccessPolicies {
    param (
        [Parameter(Mandatory=$true)]
        [string]
        $DuoUsersEAMGroupId
    )

    $CurrentPolicies = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"

    $CurrentSignInFrequency = ($CurrentPolicies.value | Where-Object { $_.displayName -like "Require Duo MFA - Desktop*" }).sessionControls.signInFrequency.value
    if ($null -eq $CurrentSignInFrequency) { $CurrentSignInFrequency = 21 }

    if ($null -eq ($CurrentPolicies.value | Where-Object { $_.displayName -eq "Require Duo MFA - Desktop (EAM)" })) {
        $DesktopPolicy = @{
            displayName = "Require Duo MFA - Desktop (EAM)"
            state       = "enabled"
            conditions  = @{
                users = @{
                    includeGroups = @($DuoUsersEAMGroupId)
                }
                applications = @{
                    includeApplications = @("all")
                }
                platforms = @{
                    includePlatforms = @("all")
                    excludePlatforms = @("android", "iOS", "windowsPhone")
                }
            }
            grantControls = @{
                operator = "OR"
                builtInControls = @("mfa")
            }
            sessionControls = @{
            signInFrequency = @{
                    value     = $CurrentSignInFrequency
                    type      = "days"
                    isEnabled = $true
                }
            }

        } | ConvertTo-Json -Depth 10

        try {
            Invoke-MgGraphRequest -Method POST `
                -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" `
                -Body $DesktopPolicy -ContentType "application/json"
        }
        catch {
            Write-Host "Unable to create the Require Duo MFA - Desktop (EAM) conditional access policy." -ForegroundColor Red
            Write-Host $_.Exception.Message
        }
        
    }

    if ($null -eq ($CurrentPolicies.value | Where-Object { $_.displayName -eq "Require Duo MFA - Mobile (EAM)" })) {
        $MobilePolicy = @{
            displayName = "Require Duo MFA - Mobile (EAM)"
            state       = "enabled"
            conditions  = @{
                users = @{
                    includeGroups = @($DuoUsersEAMGroupId)
                }
                applications = @{
                    includeApplications = @("all")
                }
                platforms = @{
                    includePlatforms = @("android", "iOS", "windowsPhone")
                }
            }
            grantControls = @{
                operator = "OR"
                builtInControls = @("mfa")
            }
        } | ConvertTo-Json -Depth 10

        try {
            Invoke-MgGraphRequest -Method POST `
                -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" `
                -Body $MobilePolicy -ContentType "application/json"            
        }
        catch {
            Write-Host "Unable to create the Require Duo MFA - Desktop (EAM) conditional access policy." -ForegroundColor Red
            Write-Host $_.Exception.Message
        }
    }

    # Edit Current Conditional Access Policies (add exclusion for the Cisco Duo EAM group)

    $ExistingPolicyUpdate = @{
        conditions = @{
            users = @{
                excludeGroups = @($DuoUsersEAMGroupId)
            }
        }
    }

    foreach ($Policy in $CurrentPolicies.value | Where-Object { $_.DisplayName -like "Require Duo MFA*" -and $_.DisplayName -notlike "*EAM*" }) {
        try {
            Invoke-MgGraphRequest -Method PATCH `
                -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/$($Policy.id)" `
                -Body $ExistingPolicyUpdate -ContentType "application/json"
        }
        catch {
            Write-Host "Unable to exclude the Duo EAM Users group from the conditional access policy." -ForegroundColor Red
            Write-Host $_.Exception.Message
        }
    }
}

#Adds the Cisco Duo EAM as an authentication method for the user.
function Set-DuoEAMUserPreferredAuthMethod {
    param(
        [Parameter(Mandatory=$true)]
        [string[]]$Users
    )

    # Add Cisco Duo as an authentication method
    $ExternalAuthMethods = Get-AuthenticationMethods | Where-Object { $_.'@odata.type' -eq "#microsoft.graph.externalAuthenticationMethodConfiguration"}
    $CiscoDuoMethod = $ExternalAuthMethods | Where-Object { $_.displayName -eq "Cisco Duo" }

    $Body = @{
        "@odata.type"   = "#microsoft.graph.externalAuthenticationMethod"
        configurationId = $CiscoDuoMethod.id
        displayName     = "Cisco Duo"
    } | ConvertTo-Json

    foreach ($User in $Users) {
        try {
            $UserId = (Get-MgUser -UserId $User -ErrorAction Stop).Id
            Invoke-MgGraphRequest -Method POST `
                -Uri "https://graph.microsoft.com/beta/users/$($UserId)/authentication/externalAuthenticationMethods" `
                -Body $Body -ErrorAction Stop
        }
        catch {
            if ($_.ErrorDetails.Message -like "*An external authentication method of the configurationId value*already exists*") {
                Write-Host "Cisco Duo is already present as an EAM for $User."
            }
            elseif ($_.ErrorDetails.Message -like "*Get-MgUser*Resource*does not exist*"){
                Write-Host "$User not found." -ForegroundColor Red
            }
            else {
                Write-Host $_ -ForegroundColor Red
            }
        }
    }
    
    # Set Cisco Duo as the preferred authentication methods for the user - not supported by MS yet
    <#
    foreach ($User in $Users) {
        $AuthData = Invoke-MgGraphRequest -Method GET
            -Uri "https://graph.microsoft.com/beta/users/$($UserId)/authentication/signInPreferences"
        $body = @{
            isSystemPreferredAuthenticationMethodEnabled        = $false
            userPreferredMethodForSecondaryAuthentication       = "unknownFutureValue"
        } | ConvertTo-Json
    }
    #>
}

#endregion