# M365Permissions: Microsoft 365 permissions report in PowerShell

A PowerShell module that reports who has access to what in Microsoft 365 and Azure: **SharePoint**, **OneDrive**, **Teams**, **Exchange Online**, **Entra ID**, **Power BI**, **Power Platform**, **Azure RBAC**, **Azure DevOps** and **Purview**. Free for non-commercial use.

It runs on your own computer with your own sign-in. Results stay in a local SQLite database, which you browse in a local web page or export to Excel or CSV. No other PowerShell modules or client secrets needed, and you do not have to register an app.

## Features

- **360° permission visibility** in one report, with a lookup of everything one user can reach
- **Risk levels**: every entry is scored by policies you can edit, with remediation advice
- **Web GUI**: opens automatically on module import with dashboard, scan progress, results viewer, comparison tool
- **SQLite storage**: paginated queries, cross-scan comparison, persistent scan history
- **Excel/CSV export**: styled XLSX with ClosedXML or UTF-8 CSV
- **Scan comparison**: detect added, removed, and changed permissions between scans
- **Delegated auth**: secure browser-based OAuth2 PKCE flow, no client secrets needed
- **Lightweight**: no PnP.PowerShell, no Pode, no ImportExcel dependencies
- **Cross-platform**: runs on Windows, macOS, Linux (PowerShell 7.4+)

## Installation

```powershell
Install-PSResource -Name M365Permissions -Repository PSGallery
```

## Quick Start

```powershell
# Import module; the GUI opens automatically in your browser
Import-Module M365Permissions
```

Everything can be done in the browser: connect to a tenant, choose what to scan, view results, export reports, and compare scans.

The same from the console:

```powershell
Connect-M365                                            # sign in with your browser
Start-M365Scan -ScanTypes SharePoint, OneDrive, Entra -Wait
Export-M365Permissions                                  # latest scan to Excel
```

`-ScanTypes` takes `SharePoint`, `OneDrive`, `Teams`, `Exchange`, `Entra`, `PowerBI`, `PowerAutomate` (Power Platform), `Azure`, `AzureDevOps` and `Purview`. The default is SharePoint, Entra and Exchange.

## Common questions

Each command reads the latest finished scan, so scan the service first.

**How do I export SharePoint permissions for all sites to Excel?**

```powershell
Export-M365Permissions -Category SharePoint -OutputPath .\sharepoint.xlsx
```

**What does one user have access to?** Use User Lookup in the GUI, which includes access through groups. From the console, this finds the entries that name the user:

```powershell
Get-M365Permissions -All -SearchText "anna@contoso.com"
```

**Who has Full Access or Send As on which mailbox?**

```powershell
Get-M365Permissions -All -Category Exchange | Export-Csv .\mailboxes.csv
```

**Which permissions are the riskiest?**

```powershell
Get-M365Permissions -All -RiskLevel Critical, High
```

**What changed between two scans?**

```powershell
Compare-M365Scans -OldScanId 1 -NewScanId 2
```

**Does my data leave my computer?** No. The module talks to Microsoft's own APIs, and asks the PowerShell Gallery once a day for a newer version.

**Does it change anything in my tenant?** Only what a scan needs. On every SharePoint site and OneDrive where your account is not a site administrator, it adds your account as one while it reads the site, and removes it again afterwards; if removing fails, the scan log names the site. Signing in asks for consent, which adds the M365Permissions app to the enterprise applications of your tenant. It changes nothing else.

**Does it list every file and folder?** No. It counts files and folders with unique permissions and lists sharing links with their recipients. See [Free module and Cloud Edition](#free-module-and-cloud-edition).

## GUI

The web GUI starts automatically at `http://localhost:8080` when you import the module.

| Page | Description |
|------|-------------|
| Dashboard | Connection status, token expiry, recent scans (with tenant), risk summary, scan comparison delta |
| Scan | Select scan types, start/cancel scans, live progress |
| Results | Paginated results with category/search filters, risk levels, column picker, quick filters |
| Compare | Side-by-side scan comparison with added/removed/changed detection |
| Trends | Permission trend chart with tenant filter for multi-tenant tracking |
| Policies | Risk policy editor with custom conditions per permission field |
| Audit | Action log (scans, exports, config changes) |
| Settings | Port, threads, output format, log level, database management |
| Cloud Edition | What the latest scan leaves open, and this module next to the Cloud Edition |

## Multi-Tenant Support

The module can scan different tenants in sequence. Each scan stores the tenant domain so you can:
- See which tenant each scan belongs to in results, comparisons, and the dashboard
- Filter trends by tenant to track permission changes per tenant over time
- Auto-compare only compares scans from the same tenant

To switch tenants, use the disconnect button (⏏) in the navigation bar or dashboard, then connect to a different tenant.

## Configuration

Settings are managed through the GUI's Settings page and stored in `%APPDATA%/JSolveBV/M365Permissions/`:

| Setting | Default | Description |
|---------|---------|-------------|
| `GuiPort` | 8080 | Web GUI TCP port |
| `MaxThreads` | 5 | Parallel scan threads |
| `OutputFormat` | XLSX | Default export format |
| `LogLevel` | Minimal | Logging verbosity |
| `DefaultTimeoutMinutes` | 120 | Scan timeout |
| `CloudTips` | true | Notes about the Cloud Edition in the GUI and console |

The GUI asks the PowerShell Gallery once a day whether a newer version exists and shows a notice next to the version number.

## Required Roles

Scans run as the signed-in account. These categories need an active admin role for complete results:

| Category | Role (any one) |
|----------|----------------|
| SharePoint, OneDrive | Global Administrator or SharePoint Administrator |
| Exchange Online | Global Administrator or Exchange Administrator |
| Power BI | Global Administrator or Fabric Administrator |
| Power Platform | Global Administrator, Power Platform Administrator or Dynamics 365 Administrator |
| Purview | Global Administrator, Compliance Administrator or Exchange Administrator |

Each scan starts with an account check that reads the roles and permissions in the access tokens and logs anything that will limit the results. Tokens are renewed at every scan start, so a PIM role activated after connecting is used as soon as you start the scan again.

## Scan Coverage

### SharePoint
- Every site collection from the tenant admin list (falls back to search when the account is not SharePoint Administrator; the scan is then marked incomplete), including Teams private and shared channel sites
- Site collection administrators
- Permissions on sites, subsites, lists and libraries with unique permissions; localized role names are mapped to the English built-in names
- SharePoint group members expanded, Entra and Microsoft 365 group claims linked to their Entra object
- Sharing links (anonymous, organization-wide, specific people) with their recipients, from the site's sharing link groups
- App-only grants (Graph site permissions, Sites.Selected)
- Files and folders with unique permissions below library level are counted, not listed

### OneDrive for Business
- Every OneDrive from the tenant admin list, including leavers and unlicensed users
- OneDrive administrators, libraries with unique permissions, sharing links at any depth with their recipients

### Entra ID
- Directory role assignments: permanent, time-bound, PIM-activated and PIM-eligible, including administrative unit and app scopes
- Members of role-assignable groups listed as role holders; PIM for Groups eligibility on role-assignable groups
- App registrations and enterprise apps: requested and granted API permissions, owners
- OAuth2 permission grants (admin consent and per-user consent)
- Group memberships and owners (dynamic groups marked), guests flagged

### Microsoft Teams
- Team owners, members and guests; private and shared channel members, including teams a channel is shared with and members from other tenants

### Exchange Online
- Full Access, Send As (including Deny entries) and Send on Behalf, with each trustee resolved to its Entra object
- Shared, room and equipment mailboxes told apart; entries of deleted accounts reported as orphaned

### Power BI
- Workspace roles (Admin, Member, Contributor, Viewer); personal and orphaned workspaces marked

### Power Platform
- Flow owners and sharing, Power Apps owners and sharing (including apps shared with everyone), custom connectors

### Azure RBAC
- Management group (incl. root), subscription, resource group and resource role assignments, active and PIM-eligible
- Conditional (ABAC) assignments marked; assignments of deleted principals reported

### Azure DevOps
- Organizations the account belongs to, project and organization security groups with nested and Entra groups

### Purview
- Compliance role groups and their members

Each scan records per category whether it completed, and what it saw but did not itemize (for example the number of sharing links and of users with item-level access). A category whose data is incomplete is shown as completed with errors.

## Free module and Cloud Edition

This module is free for non-commercial use and answers "who has which permission" at one moment, from your workstation. It lists assigned permissions; it does not list single files and folders, follow escalation paths or track changes by itself.

The [M365Permissions Cloud Edition](https://m365permissions.com/evaluate) is a separate product that runs in your own Azure subscription (Azure Marketplace) or hosted by JSolve. Try it on a fictional company, without an Azure subscription: [demo.m365permissions.com](https://demo.m365permissions.com/demo). It adds:

- Scheduled, unattended scans (continuous, daily, weekly or monthly) with a managed identity; after the first scan only changes are read
- Every file and folder with unique permissions in SharePoint, OneDrive and Teams, sharing link expiry, mailbox folder permissions, forwarding and inbox rules
- Escalation paths (how an app owner, group owner or Azure contributor reaches rights they do not hold), an access graph and Copilot readiness
- A risk queue with more than 250 rules, decisions per finding, a tenant score with history and remediation scripts you review and run yourself
- Every added and removed permission with its date, removed ones kept 400 days, with alerts by email, Teams or Microsoft Sentinel
- A portal with Entra ID sign-in and roles, access reviews by owners, more than 60 reports and a public API

The GUI shows per scan what it leaves open for your tenant (page Cloud Edition). Switch these notes off under Settings or with `Set-M365Config -CloudTips $false`.

## License

Free for non-commercial use.

Commercial use: https://jsolve.nl/commercial-use.html
