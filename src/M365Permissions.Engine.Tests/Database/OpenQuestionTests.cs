using M365Permissions.Engine.Database;
using M365Permissions.Engine.Models;
using M365Permissions.Engine.Scanning;
using Xunit;

namespace M365Permissions.Engine.Tests.Database;

/// <summary>Counts behind "what this scan leaves open". Values come from the scanners' own helpers where they exist.</summary>
public sealed class OpenQuestionTests : IDisposable
{
    private readonly string _dbPath;
    private readonly SqliteDb _db;
    private readonly PermissionRepository _permRepo;
    private readonly long _scanId;
    private readonly long _otherScanId;

    public OpenQuestionTests()
    {
        _dbPath = Path.Combine(Path.GetTempPath(), $"m365open_{Guid.NewGuid():N}.db");
        _db = new SqliteDb(_dbPath);
        _db.Initialize();
        var scanRepo = new ScanRepository(_db);
        _permRepo = new PermissionRepository(_db);
        _scanId = NewScan(scanRepo);
        _otherScanId = NewScan(scanRepo);
    }

    private static long NewScan(ScanRepository repo) => repo.Create(new ScanInfo
    {
        TenantDomain = "contoso.example",
        Status = ScanStatus.Completed,
        ScanTypes = "Entra,SharePoint,Exchange,Azure",
        StartedAt = DateTime.UtcNow.ToString("O"),
        ModuleVersion = "0.1.0"
    });

    private PermissionEntry Row(string category, string targetType, string targetId, string principalId,
        string principalType, string role, string through, string tenure = "Permanent", long? scanId = null) => new()
    {
        ScanId = scanId ?? _scanId,
        Category = category,
        TargetType = targetType,
        TargetId = targetId,
        TargetPath = $"{targetType}/{targetId}",
        PrincipalEntraId = principalId,
        PrincipalType = principalType,
        PrincipalRole = role,
        Through = through,
        Tenure = tenure
    };

    [Fact]
    public void Counts_FollowTheScannerVocabulary()
    {
        var securityGroup = EntraScanner.ClassifyGroup(Array.Empty<string>(), true, false);
        var guest = EntraScanner.MapMemberType("#microsoft.graph.user", "Guest");
        var externalUser = SharePointPrincipal.DetermineType("i:0#.f|membership|jane_fabrikam.com#ext#@contoso.onmicrosoft.com");
        var everyone = SharePointPrincipal.DetermineType("c:0-.f|rolemanager|spo-grid-all-users/11111111-1111-1111-1111-111111111111");
        var permanent = RoleTenure.Active("Assigned", null);

        _permRepo.BulkInsert(new List<PermissionEntry>
        {
            // Two app owners (one owns an app registration and its enterprise app: two ownerships).
            Row("Entra", "Application", "app1", "u1", "User", "Owner", "ApplicationOwner"),
            Row("Entra", "ServicePrincipal", "sp1", "u1", "User", "Owner", "ServicePrincipalOwner"),
            Row("Entra", "Application", "app1", "u2", "User", "Owner", "ApplicationOwner"),
            // One group owner; members do not count.
            Row("Entra", securityGroup, "g1", "u1", "User", "Owner", "Direct"),
            Row("Entra", securityGroup, "g1", "u3", "User", "Member", "Direct"),
            // Permanent admins: u1 twice (two roles) and u4; activated, eligible and group rows are left out.
            Row("Entra", "DirectoryRole", "role1", "u1", "User", "Global Administrator", "DirectoryRoleAssignment", permanent),
            Row("Entra", "DirectoryRole", "role2", "u1", "User", "User Administrator", "DirectoryRoleAssignment", permanent),
            Row("Entra", "DirectoryRole", "role1", "u4", "User", "Global Administrator", "DirectoryRoleAssignment", permanent),
            Row("Entra", "DirectoryRole", "role1", "u5", "User", "Global Administrator", "DirectoryRoleAssignment", RoleTenure.Active("Activated", "2026-12-01T00:00:00Z")),
            Row("Entra", "DirectoryRole", "role1", "u6", "User", "Global Administrator", "PIM-Eligible", RoleTenure.Eligible(null)),
            Row("Entra", "DirectoryRole", "role1", "g1", EntraScanner.MapMemberType("#microsoft.graph.group"), "Global Administrator", "DirectoryRoleAssignment", permanent),
            Row("Entra", "DirectoryRole", "role1", "sp1", EntraScanner.MapMemberType("#microsoft.graph.servicePrincipal"), "Global Administrator", "DirectoryRoleAssignment", permanent),
            // Apps with granted application permissions: sp1 (two permissions) and sp2.
            Row("Entra", "ServicePrincipal", "sp1", "sp1", "Application", "Mail.Read", "ApplicationPermission", "Granted"),
            Row("Entra", "ServicePrincipal", "sp1", "sp1", "Application", "Files.Read.All", "ApplicationPermission", "Granted"),
            Row("Entra", "ServicePrincipal", "sp2", "sp2", "Application", "User.Read.All", "ApplicationPermission", "Granted"),
            // Azure: Owner and Contributor count, Reader does not.
            Row("Azure", "Subscription", "/subscriptions/s1", "u1", "User", "Owner", "AzureRBAC"),
            Row("Azure", "ResourceGroup", "/subscriptions/s1/resourceGroups/rg", "u2", "User", "Contributor", "AzureRBAC (conditional)"),
            Row("Azure", "Subscription", "/subscriptions/s1", "u3", "User", "Reader", "AzureRBAC"),
            // Guests: the same guest in Entra and Teams is one; a SharePoint external user without an Entra id is another.
            Row("Entra", securityGroup, "g1", "guest1", guest, "Member", "Direct"),
            Row("Teams", "Team", "t1", "guest1", guest, "Member", "Direct"),
            new() { ScanId = _scanId, Category = "SharePoint", TargetType = "Site", TargetPath = "https://contoso.sharepoint.com/sites/a",
                PrincipalEntraUpn = "jane_fabrikam.com#EXT#@contoso.onmicrosoft.com", PrincipalType = externalUser, PrincipalRole = "Read" },
            // Open to everyone: one site (two claims) and one OneDrive; an organization-wide sharing link is not a location.
            Row("SharePoint", "Site", "siteA", "", everyone, "Read", "Direct"),
            Row("SharePoint", "Site", "siteA", "", SharePointPrincipal.DetermineType("c:0(.s|true"), "Read", "Direct"),
            Row("OneDrive", "Site", "odB", "", everyone, "Edit", "Direct"),
            Row("SharePoint", "File", "fileC", "", "Everyone", "Read", "SharingLink"),
            // Two mailboxes with delegates.
            Row("Exchange", "UserMailbox", "mbx1", "u1", "User", "FullAccess", "MailboxPermission"),
            Row("Exchange", "UserMailbox", "mbx1", "u2", "User", "SendAs", "RecipientPermission"),
            Row("Exchange", "SharedMailbox", "mbx2", "u2", "User", "FullAccess", "MailboxPermission"),
            // Another scan's rows never count.
            Row("Entra", "Application", "app9", "u9", "User", "Owner", "ApplicationOwner", scanId: _otherScanId)
        });

        var counts = _permRepo.GetOpenQuestionCounts(_scanId);

        Assert.Equal(3, counts["appOwners"]);
        Assert.Equal(1, counts["groupOwners"]);
        Assert.Equal(2, counts["permanentAdmins"]);
        Assert.Equal(2, counts["appsWithPermissions"]);
        Assert.Equal(2, counts["azurePrivileged"]);
        Assert.Equal(2, counts["guests"]);
        Assert.Equal(2, counts["everyoneLocations"]);
        Assert.Equal(2, counts["mailboxes"]);
    }

    [Fact]
    public void Counts_LeaveOutWhatAScanDidNotFind()
    {
        _permRepo.BulkInsert(new List<PermissionEntry>
        {
            Row("SharePoint", "Site", "siteA", "u1", "Internal User", "Read", "Direct")
        });

        Assert.Empty(_permRepo.GetOpenQuestionCounts(_scanId));
        Assert.Empty(_permRepo.GetOpenQuestionCounts(_otherScanId));
    }

    public void Dispose()
    {
        _db.Dispose();
        try { File.Delete(_dbPath); } catch { }
    }
}
