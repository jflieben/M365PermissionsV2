// Cloud Edition tips, per-category coverage and "what a scan leaves open". One place for what this
// module covers, what the M365Permissions Cloud Edition adds, and the wording and links used for it.
// Claims must stay verifiable against the Cloud Edition (m365permissions.com/features); keep them factual and short.
(function () {
    'use strict';

    const SITE = 'https://m365permissions.com';
    const DEMO = 'https://demo.m365permissions.com/demo';
    const NAME = 'Cloud Edition';
    const LEGACY_OFF_KEY = 'm365_cloudTips_off';
    const HIDE_KEY_PREFIX = 'm365_cloudTip_hidden_';
    const TAG = 'utm_source=m365permissions-module&utm_medium=app&utm_content=';

    let enabled = true;

    function store(key, value) {
        try { value === null ? localStorage.removeItem(key) : localStorage.setItem(key, value); } catch { /* storage blocked */ }
    }
    function read(key) {
        try { return localStorage.getItem(key); } catch { return null; }
    }
    function esc(str) {
        const d = document.createElement('div');
        d.textContent = str == null ? '' : String(str);
        return d.innerHTML.replace(/"/g, '&quot;');
    }

    /** Link to m365permissions.com, tagged with where in the module it was clicked. */
    function link(path, context) {
        const [p, hash] = String(path || '/').split('#');
        const sep = p.includes('?') ? '&' : '?';
        return `${SITE}${p}${sep}${TAG}${encodeURIComponent(context || 'general')}${hash ? '#' + hash : ''}`;
    }

    /** Link to the demo: the real product on a fictional company. */
    function demoLink(context) {
        return `${DEMO}?${TAG}${encodeURIComponent(context || 'general')}`;
    }

    // Context -> tip. demo: false for things the demo does not show.
    const TIPS = {
        riskQueue: {
            path: '/features',
            text: 'The Cloud Edition keeps a risk queue: more than 100 built-in rules ranked by severity, each finding tracked as open, fixed or ignored and re-checked on every scan, with a remediation script you review and run yourself.'
        },
        compare: {
            path: '/features',
            text: 'Comparing by hand works for spot checks. The Cloud Edition records every added and removed permission after each scheduled scan, shows them in a "permission changes over time" view and alerts by email, Teams or Microsoft Sentinel.'
        },
        trends: {
            path: '/features',
            text: 'Trends here only move when you run a scan. The Cloud Edition scans on a schedule (continuous, daily, weekly or monthly) and keeps a daily tenant score that explains each change.'
        },
        userLookup: {
            path: '/features',
            text: 'The Cloud Edition answers this down to single files and folders, through nested groups, and draws how someone can reach more than they hold (escalation paths). Every user can also look up their own access.'
        },
        policies: {
            path: '/features',
            text: 'These policies score one permission at a time. The Cloud Edition rules also combine sources: admins no MFA policy covers, privileged apps owned by ordinary users, escalation from Azure or Intune to Entra roles, anonymous links that never expire, inactive accounts that still hold access.'
        },
        escalation: {
            path: '/features',
            text: 'This module lists assignments. It does not work out escalation paths: how an app owner, group owner or Azure contributor can reach rights they do not hold. The Cloud Edition does, with the evidence for each step.'
        },
        sharingLink: {
            path: '/use-cases/sharepoint-oversharing-report',
            text: 'The Cloud Edition lists every sharing link per file and folder with its expiry and age, and flags anonymous links that never expire or can edit.'
        },
        itemLevel: {
            path: '/use-cases/sharepoint-oversharing-report',
            text: 'Below site and library level this scan counts access but does not list it. The Cloud Edition lists every file and folder with unique permissions and, after the first scan, reads only what changed.'
        },
        exchangeFolders: {
            path: '/use-cases/exchange-permissions-audit',
            text: 'Mailbox folder permissions (calendar, inbox), forwarding to outside addresses and hidden inbox rules are read by the Cloud Edition.'
        },
        schedule: {
            path: '/evaluate',
            demo: false,
            text: 'The Cloud Edition runs this scan unattended on a schedule, with a managed identity instead of your sign-in, in your own Azure subscription or hosted by JSolve.'
        },
        export: {
            path: '/features',
            text: 'The Cloud Edition has more than 30 ready reports (CSV or XLSX), can mail an executive summary PDF weekly or monthly, and has a public API for your own reporting.'
        },
        largeExport: {
            path: '/docs/api',
            demo: false,
            text: 'For data this size the Cloud Edition exports reports on the server and has a public API.'
        }
    };

    function tipsEnabled() { return enabled && read(LEGACY_OFF_KEY) !== '1'; }

    /** Follows the cloudTips setting of the module (Settings page, Set-M365Config -CloudTips). */
    function setEnabled(on) {
        enabled = on !== false;
        if (typeof on === 'boolean') store(LEGACY_OFF_KEY, null);
    }

    /** True when an older version switched tips off in this browser only; the caller moves that to the setting. */
    function legacyOff() { return read(LEGACY_OFF_KEY) === '1'; }

    function unhideTips() {
        try {
            Object.keys(localStorage).filter(k => k.startsWith(HIDE_KEY_PREFIX)).forEach(k => localStorage.removeItem(k));
        } catch { /* storage blocked */ }
    }

    function links(def, key) {
        const demo = def.demo === false ? '' : `<a href="${esc(demoLink(key))}" target="_blank" rel="noopener">See it in the demo</a> · `;
        return `${demo}<a href="${esc(link(def.path, key))}" target="_blank" rel="noopener">Learn more</a>`;
    }

    /**
     * Small dismissible tip, or '' when tips are off or this tip was hidden.
     * options.text overrides the default text; options.compact renders a single line.
     */
    function tip(key, options = {}) {
        const def = TIPS[key];
        if (!def || !tipsEnabled() || read(HIDE_KEY_PREFIX + key) === '1') return '';
        const text = options.text || def.text;
        return `<div class="cloud-tip${options.compact ? ' compact' : ''}" data-tip="${esc(key)}">
            <span class="cloud-tip-badge">${NAME}</span>
            <span class="cloud-tip-text">${esc(text)} ${links(def, key)}</span>
            <button class="cloud-tip-close" title="Hide this tip" onclick="window.M365Cloud.hideTip('${esc(key)}', this)">&#x2715;</button>
        </div>`;
    }

    function hideTip(key, button) {
        store(HIDE_KEY_PREFIX + key, '1');
        const el = button && button.closest('.cloud-tip');
        if (el) el.remove();
    }

    // What each category covers locally, and what the Cloud Edition adds on top (verified features only).
    const COVERAGE = {
        SharePoint: {
            scans: [
                'Every site collection (tenant admin list), including Teams channel sites',
                'Site collection administrators',
                'Permissions on sites, subsites, lists and libraries with unique permissions',
                'SharePoint group members expanded',
                'Sharing links (anonymous, organization, specific people) with their recipients',
                'App-only grants (Sites.Selected)'
            ],
            notCovered: ['Files and folders with unique permissions are counted, not listed', 'Sharing link expiry and age'],
            cloud: ['Every file and folder with unique permissions', 'Sharing link expiry and age', 'Copilot readiness: what everyone can open']
        },
        Entra: {
            scans: [
                'Directory role assignments: permanent, time-bound, PIM-activated and eligible, incl. administrative unit scope',
                'Members of role-assignable groups shown as role holders',
                'PIM for Groups eligibility on role-assignable groups',
                'App registrations and enterprise apps: API permissions and owners',
                'OAuth2 permission grants (admin and user consent)',
                'Group memberships and ownership, dynamic groups marked'
            ],
            notCovered: ['Escalation paths: what an owner or role holder can reach indirectly', 'Sign-in activity, MFA and Conditional Access', 'Administrative unit membership'],
            cloud: [
                'Escalation paths with the evidence per step',
                'Admins no MFA policy covers, Conditional Access report',
                'App secrets and certificates that expire or are unused',
                'Inactive accounts that still hold access',
                'Devices, Intune roles and partner (delegated admin) access'
            ]
        },
        Teams: {
            scans: ['Team owners, members and guests', 'Private and shared channel members, including teams a channel is shared with'],
            notCovered: ['Files in Teams below library level'],
            cloud: ['Files and folders in Teams sites with unique permissions', 'Apps that read a team\'s content']
        },
        Exchange: {
            scans: ['Full Access delegates', 'Send As and Send on Behalf', 'Shared, room and equipment mailboxes told apart', 'Orphaned (deleted account) entries'],
            notCovered: ['Mailbox folder permissions (calendar, inbox)', 'Forwarding and inbox rules'],
            cloud: ['Mailbox folder permissions, including calendars', 'Mail forwarded outside the organization, hidden inbox rules', 'Apps that can read every mailbox']
        },
        OneDrive: {
            scans: [
                'Every OneDrive, including leavers and unlicensed users (tenant admin list)',
                'OneDrive administrators',
                'Sharing links at any depth, with their recipients',
                'Libraries with unique permissions'
            ],
            notCovered: ['Files and folders with unique permissions are counted, not listed'],
            cloud: ['Every file and folder with unique permissions', 'Unexpected OneDrive owners', 'OneDrives of inactive users that still share']
        },
        PowerBI: {
            scans: ['Workspace roles (Admin, Member, Contributor, Viewer)', 'Personal and orphaned workspaces'],
            notCovered: ['Report and dataset level sharing'],
            cloud: ['Reports published to the web']
        },
        PowerAutomate: {
            scans: ['Flow owners and sharing', 'Power Apps owners and sharing, including apps shared with everyone', 'Custom connectors'],
            notCovered: ['Environment role assignments (Dataverse security roles)'],
            cloud: ['Dataverse security roles', 'Connections shared with everyone', 'Copilot Studio agents and who may use them']
        },
        Azure: {
            scans: [
                'Management group, subscription, resource group and resource role assignments',
                'PIM-eligible assignments',
                'Orphaned assignments of deleted principals'
            ],
            notCovered: ['Escalation from Azure to Entra (for example through a managed identity)', 'Deny assignments', 'Data-plane access such as Key Vault access policies'],
            cloud: ['Azure access that acts as a privileged Entra identity', 'Roles a broader assignment already covers', 'Resources open to the internet (management ports, public storage)']
        },
        AzureDevOps: {
            scans: ['Organizations the account belongs to', 'Project and organization security groups, nested groups expanded', 'Entra groups granted access'],
            notCovered: ['Repository, pipeline and service connection permissions'],
            cloud: []
        },
        Purview: {
            scans: ['Compliance role groups and their members'],
            notCovered: ['eDiscovery case membership'],
            cloud: []
        }
    };

    /** Scan-page card body for a category: what is scanned, what is not, and what the Cloud Edition adds. */
    function coverageHtml(category) {
        const c = COVERAGE[category];
        if (!c) return '';
        const list = (items, style) => `<ul style="margin:0 0 8px 16px;padding:0;${style || ''}">${items.map(i => `<li>${esc(i)}</li>`).join('')}</ul>`;
        let html = `<div style="color:var(--text-muted);margin-bottom:6px;font-weight:600">What is scanned</div>${list(c.scans, 'color:var(--text-secondary)')}`;
        if (c.notCovered.length)
            html += `<div style="color:var(--text-muted);margin-bottom:4px;font-weight:600">Not covered here</div>${list(c.notCovered, 'color:var(--text-muted)')}`;
        if (c.cloud.length && tipsEnabled())
            html += `<div style="color:var(--text-muted);margin-bottom:4px;font-weight:600">${NAME} adds</div>${list(c.cloud, 'color:var(--text-muted);font-style:italic')}`;
        return html;
    }

    const n = v => Number(v || 0);
    const fmt = v => n(v).toLocaleString();
    const plural = (count, one, many) => `${fmt(count)} ${n(count) === 1 ? one : many}`;

    /**
     * Facts a scan measured but did not itemize, from /api/scans/:id/insights, as short sentences.
     * Returns [] when there is nothing worth saying.
     */
    function coverageFacts(insights) {
        const facts = [];
        if (!insights) return facts;
        for (const cat of ['SharePoint', 'OneDrive']) {
            const i = insights[cat];
            if (!i) continue;
            if (n(i.sharingLinks) > 0) {
                const parts = [];
                if (n(i.anonymousLinks)) parts.push(`${fmt(i.anonymousLinks)} anonymous`);
                if (n(i.organizationLinks)) parts.push(`${fmt(i.organizationLinks)} organization-wide`);
                if (n(i.specificPeopleLinks)) parts.push(`${fmt(i.specificPeopleLinks)} specific people`);
                facts.push({ key: 'sharingLink', text: `${cat}: ${fmt(i.sharingLinks)} sharing links (${parts.join(', ')}).` });
            }
            if (n(i.itemLevelPrincipals) > 0)
                facts.push({ key: 'itemLevel', text: `${cat}: ${fmt(i.itemLevelPrincipals)} users or groups hold access to individual files, folders or items that this scan counts but does not list.` });
            if (n(i.lockedSites) + n(i.archivedSites) > 0)
                facts.push({ key: null, text: `${cat}: ${fmt(n(i.lockedSites) + n(i.archivedSites))} locked or archived site${n(i.lockedSites) + n(i.archivedSites) === 1 ? '' : 's'} could not be read.` });
        }
        for (const [cat, i] of Object.entries(insights))
            if (n(i.partialReasons) > 0)
                facts.push({ key: null, text: `${cat}: results are partial; see the scan log for the reason.` });
        return facts;
    }

    /**
     * Coverage card for a scan, or '' when there is nothing to report. options.brief leaves out the
     * sharing link and item-level counts and the tip (the caller shows them in the "leaves open" card).
     */
    function coverageCard(insights, scanId, options = {}) {
        const facts = coverageFacts(insights).filter(f => !options.brief || f.key === null);
        if (!facts.length) return '';
        const itemLevel = facts.some(f => f.key === 'itemLevel' || f.key === 'sharingLink');
        return `<div class="card coverage-card">
            <h2>Coverage of scan #${esc(scanId)}</h2>
            <ul class="coverage-facts">${facts.map(f => `<li>${esc(f.text)}</li>`).join('')}</ul>
            ${itemLevel ? tip('itemLevel') : ''}
        </div>`;
    }

    /**
     * What a scan lists but cannot judge, from /api/scans/:id/open-questions (key -> count), most
     * telling first. Each entry: found (from this tenant's scan), open (what stays unanswered here)
     * and cloud (what the Cloud Edition reads to answer it).
     */
    function openQuestions(counts) {
        const c = counts || {};
        const list = [];

        const holders = [];
        if (n(c.appOwners)) holders.push(plural(c.appOwners, 'application ownership', 'application ownerships'));
        if (n(c.groupOwners)) holders.push(plural(c.groupOwners, 'group ownership', 'group ownerships'));
        if (n(c.azurePrivileged)) holders.push(`${plural(c.azurePrivileged, 'Azure assignment', 'Azure assignments')} of Owner, Contributor or an access administrator role`);
        if (holders.length)
            list.push({
                key: 'escalation',
                found: `${holders.join(', ')}.`,
                open: 'Can any of these reach an admin role or other people\'s data through what they own or manage? This module lists the assignments; it does not follow them.',
                cloud: 'Escalation paths, step by step with the evidence, and an access graph from any principal or location.'
            });

        if (n(c.itemLevelPrincipals))
            list.push({
                key: 'itemLevel',
                found: `${plural(c.itemLevelPrincipals, 'user or group holds', 'users or groups hold')} access to individual files or folders.`,
                open: 'Which files and folders, and who exactly? Counted here, not listed.',
                cloud: 'Every file and folder with unique permissions; after the first scan only what changed is read again.'
            });

        if (n(c.sharingLinks))
            list.push({
                key: 'sharingLink',
                found: `${plural(c.sharingLinks, 'sharing link', 'sharing links')}${n(c.anonymousLinks) ? `, ${fmt(c.anonymousLinks)} of them anonymous` : ''}.`,
                open: 'When do they expire, and which have been open for years? This scan does not read that.',
                cloud: 'Expiry and age per link, with rules for anonymous links that never expire or can edit.'
            });

        if (n(c.permanentAdmins))
            list.push({
                key: 'admins',
                found: `${plural(c.permanentAdmins, 'account holds', 'accounts hold')} a permanent admin role.`,
                open: 'Does an MFA policy cover them, is a phone their only second factor, are they synced from on-premises? This scan reads the assignment, not the account.',
                cloud: 'Conditional Access coverage, authentication methods and PIM settings per admin.'
            });

        if (n(c.everyoneLocations))
            list.push({
                key: 'copilot',
                found: `${plural(c.everyoneLocations, 'site, list or library is', 'sites, lists or libraries are')} open to everyone in the organization.`,
                open: 'Microsoft 365 Copilot answers from every file a user can open. Files and folders shared with everyone further down are not listed here.',
                cloud: 'Copilot readiness: what everyone can open, and the locations that hold most of it.'
            });

        if (n(c.guests))
            list.push({
                key: 'guests',
                found: `${plural(c.guests, 'guest holds', 'guests hold')} access.`,
                open: 'Do they still sign in? Sign-in activity is not read.',
                cloud: 'Inactive accounts that still hold access, and external sharing reports.'
            });

        if (n(c.mailboxes))
            list.push({
                key: 'exchangeFolders',
                found: `${plural(c.mailboxes, 'mailbox has', 'mailboxes have')} delegates.`,
                open: 'Who can read the calendar or inbox folders, and is mail forwarded outside? Folder permissions, forwarding and inbox rules are not read.',
                cloud: 'Mailbox folder permissions, forwarding to outside addresses and hidden inbox rules.'
            });

        if (n(c.appsWithPermissions))
            list.push({
                key: 'apps',
                found: `${plural(c.appsWithPermissions, 'app holds', 'apps hold')} application permissions.`,
                open: 'Which of their secrets and certificates expire or are never used, and who added them?',
                cloud: 'Credential reports per app, unused credentials on privileged apps, credentials added by someone who does not own the app.'
            });

        return list;
    }

    /**
     * Card listing what a scan leaves open, or '' when tips are off or there is nothing to say.
     * options.limit shows only the first entries with a link to the Cloud Edition page for the rest.
     */
    function openQuestionsCard(counts, scanId, options = {}) {
        if (!tipsEnabled()) return '';
        const all = openQuestions(counts);
        if (!all.length) return '';
        const shown = options.limit ? all.slice(0, options.limit) : all;
        const context = options.context || 'open-questions';
        const more = all.length - shown.length;
        return `<div class="card open-questions">
            <h2>What scan #${esc(scanId)} leaves open</h2>
            <p class="open-questions-intro">Found in this tenant, and what this module cannot tell you about it.</p>
            <ul class="open-questions-list">${shown.map(q => `<li>
                <div class="oq-found">${esc(q.found)}</div>
                <div class="oq-open">${esc(q.open)}</div>
                <div class="oq-cloud"><span class="cloud-tip-badge">${NAME}</span> ${esc(q.cloud)}</div>
            </li>`).join('')}</ul>
            <div class="open-questions-actions">
                <a class="btn btn-primary" href="${esc(demoLink(context))}" target="_blank" rel="noopener">See these answered in the demo</a>
                <a class="btn btn-secondary" href="${esc(link('/evaluate', context))}" target="_blank" rel="noopener">How the ${NAME} runs</a>
                ${more > 0 ? `<a class="oq-more" href="#/cloud">${more} more and a side-by-side comparison</a>` : (options.limit ? '<a class="oq-more" href="#/cloud">Side-by-side comparison</a>' : '')}
            </div>
        </div>`;
    }

    // This module next to the Cloud Edition, per subject.
    const COMPARISON = [
        ['Scanning', 'On demand, from this workstation, while you are signed in', 'Scheduled (continuous, daily, weekly or monthly) and unattended with a managed identity'],
        ['Depth', 'Sites, subsites, lists and libraries, groups expanded, sharing links', 'Also every file and folder with unique permissions, sharing link expiry, mailbox folders, forwarding and inbox rules'],
        ['Beyond Microsoft 365', 'Entra ID, Azure RBAC, Azure DevOps, Power BI, Power Platform, Purview role groups', 'Also Intune and devices, Defender XDR roles, Dataverse security roles, Copilot Studio agents, Conditional Access, partner access'],
        ['What it adds up to', 'Assigned permissions, as listed', 'Escalation paths, access graph, Copilot readiness, comparison of people with their peers'],
        ['Risk', '50 policies that score single permissions, with remediation advice', 'More than 100 rules in a ranked risk queue with decisions, a tenant score with history, remediation scripts'],
        ['Changes', 'Compare two scans yourself', 'Every added and removed permission with its date, kept 400 days; alerts by email, Teams or Microsoft Sentinel'],
        ['Working together', 'Local database and exports on your machine', 'Portal with Entra ID sign-in and roles, access reviews by owners, more than 30 reports, a public API'],
        ['Where it runs', 'Your workstation, nothing to install in Azure', 'Your own Azure subscription (Azure Marketplace) or hosted by JSolve; no per-user licence, no minimum term']
    ];

    /** Table of this module next to the Cloud Edition. */
    function comparisonTable() {
        return `<table class="edition-compare">
            <thead><tr><th></th><th>This module</th><th>${NAME}</th></tr></thead>
            <tbody>${COMPARISON.map(r => `<tr><td><strong>${esc(r[0])}</strong></td><td>${esc(r[1])}</td><td>${esc(r[2])}</td></tr>`).join('')}</tbody>
        </table>`;
    }

    window.M365Cloud = {
        NAME, SITE, DEMO, link, demoLink, tip, hideTip, tipsEnabled, setEnabled, legacyOff, unhideTips,
        coverageHtml, coverageFacts, coverageCard, openQuestions, openQuestionsCard, comparisonTable, COVERAGE
    };
})();
