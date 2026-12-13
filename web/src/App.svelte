<script>
  import { tick, untrack } from 'svelte';
  import { api, setUnauthorizedHandler, getStoredUser, clearLocalSession } from './api.js';
  import Login from './views/Login.svelte';
  import Setup from './views/Setup.svelte';
  import Status from './views/Status.svelte';
  import ZonesPage from './views/ZonesPage.svelte';
  import Logs from './views/Logs.svelte';
  import Reports from './views/Reports.svelte';
  import Filtering from './views/Filtering.svelte';
  import Clients from './views/Clients.svelte';
  import Settings from './views/Settings.svelte';
  import Ai from './views/Ai.svelte';
  import Cache from './views/Cache.svelte';
  import Lookup from './views/Lookup.svelte';
  import Users from './views/Users.svelte';
  import Certificates from './views/Certificates.svelte';
  import About from './views/About.svelte';
  import Donate from './views/Donate.svelte';
  import Update from './views/Update.svelte';
  import Account from './views/Account.svelte';
  import Dhcp from './views/Dhcp.svelte';
  import Ha from './views/Ha.svelte';
  import { ha, refreshHa, backupBanner } from './ha.svelte.js';
  import { icons } from './icons.svelte.js';
  import { loadDisplayPreferences } from './datetime.svelte.js';
  import { canSeeTab } from './navigation.js';

  let view = $state('status');
  let checkingSetup = $state(getStoredUser() === null);

  // A page left open across a server update keeps running the console bundle
  // it loaded, so new features never appear until a reload. The public health
  // endpoint reports the entry bundle the *server* embeds (`console_build`);
  // when it diverges from the bundle this page is running, offer a reload.
  let consoleOutdated = $state(false);

  function runningBundle() {
    // This page runs the bundle named in the shell's module script.
    const el = document.querySelector('script[type="module"][src*="/assets/index-"]');
    const match = /assets\/(index-[^/?#]+)\.js/.exec(el?.getAttribute('src') || '');
    return match ? match[1] : '';
  }

  async function checkConsoleBuild() {
    try {
      const health = await api.health();
      const served = health?.console_build || '';
      const running = runningBundle();
      consoleOutdated = !!(served && running && served !== running);
    } catch (_) {
      // The server may be restarting mid-update: keep the current banner state.
    }
  }

  // Check shortly after mount (so an already-outdated page finds out quickly)
  // and then on a minute interval, all without reactive dependencies so the
  // effect cannot loop back into itself.
  $effect(() => {
    const first = setTimeout(checkConsoleBuild, 2000);
    const interval = setInterval(checkConsoleBuild, 60_000);
    return () => {
      clearTimeout(first);
      clearInterval(interval);
    };
  });

  // A device the Logs page opens its Query Log filtered to (set by Reports).
  let logsClient = $state(null);
  function openLogs(client) {
    logsClient = client;
    navigate('logs');
  }
  // Zone preselected on the Zones page's Records tab (remembered across visits).
  let recordZoneId = $state(null);
  let user = $state(getStoredUser());
  // Console auth is on by default, so start at the login/setup screen unless
  // a stored session says otherwise; the effect below re-verifies it (and a
  // 401 with `login: true` still forces the login screen at any time).
  let authed = $state(untrack(() => user !== null));
  // Shown only before the first admin account exists (auth setup).
  let needsSetup = $state(false);
  let logoutError = $state('');
  let signingOut = $state(false);
  let settingsPage = $state();
  // Viewer accounts are read-only: they never see the write-only views.
  const isViewer = $derived(user?.role === 'viewer');

  // The session ended (expired, revoked or signed out elsewhere): forget the
  // stored user too, so a reload starts at sign-in rather than drawing the
  // shell for a session that no longer exists.
  setUnauthorizedHandler(() => {
    clearLocalSession();
    user = null;
    drawerOpen = false;
    view = 'status';
    authed = false;
  });

  // Confirm the stored session is still live once, on mount. `api.me()` is
  // async, so its response is handled in a promise callback (never assigned
  // synchronously); this effect has no reactive dependencies and therefore
  // cannot loop back into itself.
  $effect(() => {
    const stored = getStoredUser();
    if (stored) {
      let cancelled = false;
      api.me()
        .then((me) => {
          if (cancelled || !me) return;
          // Only write when the profile differs from the stored copy, so a
          // successful re-verification cannot retrigger this effect.
          if (me.username !== user?.username || me.role !== user?.role) {
            user = me;
          }
        })
        .catch((e) => {
          if (cancelled) return;
          // A 401 with `login: true` means the session is gone: force the
          // shell to the login screen rather than relying on a later 401
          // during page interaction.
          if (e && e.needsLogin) {
            clearLocalSession();
            authed = false;
          }
        });
      return () => {
        cancelled = true;
      };
    }
    // No stored session: find out whether the first admin account still has
    // to be created, so the setup screen can be shown instead of sign-in.
    let cancelled = false;
    api.setupStatus()
      .then((s) => {
        if (!cancelled) needsSetup = !!(s && s.setup_pending);
      })
      .catch(() => {
        if (!cancelled) needsSetup = false;
      })
      .finally(() => {
        if (!cancelled) checkingSetup = false;
      });
    return () => {
      cancelled = true;
    };
  });

  async function handleLogout() {
    if (signingOut || (settingsPage && !settingsPage.allowNavigation())) return;
    signingOut = true;
    logoutError = '';
    try {
      await api.logout();
      user = null;
      authed = false;
      drawerOpen = false;
      view = 'status';
    } catch (e) {
      logoutError = `Sign out failed: ${e.message || e}. Please try again.`;
    } finally {
      signingOut = false;
    }
  }

  // Load the date/time display settings once the console is usable.
  $effect(() => {
    if (authed) loadDisplayPreferences();
  });

  // High Availability: a backup shows a banner on every page, since its
  // synced settings are edited on the primary. Rechecked every minute.
  // `/ha/status` is an admin-only read, so a viewer is not asked: the banner
  // is for a backup's administrator, who is the one who can act on it.
  $effect(() => {
    if (!authed || isViewer) return;
    refreshHa();
    const interval = setInterval(refreshHa, 60_000);
    return () => clearInterval(interval);
  });
  const haBanner = $derived(backupBanner(ha.status));

  const mobileViewport = window.matchMedia('(width < 900px)');
  let narrow = $state(mobileViewport.matches);
  let desktopExpanded = $state(true);
  let drawerOpen = $state(false);
  let menuButton = $state();
  let drawerClose = $state();
  let sidebarElement = $state();
  let mainContent = $state();

  $effect(() => {
    function resize(event) {
      narrow = event.matches;
      drawerOpen = false;
    }
    mobileViewport.addEventListener('change', resize);
    return () => mobileViewport.removeEventListener('change', resize);
  });

  async function openNavigation() {
    drawerOpen = true;
    await tick();
    drawerClose?.focus();
  }

  async function closeNavigation() {
    drawerOpen = false;
    await tick();
    menuButton?.focus();
  }

  function handleNavigationKey(event) {
    if (!drawerOpen) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      closeNavigation();
    } else if (event.key === 'Tab') {
      const buttons = sidebarElement.querySelectorAll('button:not(:disabled)');
      const first = buttons[0];
      const last = buttons[buttons.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  }

  async function navigate(next) {
    if (next !== view && settingsPage && !settingsPage.allowNavigation()) return;
    drawerOpen = false;
    view = next;
    await tick();
    window.scrollTo({ top: 0 });
    mainContent?.focus({ preventScroll: true });
  }

  // Remember the zone chosen on the Records tab so it is restored next visit.
  function setRecordZone(zoneId) {
    recordZoneId = zoneId;
  }

  // The sidebar, in sections: what the server is doing, the DNS it serves,
  // and running the server itself; About and Donate sit at the foot.
  const SECTIONS = [
    { id: 'monitor', label: 'Monitor' },
    { id: 'dns', label: 'DNS' },
    { id: 'server', label: 'Server' },
    { id: 'info', label: null },
  ];
  // `$derived`: the filter has to re-run when the role changes (a sign-in
  // or sign-out on this page), or the sidebar keeps the tabs of the role the
  // console booted with.
  const tabs = $derived(
    [
      { id: 'status', label: 'Status', icon: icons.status, section: 'monitor' },
      { id: 'reports', label: 'Reports', icon: icons.reports, section: 'monitor' },
      { id: 'logs', label: 'Logs', icon: icons.logs, section: 'monitor' },
      { id: 'zones', label: 'Zones', icon: icons.zones, adminOnly: true, section: 'dns' },
      { id: 'filtering', label: 'Filtering', icon: icons.filtering, adminOnly: true, section: 'dns' },
      { id: 'clients', label: 'Clients', icon: icons.clients, adminOnly: true, section: 'dns' },
      { id: 'dhcp', label: 'DHCP', icon: icons.dhcp, section: 'dns' },
      { id: 'ai', label: 'AI', icon: icons.ai, adminOnly: true, section: 'dns' },
      { id: 'cache', label: 'Cache', icon: icons.cache, section: 'dns' },
      { id: 'lookup', label: 'Lookup', icon: icons.lookup, adminOnly: true, section: 'dns' },
      { id: 'settings', label: 'Settings', icon: icons.settings, adminOnly: true, section: 'server' },
      { id: 'certificates', label: 'Certificates', icon: icons.certificates, section: 'server' },
      { id: 'users', label: 'Users', icon: icons.users, adminOnly: true, section: 'server' },
      { id: 'ha', label: 'High Availability', icon: icons.ha, adminOnly: true, section: 'server' },
      { id: 'update', label: 'Update', icon: icons.update, section: 'server' },
      { id: 'about', label: 'About', icon: icons.about, section: 'info' },
      { id: 'donate', label: 'Donate', icon: icons.heart, section: 'info' },
    ].filter((t) => canSeeTab(t, user?.role)),
  );
  const navSections = $derived(
    SECTIONS.map((s) => ({ ...s, items: tabs.filter((t) => t.section === s.id) })).filter(
      (s) => s.items.length,
    ),
  );
</script>

<svelte:window onkeydown={handleNavigationKey} />

{#if !authed}
  {#if checkingSetup}
    <main class="auth-page"><p role="status">Connecting to Daygle DNS…</p></main>
  {:else if needsSetup}
    <Setup />
  {:else}
    <!-- Signing in reloads the page, which starts the console afresh. -->
    <Login />
  {/if}
{:else}
  {#if consoleOutdated}
    <div class="update-banner" inert={drawerOpen}>
      <span role="status">
        Daygle DNS has been updated with new features. Reload the console to load them.
      </span>
      <button onclick={() => location.reload()}>Reload Console</button>
    </div>
  {/if}
  {#if haBanner}
    <div class="ha-banner" inert={drawerOpen} role="status">
      <span>{haBanner}</span>
      <button onclick={() => navigate('ha')}>High Availability</button>
    </div>
  {/if}
  <a class="skip-link" href="#main-content" inert={drawerOpen}>Skip to content</a>
  {#if narrow}
    <header class="mobile-bar" inert={drawerOpen}>
      <button class="menu-btn" type="button" aria-expanded={drawerOpen} aria-controls="primary-navigation" bind:this={menuButton} onclick={openNavigation}>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16" /></svg>
        Menu
      </button>
      <strong>Daygle DNS</strong>
    </header>
  {/if}
  <div class="shell">
    {#if drawerOpen}
      <div class="backdrop" role="presentation" onclick={closeNavigation}></div>
    {/if}
    <aside
      class:closed={!narrow && !desktopExpanded}
      class:drawer-open={drawerOpen}
      inert={narrow && !drawerOpen}
      bind:this={sidebarElement}
    >
      <div class="side-head">
        <div class="brand">
          <img src="/favicon.svg" width="24" height="24" alt="" />
          <strong>Daygle DNS</strong>
        </div>
        {#if narrow}
          <button type="button" class="menu-btn" aria-label="Close navigation" bind:this={drawerClose} onclick={closeNavigation}>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m6 6 12 12M18 6 6 18" /></svg>
          </button>
        {:else}
        <button
          type="button"
          class="menu-btn"
          aria-label={desktopExpanded ? 'Collapse navigation' : 'Expand navigation'}
          aria-expanded={desktopExpanded}
          aria-controls="primary-navigation"
          onclick={() => (desktopExpanded = !desktopExpanded)}
        >
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d={desktopExpanded ? icons.sidebarCollapse : icons.sidebarExpand} />
          </svg>
        </button>
        {/if}
      </div>
      <nav id="primary-navigation" aria-label="Primary navigation">
        {#each navSections as section (section.id)}
        <div class="nav-section" class:info={section.id === 'info'}>
          {#if section.label}<div class="nav-heading">{section.label}</div>{/if}
        {#each section.items as tab (tab.id)}
          <button
            class="nav-btn"
            class:active={view === tab.id}
            title={!narrow && !desktopExpanded ? tab.label : undefined}
            aria-label={tab.label}
            aria-current={view === tab.id ? 'page' : undefined}
            onclick={() => {
              logsClient = null;
              navigate(tab.id);
            }}
          >
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d={tab.icon} />
            </svg>
            <span>{tab.label}</span>
          </button>
        {/each}
        </div>
        {/each}
      </nav>
      {#if user}
        <div class="user-box">
          <div class="user-row" title={isViewer ? 'Read-only account' : 'Full administrator access'}>
            <span class="avatar" aria-hidden="true">{user.username.slice(0, 1).toUpperCase()}</span>
            <div class="user-meta">
              <div class="user-name">{user.username}</div>
              <div class="user-role" class:admin={!isViewer}>{isViewer ? 'Read-Only' : 'Administrator'}</div>
            </div>
          </div>
          {#if logoutError}<div class="auth-error" role="alert">{logoutError}</div>{/if}
          <div class="user-actions">
            <button class="secondary" class:current={view === 'account'} aria-current={view === 'account' ? 'page' : undefined} onclick={() => navigate('account')} title="Your preferences, password, two-factor login and API tokens">Account</button>
            <button class="secondary" onclick={handleLogout} disabled={signingOut}>{signingOut ? 'Signing Out…' : 'Sign Out'}</button>
          </div>
        </div>
      {/if}
    </aside>

    <main id="main-content" tabindex="-1" bind:this={mainContent} inert={drawerOpen}>
      {#if view === 'account'}
        <Account {user} />
      {:else if view === 'status' || (isViewer && !tabs.some((t) => t.id === view))}
        <Status onOpenUpdate={() => navigate('update')} />
      {:else if view === 'zones'}
        <ZonesPage {recordZoneId} onSelectZone={setRecordZone} canEdit={!isViewer} />
      {:else if view === 'filtering'}
        <Filtering />
      {:else if view === 'clients'}
        <Clients />
      {:else if view === 'dhcp'}
        <Dhcp />
      {:else if view === 'ha'}
        <Ha />
      {:else if view === 'cache'}
        <Cache canEdit={!isViewer} />
      {:else if view === 'lookup'}
        <Lookup />
      {:else if view === 'users'}
        <Users />
      {:else if view === 'certificates'}
        <Certificates />
      {:else if view === 'ai'}
        <Ai canEdit={!isViewer} />
      {:else if view === 'about'}
        <About />
      {:else if view === 'donate'}
        <Donate />
      {:else if view === 'update'}
        <Update />
      {:else if view === 'reports'}
        <Reports onShowQueries={openLogs} />
      {:else if view === 'logs'}
        {#key logsClient}
          <Logs initialClient={logsClient} />
        {/key}
      {:else}
        <Settings bind:this={settingsPage} />
      {/if}
    </main>
  </div>
{/if}

<style>
  .update-banner {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 14px;
    padding: 9px 16px;
    flex-wrap: wrap;
    background: var(--primary);
    color: #fff;
    font-size: 0.88rem;
    text-align: center;
  }
  .update-banner button {
    flex: 0 0 auto;
    padding: 4px 12px;
    font-size: 0.82rem;
    background: rgba(255, 255, 255, 0.16);
    border: 1px solid rgba(255, 255, 255, 0.75);
    color: #fff;
    white-space: nowrap;
  }
  .update-banner button:hover {
    background: rgba(255, 255, 255, 0.28);
  }

  .ha-banner {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 14px;
    padding: 8px 16px;
    flex-wrap: wrap;
    background: var(--panel-2);
    border-bottom: 2px solid var(--warn);
    font-size: 0.88rem;
    text-align: center;
  }
  .ha-banner button { flex: 0 0 auto; padding: 4px 12px; font-size: 0.82rem; }

  .shell { display: flex; min-height: 100dvh; }

  .skip-link {
    position: fixed;
    top: 8px;
    left: 8px;
    z-index: 100;
    padding: 8px 12px;
    border-radius: 6px;
    background: var(--panel);
    color: var(--text);
    transform: translateY(-150%);
  }
  .skip-link:focus { transform: translateY(0); }

  /* The sidebar's vertical spacing follows the window height, so the whole
     menu fits without a scroll bar on ordinary screens: full spacing from
     about 950px tall, tightening smoothly down to a compact layout around
     700px. Below that the nav scrolls as a last resort. */
  aside {
    --nav-pad: clamp(3px, calc((100dvh - 610px) / 34), 9px);
    --nav-space: clamp(4px, calc((100dvh - 600px) / 35), 10px);
    --side-space: clamp(10px, calc((100dvh - 500px) / 22), 20px);
    width: 220px;
    background: var(--panel);
    border-right: 1px solid var(--border);
    padding: var(--side-space) 14px;
    display: flex;
    flex-direction: column;
    gap: var(--side-space);
    position: sticky;
    top: 0;
    height: 100dvh;
    flex-shrink: 0;
  }

  .brand { display: flex; gap: 10px; align-items: center; }

  .side-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .menu-btn {
    flex: 0 0 auto;
    width: 38px;
    height: 38px;
    border-radius: 8px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    color: var(--text);
    cursor: pointer;
    padding: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .menu-btn:hover {
    border-color: var(--accent);
    color: var(--accent);
  }
  .menu-btn:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  .menu-btn svg { width: 20px; height: 20px; }

  nav { display: flex; flex-direction: column; gap: 2px; flex: 1; min-height: 0; overflow-y: auto; padding: 4px; }
  .nav-section { display: flex; flex-direction: column; gap: 2px; }
  .nav-section + .nav-section { margin-top: var(--nav-space); }
  .nav-heading {
    padding: 0 12px 2px;
    font-size: 0.68rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
  }
  /* About and Donate: smaller, at the foot of the list. */
  .nav-section.info { margin-top: auto; padding-top: var(--nav-space); }
  .nav-section.info .nav-btn { padding: min(6px, var(--nav-pad)) 12px; font-size: 0.85rem; }
  .nav-btn {
    background: none;
    color: var(--muted);
    text-align: left;
    border-radius: 6px;
    padding: var(--nav-pad) 12px;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .nav-btn:hover { background: var(--panel-2); color: var(--text); }
  .nav-btn.active { background: var(--primary); color: #fff; }
  .nav-icon {
    width: 17px;
    height: 17px;
    flex-shrink: 0;
  }

  .user-box {
    margin-top: auto;
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: min(10px, var(--side-space));
    display: flex;
    flex-direction: column;
    gap: min(10px, var(--side-space));
  }
  .user-row {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  .avatar {
    flex: 0 0 32px;
    width: 32px;
    height: 32px;
    border-radius: 50%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: rgba(91, 140, 255, 0.16);
    color: var(--accent);
    font-weight: 700;
    font-size: 0.9rem;
    text-transform: uppercase;
  }
  .user-meta { min-width: 0; }
  .user-name {
    font-weight: 600;
    font-size: 0.9rem;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .user-role {
    font-size: 0.72rem;
    color: var(--muted);
  }
  .user-role.admin { color: var(--accent); }
  .user-actions {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
  }
  .user-actions button {
    padding: 6px 4px;
    font-size: 0.8rem;
    border-radius: 6px;
  }
  .user-actions .current { border-color: var(--accent); color: var(--accent); }

  .backdrop { display: none; }
  .mobile-bar { display: none; }

  @media (prefers-reduced-motion: no-preference) {
    .skip-link { transition: transform 0.15s ease; }
  }

  main { flex: 1; min-width: 0; padding: 24px 28px; }
  main.auth-page { padding: 16px; }
  main:focus { outline: none; }

  aside.closed {
    width: 60px;
    padding: 16px 6px;
  }
  aside.closed .side-head { justify-content: center; }
  aside.closed .brand,
  aside.closed .user-box { display: none; }
  /* Icon-only navigation: labels are hidden and the buttons center. */
  aside.closed nav {
    min-height: 0;
    overflow-y: auto;
  }
  aside.closed .nav-btn {
    justify-content: center;
    padding: var(--nav-pad) 0;
  }
  aside.closed .nav-btn span { display: none; }
  aside.closed .nav-heading { display: none; }
  aside.closed .nav-section + .nav-section { margin-top: var(--nav-space); padding-top: var(--nav-space); border-top: 1px solid var(--border); }

  /* Short windows: slightly smaller menu text and a tighter account box. */
  @media (width >= 900px) and (height < 760px) {
    aside { --nav-pad: clamp(3px, calc((100dvh - 560px) / 34), 9px); }
    .nav-btn { font-size: 0.875rem; }
    .nav-section.info .nav-btn { font-size: 0.8rem; }
    .avatar { flex-basis: 26px; width: 26px; height: 26px; font-size: 0.8rem; }
    .user-actions button { padding: 4px; }
  }

  @media (width < 900px) {
    .mobile-bar {
      display: flex;
      position: sticky;
      top: 0;
      z-index: 20;
      align-items: center;
      gap: 12px;
      padding: 8px 12px;
      background: var(--panel);
      border-bottom: 1px solid var(--border);
    }
    .mobile-bar .menu-btn { width: auto; min-height: 44px; padding-inline: 10px; gap: 6px; }
    aside {
      position: fixed;
      top: 0;
      left: 0;
      z-index: 40;
      width: min(280px, calc(100% - 24px));
      visibility: hidden;
      box-shadow: var(--shadow);
    }
    aside.drawer-open { visibility: visible; }
    aside .menu-btn, aside .nav-btn, aside .user-actions button { min-height: 44px; }
    .nav-section.info .nav-btn { min-height: 44px; }
    .shell {
      display: block;
      min-height: auto;
    }
    main { padding: 16px 12px; }

    .backdrop {
      display: block;
      position: fixed;
      inset: 0;
      z-index: 30;
      background: rgba(0, 0, 0, 0.5);
    }
  }

</style>
