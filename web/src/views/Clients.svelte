<script>
  import PageTabs from '../PageTabs.svelte';
  import PageHeader from '../PageHeader.svelte';
  import { icons } from '../icons.svelte.js';
  import { ha, syncedReadOnly, isBackup, primaryName } from '../ha.svelte.js';
  import Devices from './Devices.svelte';
  import Accounts from './Accounts.svelte';
  import Networks from './Networks.svelte';
  import ClientGroups from './ClientGroups.svelte';
  import ClientPolicies from './ClientPolicies.svelte';
  import Access from './Access.svelte';

  // Everything that treats some clients differently, in one place: the
  // named networks that say who they are, and the two kinds of per-client
  // rules that refer to them.

  const TABS = [
    {
      id: 'devices',
      label: 'Devices',
      tagline:
        'The devices using this server, and what they are called: name them here, or let names come from DHCP leases and reverse DNS, so the logs and reports say "Kids-iPad" instead of an address.',
    },
    {
      id: 'accounts',
      label: 'DNS Accounts',
      tagline:
        'Recognise devices wherever they connect from, by the host name they use for encrypted DNS (<client id>.your-domain), as NextDNS does: give each one its own filtering, and see it by name in the logs.',
    },
    {
      id: 'networks',
      label: 'Networks',
      tagline:
        'Name your networks (LAN, VPN, IoT...) once, then pick them by name wherever the server asks which clients something applies to: filtering groups, resolution policies, recursion access, encrypted DNS access, split horizon and more.',
    },
    {
      id: 'access',
      label: 'Access',
      tagline:
        'Who may use this server: which clients may have names resolved (recursion), and networks that are refused altogether.',
    },
    {
      id: 'filtering-groups',
      label: 'Filtering Groups',
      tagline:
        "Give a set of devices their own filtering: extra allow and block rules, blocked services (TikTok, games...), blocklists and AI content categories (gambling, ads...) on top of everything else, Safe Search, whether the AI may auto-block them, and when the rules apply - for example, block social media on the kids' devices at bedtime.",
    },
    {
      id: 'resolution-policies',
      label: 'Resolution Policies',
      tagline:
        'Decide how some clients\' queries are answered: forwarded to particular upstream servers, resolved from the root servers, or refused.',
    },
  ];

  let tab = $state('devices');
  const current = $derived(TABS.find((t) => t.id === tab));
  // On an HA backup these come from the primary. The device list stays
  // browsable (its search and filters); naming a device is refused there.
  const pageTabs = $derived(
    TABS.map((t) =>
      t.id === 'devices'
        ? {
            ...t,
            notice: isBackup(ha.status)
              ? `Device names are managed on ${primaryName(ha.status)} and copied to this backup: they cannot be changed here.`
              : '',
          }
        : { ...t, readOnly: syncedReadOnly(ha.status) },
    ),
  );
</script>

<PageHeader icon={icons.clients} title="Clients" tagline={current.tagline} />

<PageTabs label="Clients" tabs={pageTabs} active={tab} onSelect={(id) => (tab = id)}>

{#if tab === 'devices'}
  <Devices />
{:else if tab === 'accounts'}
  <Accounts />
{:else if tab === 'networks'}
  <Networks />
{:else if tab === 'access'}
  <Access />
{:else if tab === 'filtering-groups'}
  <ClientGroups />
{:else}
  <ClientPolicies />
{/if}
</PageTabs>
