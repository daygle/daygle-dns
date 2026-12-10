<script>
  import PageTabs from '../PageTabs.svelte';
  import PageHeader from '../PageHeader.svelte';
  import { icons } from '../icons.svelte.js';
  import { ha, syncedReadOnly } from '../ha.svelte.js';
  import Blocklists from './Blocklists.svelte';
  import DomainLists from './DomainLists.svelte';
  import ResponseFilters from './ResponseFilters.svelte';
  import RpzZones from './RpzZones.svelte';
  import DomainCheck from '../DomainCheck.svelte';

  // The Filtering page groups everything that decides what gets blocked or
  // rewritten as tabs (same pattern as Settings, Logs and AI).
  const TABS = [
    {
      id: 'blocklists',
      label: 'Blocklists',
      tagline:
        'Block ads, trackers and malware with published lists (plain domain lists, hosts files, adblock filters or response policy zones). Lists are checked before they are saved, refresh on their own schedule, and every change applies immediately.',
    },
    {
      id: 'allow',
      label: 'Custom Allow',
      tagline:
        'Your own list of domains to always allow, for every client. A domain here is never blocked by Blocklists, Custom Block or the AI.',
    },
    {
      id: 'block',
      label: 'Custom Block',
      tagline:
        'Your own list of domains to always block, for every client, whatever Blocklists say. Custom Allow always takes precedence.',
    },
    {
      id: 'response-filters',
      label: 'Response Filters',
      tagline:
        'Rules that look at or change DNS answers: block trackers hidden behind CNAME records, force Safe Search, show a block page, and answer IPv6 lookups with IPv4 only.',
    },
    {
      id: 'rpz',
      label: 'Response Policy Zones',
      tagline:
        'DNS firewall rules in the standard RPZ format: subscribe to threat-intelligence feeds by zone transfer or URL, or write your own, with every RPZ action (NXDOMAIN, NODATA, drop, TCP-only, passthru and local data).',
    },
    {
      id: 'domain-check',
      label: 'Domain Check',
      tagline:
        'Why a domain is or is not blocked for a device: every blocklist, list, filtering group, AI classification or threat, and response policy zone it meets, in order, what each does with it, and which one decides.',
    },
  ];

  let tab = $state('blocklists');
  const current = $derived(TABS.find((t) => t.id === tab));
  // On an HA backup every filtering list and rule comes from the primary;
  // the domain check is a test and stays usable.
  const pageTabs = $derived(
    TABS.map((t) => (t.id === 'domain-check' ? t : { ...t, readOnly: syncedReadOnly(ha.status) })),
  );
</script>

<PageHeader icon={icons.filtering} title="Filtering" tagline={current.tagline} />

<PageTabs label="Filtering" tabs={pageTabs} active={tab} onSelect={(id) => (tab = id)}>

{#if tab === 'blocklists'}
  <Blocklists />
{:else if tab === 'allow' || tab === 'block'}
  <DomainLists kind={tab} />
{:else if tab === 'rpz'}
  <RpzZones />
{:else if tab === 'domain-check'}
  <div class="card"><DomainCheck /></div>
{:else}
  <ResponseFilters />
{/if}
</PageTabs>
