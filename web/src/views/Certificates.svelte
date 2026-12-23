<script>
  import Modal from '../Modal.svelte';
  import { onMount } from 'svelte';
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { asShown } from '../shownItems.js';
  import PageHeader from '../PageHeader.svelte';
  import { icons } from '../icons.svelte.js';
  import { formatDate, formatDateTime } from '../datetime.svelte.js';
  import { ha, acmeReadOnly } from '../ha.svelte.js';
  import { changedFields, conflictOf, keepTogether, withChanges, withVersions, withoutVersions } from '../savedForms.js';

  let certs = $state([]);
  let loading = $state(true);
  let busy = $state(false);
  let error = $state(null);
  let notice = $state(null);
  let warning = $state(null);

  // Add/replace dialog (null when closed). `replacing` is the name of the
  // certificate being replaced, which fixes the name and the upload mode.
  let form = $state(null);
  let formError = $state(null);

  // ACME (Let's Encrypt) settings, and its dialog (null when closed).
  let acme = $state(null);
  let acmeForm = $state(null);
  // What the dialog was filled in from, with the version of the stored token.
  let acmeLoaded = null;
  let acmeVersions = null;
  let acmeError = $state(null);

  const me = getStoredUser();
  const isViewer = me?.role === 'viewer';
  const DAY = 86400000;
  const SOON_DAYS = 30;

  // High Availability: a primary chooses which certificates the backup
  // gets; on a backup those arrive read-only until made local.
  const haPrimary = $derived(ha.status?.enabled && ha.status.role === 'primary');
  // On a backup the primary's Let's Encrypt settings arrive by sync.
  const acmeSynced = $derived(acmeReadOnly(ha.status));

  async function setShared(cert, shared) {
    busy = true;
    error = null;
    notice = null;
    try {
      await api.haShareCertificate(cert.name, shared, asShown('certificate', cert));
      notice = shared
        ? `${cert.name} is shared: the backup gets it on its next sync.`
        : `${cert.name} is no longer shared. The backup keeps its copy until it is replaced there.`;
      await load();
    } catch (e) {
      const failed = formatApiError(e);
      await load(); // It may be gone.
      error = failed;
    } finally {
      busy = false;
    }
  }

  async function localize(cert) {
    busy = true;
    error = null;
    notice = null;
    try {
      await api.haLocalizeCertificate(cert.name, asShown('certificate', cert));
      notice = `${cert.name} is now this node's own certificate.`;
      await load();
    } catch (e) {
      await load();
      error = formatApiError(e);
    } finally {
      busy = false;
    }
  }

  // A request or renewal this page started and is following: its notice
  // gives way to the outcome once the certificate is no longer pending.
  let following = null;

  function follow(name, text, done) {
    notice = text;
    following = { name, text, done };
  }

  function settle() {
    if (!following) return;
    const cert = certs.find((c) => c.name === following.name);
    if (cert?.acme?.status === 'pending') return;
    const { text, done } = following;
    following = null;
    // Another action has put up its own notice since: leave it.
    if (notice !== text) return;
    if (cert?.acme?.status === 'valid') {
      notice = `Certificate '${cert.name}' ${done}${cert.not_after ? `, valid until ${formatDate(cert.not_after)}` : ''}.`;
    } else {
      // A failure has its own card with the CA's reason.
      notice = null;
    }
  }

  // `poll` is the refresh while a certificate is requested: it leaves the
  // error of an action on the page and clears only its own.
  let pollError = null;
  async function load(poll = false) {
    if (!poll) error = null;
    try {
      certs = await api.certificates();
      if (error === pollError) error = null;
      settle();
      if (!isViewer && !acme) acme = await api.acmeSettings();
    } catch (e) {
      if (poll) pollError = formatApiError(e);
      if (!poll || !error) error = formatApiError(e);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    load();
  });

  // Follow certificates being requested from the CA.
  const requesting = $derived(certs.some((c) => c.acme?.status === 'pending'));
  $effect(() => {
    if (!requesting) return;
    const id = setInterval(() => load(true), 2000);
    return () => clearInterval(id);
  });

  // Which CA the settings point at, for the dialog's picker.
  function caChoice(settings) {
    const dir = (settings.directory || '').trim();
    if (!dir || dir === acme?.lets_encrypt) return 'letsencrypt';
    if (dir === acme?.lets_encrypt_staging) return 'staging';
    return 'custom';
  }

  function acmeFormOf(s) {
    return { ...s, ca: caChoice(s), renew_days: s.renew_days || 30 };
  }

  function openAcme() {
    acmeError = null;
    acmeForm = acmeFormOf(acme?.settings || {});
    acmeVersions = acme?.secret_versions;
    acmeLoaded = withVersions(acmePayload(acmeForm), acmeVersions);
  }

  function acmePayload(f) {
    return {
      email: (f.email || '').trim(),
      directory: f.ca === 'letsencrypt' ? '' : f.ca === 'staging' ? acme.lets_encrypt_staging : (f.directory || '').trim(),
      agree_terms: !!f.agree_terms,
      ca_certificate: f.ca === 'custom' ? (f.ca_certificate || '') : '',
      renew_days: Number(f.renew_days) || 30,
      // '[redacted]' (sent back unchanged) keeps the stored token.
      cloudflare_api_token: (f.cloudflare_api_token || '').trim(),
    };
  }

  const OF_CA = ['directory', 'ca_certificate', 'agree_terms'];

  async function saveAcme(e) {
    e.preventDefault();
    acmeError = null;
    busy = true;
    try {
      // The API replaces all the settings: put what was changed here on top
      // of the ones saved now. The terms are those of the CA shown.
      acme = await api.changeAcmeSettings(({ settings, secret_versions: versions }) => {
        const saved = withVersions(acmePayload(acmeFormOf(settings)), versions);
        const edited = withVersions(acmePayload(acmeForm), acmeVersions);
        const conflict = conflictOf(saved, acmeLoaded, edited, OF_CA);
        const next = withoutVersions(
          keepTogether(withChanges(saved, acmeLoaded, edited), acmeLoaded, edited, OF_CA),
        );
        acmeForm = acmeFormOf(next);
        acmeLoaded = saved;
        acmeVersions = versions;
        if (conflict) throw conflict;
        return next;
      });
      acmeForm = null;
      notice = 'Let\'s Encrypt settings saved.';
    } catch (err) {
      acmeError = formatApiError(err);
    } finally {
      busy = false;
    }
  }

  async function renew(cert) {
    busy = true;
    notice = warning = error = null;
    try {
      await api.renewCertificate(cert.name);
      follow(cert.name, `Renewing '${cert.name}'...`, 'renewed');
      await load();
    } catch (err) {
      error = formatApiError(err);
    } finally {
      busy = false;
    }
  }

  function caName() {
    const dir = acme?.directory_url || '';
    if (dir === acme?.lets_encrypt) return 'Let\'s Encrypt';
    if (dir === acme?.lets_encrypt_staging) return 'Let\'s Encrypt (Staging)';
    return 'the ACME CA';
  }

  function openAdd() {
    notice = warning = null;
    formError = null;
    form = {
      replacing: null, mode: 'self', name: '', serverName: '', addresses: '', certPem: '', keyPem: '',
      domains: '', challenge: 'http', email: acme?.settings?.email || '', shown: requestSettings(acme), agree: !!acme?.settings?.agree_terms,
      cloudflareToken: '',
    };
  }

  // The ACME settings that the request form can change.
  function requestSettings(from) {
    const { email = '', cloudflare_api_token = '' } = from?.settings || {};
    return withVersions({ email, cloudflare_api_token }, from?.secret_versions);
  }

  function openReplace(cert) {
    notice = warning = null;
    formError = null;
    form = { replacing: cert.name, replaced: cert, mode: 'upload', name: cert.name, serverName: '', addresses: '', certPem: '', keyPem: '' };
  }

  function closeForm() {
    if (!busy) form = null;
  }

  function readFile(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ''));
      reader.onerror = () => reject(reader.error);
      reader.readAsText(file);
    });
  }

  async function pickFile(input, field) {
    const file = input.files?.[0];
    if (!file) return;
    try {
      const text = (await readFile(file)).trim() + '\n';
      if (field === 'cert') form.certPem = text;
      else form.keyPem = text;
    } catch (e) {
      formError = `Could not read ${file.name}: ${e}`;
    }
  }

  async function saveCert(e) {
    e.preventDefault();
    formError = null;
    const name = form.name.trim();
    if (!name) {
      formError = 'Give the certificate a name.';
      return;
    }
    if (!form.replacing && certs.some((c) => c.name === name)) {
      formError = `There is already a certificate named '${name}'. Use Replace on it to upload a renewal.`;
      return;
    }
    if (form.mode === 'upload' && (!form.certPem.trim() || !form.keyPem.trim())) {
      formError = 'Both the certificate and its private key are needed.';
      return;
    }
    if (form.mode === 'self' && !form.serverName.trim()) {
      formError = 'Enter the name clients will use to reach this server.';
      return;
    }
    if (form.mode === 'acme') {
      await requestAcme(name);
      return;
    }
    busy = true;
    try {
      const payload = form.mode === 'self'
        ? { name, server_name: form.serverName.trim(), addresses: (form.addresses || '').split(/[\s,]+/).filter(Boolean) }
        : { name, cert_pem: form.certPem.trim() + '\n', key_pem: form.keyPem.trim() + '\n' };
      const saved = form.replacing
        ? await api.replaceCertificate(payload, asShown('certificate', form.replaced))
        : await api.createCertificate(payload);
      const used = saved?.in_use?.length ? ` The ${listJoin(saved.in_use)} listener${saved.in_use.length === 1 ? ' uses' : 's use'} it now.` : '';
      notice = form.replacing
        ? `Certificate '${name}' replaced.${used}`
        : form.mode === 'self'
          ? `Self-signed certificate '${name}' created.`
          : `Certificate '${name}' uploaded.`;
      const st = status(saved || {});
      if (st.kind === 'expired' || st.kind === 'future') warning = `Note: ${st.text.toLowerCase()} - clients will reject it.`;
      form = null;
      await load();
    } catch (err) {
      await load();
      if (form.replacing) form.replaced = certs.find((c) => c.name === form.replacing) || form.replaced;
      formError = formatApiError(err);
    } finally {
      busy = false;
    }
  }

  async function requestAcme(name) {
    const domains = form.domains.split(/[\s,]+/).map((d) => d.trim()).filter(Boolean);
    if (!domains.length) {
      formError = 'Enter the domain names the certificate is for.';
      return;
    }
    if (!form.agree) {
      formError = `Accept the terms of service of ${caName()} to continue.`;
      return;
    }
    const token = form.challenge === 'cloudflare' ? form.cloudflareToken.trim() : '';
    const email = form.email.trim();
    busy = true;
    try {
      const shownCa = acme.directory_url;
      const saved = await api.changeAcmeSettings((fresh) => {
        acme = fresh;
        if (acme.directory_url !== shownCa) {
          form.agree = !!acme.settings.agree_terms;
          throw new Error(`The certificate authority was changed to ${caName()} (${acme.directory_url}) since this page was opened. Check its terms of service and try again.`);
        }
        if (form.challenge === 'cloudflare' && !token && !acme.settings.cloudflare_api_token) {
          throw new Error('Enter a Cloudflare API token with DNS edit rights for the zone.');
        }
        // Left blank, both stay as they are.
        const [now, shown] = [requestSettings(acme), form.shown];
        const mine = { email: email || shown.email, cloudflare_api_token: token || shown.cloudflare_api_token };
        const conflict = conflictOf(now, shown, mine);
        const next = withoutVersions(withChanges(now, shown, mine));
        form.shown = now;
        if (conflict) throw conflict;
        const settings = { ...acme.settings, agree_terms: true, ...next };
        return Object.keys(changedFields(acme.settings, settings)).length > 0 ? settings : null;
      });
      if (saved) acme = saved;
      await api.requestAcmeCertificate({ name, domains, challenge: form.challenge });
      follow(name, `Requesting '${name}' from ${caName()}. This usually takes under a minute.`, 'issued');
      form = null;
      await load();
    } catch (err) {
      formError = formatApiError(err);
    } finally {
      busy = false;
    }
  }

  async function remove(cert) {
    if (!confirm(`Delete certificate '${cert.name}'?`)) return;
    busy = true;
    notice = warning = error = null;
    try {
      await api.deleteCertificate(cert.name, asShown('certificate', cert));
      notice = `Certificate '${cert.name}' deleted.`;
      await load();
    } catch (err) {
      await load();
      error = formatApiError(err);
    } finally {
      busy = false;
    }
  }

  // Validity state for the Expires column.
  function status(cert) {
    if (!cert.not_after) return { kind: 'unknown', text: 'Unknown' };
    const now = Date.now();
    const end = Date.parse(cert.not_after);
    const start = Date.parse(cert.not_before);
    if (start > now) return { kind: 'future', text: `Not Valid Until ${formatDate(start)}` };
    if (end <= now) return { kind: 'expired', text: 'Expired' };
    const days = Math.floor((end - now) / DAY);
    if (days > 365 * 100) return { kind: 'ok', text: 'Does Not Expire' };
    if (days < SOON_DAYS) return { kind: 'soon', text: days === 0 ? 'Expires Today' : `Expires in ${days} Day${days === 1 ? '' : 's'}` };
    return { kind: 'ok', text: 'Valid' };
  }

  function covers(cert) {
    const names = (cert.names || []).filter(Boolean);
    if (names.length) return names;
    return cert.server_name ? [cert.server_name] : [];
  }

  // ["DoT", "DoH", "DoQ"] -> "DoT, DoH and DoQ".
  function listJoin(items) {
    return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
  }

  const attention = $derived(certs.filter((c) => ['expired', 'soon', 'future'].includes(status(c).kind) && c.in_use?.length));
</script>

<PageHeader icon={icons.certificates} title="Certificates">
  {#snippet tagline()}
    TLS certificates for this web console (HTTPS) and the encrypted DNS
    listeners (DNS over TLS, HTTPS and QUIC). Get one from Let's Encrypt
    (renewed automatically), create a self-signed one, or upload one from
    any certificate authority. Private keys stay on the server and are
    never sent back to the browser.
  {/snippet}
</PageHeader>

{#if notice}
  <div class="card" style="border-color: var(--ok); margin-bottom: 14px">{notice}</div>
{/if}
{#if warning}
  <div class="card warn-card" style="margin-bottom: 14px">{warning}</div>
{/if}
{#if error}
  <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{error}</div>
{/if}
{#each attention as cert (cert.name)}
  <div class="card warn-card" class:expired={status(cert).kind !== 'soon'} style="margin-bottom: 14px">
    <strong>{cert.name}</strong> is used by {listJoin(cert.in_use)} and
    {status(cert).kind === 'expired' ? 'has expired' : status(cert).text.toLowerCase()}.
    {#if !isViewer}
      {#if cert.acme}It renews automatically; use <strong>Renew Now</strong> to try straight away.{:else}Upload a renewed certificate with <strong>Replace</strong>.{/if}
    {/if}
  </div>
{/each}
{#each certs.filter((c) => c.p256_ca) as cert (cert.name)}
  <div class="card warn-card" class:expired={cert.in_use?.length} style="margin-bottom: 14px">
    {#if cert.self_signed}
      <strong>{cert.name}</strong> is self-signed with an ECDSA P-256 key, which makes it a P-256
      certificate authority.
    {:else}
      <strong>{cert.name}</strong> chains to <strong>{cert.p256_ca}</strong>, a certificate
      authority with an ECDSA P-256 key.
    {/if}
    Windows stops trusting P-256 roots on February 23, 2027, and Chrome, Edge and Firefox stop
    trusting any P-256 certificate authority on March 15, 2027.
    {#if !isViewer}
      {#if cert.acme}Use <strong>Renew Now</strong> to get a new certificate.{:else if cert.self_signed}Add a new
      self-signed certificate (now P-384), switch to it in Settings, and have clients trust it.{:else}Replace
      it with one from a certificate authority whose chain does not use P-256.{/if}
    {/if}
  </div>
{/each}
{#each certs.filter((c) => c.acme?.status === 'failed') as cert (cert.name)}
  <div class="card warn-card expired" style="margin-bottom: 14px">
    <strong>{cert.name}</strong> could not be {cert.not_after ? 'renewed' : 'issued'}: {cert.acme.last_error}
  </div>
{/each}

<div class="card">
  <div class="spread" style="margin-bottom: 10px">
    <h3 style="margin: 0">Certificates ({certs.length})</h3>
    {#if !isViewer}
      <div class="row" style="gap: 8px">
        <button class="secondary" onclick={openAcme} disabled={!acme}>Let's Encrypt Settings</button>
        <button onclick={openAdd}>Add Certificate</button>
      </div>
    {/if}
  </div>

  {#if loading}
    <p class="muted">Loading...</p>
  {:else if certs.length === 0}
    <p class="muted">
      No certificates yet.
      {#if !isViewer}Create a self-signed one to get started, or upload one from your certificate authority.{/if}
    </p>
  {:else}
    <div class="table-wrap">
      <table class="stacked-rows">
        <thead>
          <tr><th>Name</th><th>For</th><th>Issued By</th><th>Last Modified</th><th>Expires</th><th>Used By</th>{#if !isViewer}<th class="num">Actions</th>{/if}</tr>
        </thead>
        <tbody>
          {#each certs as cert (cert.name)}
            {@const st = status(cert)}
            <tr>
              <td><span class="stack-label">Name</span><strong>{cert.name}</strong></td>
              <td><span class="stack-label">For</span><span class="stack-value">
                {#each covers(cert) as n}<div><code>{n}</code></div>{:else}<span class="muted">-</span>{/each}
              </span></td>
              <td><span class="stack-label">Issued By</span><span class="stack-value">
                {#if cert.self_signed}
                  <span class="pill" title="Clients must be told to trust this certificate">Self-Signed</span>
                {:else if cert.issuer}
                  {cert.issuer}
                {:else if !cert.acme}
                  <span class="muted">-</span>
                {/if}
                {#if cert.key_type}
                  <div class="muted" title="The certificate's key">{cert.key_type}</div>
                {/if}
                {#if cert.p256_ca}
                  <span class="pill err" title="Distrusted by Windows from February 23, 2027 and by Chrome, Edge and Firefox from March 15, 2027">P-256 Authority</span>
                {/if}
                {#if cert.acme}
                  <div class="acme">
                    {#if cert.acme.status === 'pending'}
                      <span class="pill warn">{cert.not_after ? 'Renewing...' : 'Requesting...'}</span>
                    {:else if cert.acme.status === 'failed'}
                      <span class="pill err" title={cert.acme.last_error}>{cert.not_after ? 'Renewal Failed' : 'Request Failed'}</span>
                    {:else}
                      <span class="muted">Renews Automatically</span>
                    {/if}
                  </div>
                {/if}
              </span></td>
              <!-- created_at is rewritten on every replace/renewal, so it is
                   the last-modified time. Pending ACME requests have none. -->
              <td class="muted nowrap" title={cert.created_at || ''}><span class="stack-label">Last Modified</span>
                {cert.created_at ? formatDateTime(cert.created_at) : '-'}
              </td>
              <td class="nowrap"><span class="stack-label">Expires</span><span class="stack-value">
                {#if cert.not_after && st.text !== 'Does Not Expire'}<div>{formatDate(cert.not_after)}</div>{/if}
                <span
                  class="pill"
                  class:ok={st.kind === 'ok'}
                  class:err={st.kind === 'expired' || st.kind === 'future'}
                  class:warn={st.kind === 'soon'}
                >{st.text}</span>
              </span></td>
              <td><span class="stack-label">Used By</span><span class="stack-value">
                {#if cert.in_use?.length}
                  {#each cert.in_use as l (l)}<span class="pill used">{l}</span>{/each}
                {:else}
                  <span class="muted">Not Used</span>
                {/if}
                {#if cert.synced}<span class="pill" title="Copied from the primary; renewed there">Synced from Primary</span>{/if}
                {#if cert.shared && haPrimary}<span class="pill ok" title="Copied to the backup on each sync">Shared with Backup</span>{/if}
              </span></td>
              {#if !isViewer}
                <td class="num actions-cell">
                  <div class="row" style="gap: 6px; justify-content: flex-end; flex-wrap: nowrap">
                    {#if haPrimary}
                      <IconButton
                        icon="duplicate"
                        label={cert.shared ? `Stop sharing ${cert.name} with the backup` : `Share ${cert.name} with the backup`}
                        disabled={busy}
                        onclick={() => setShared(cert, !cert.shared)}
                      />
                    {/if}
                    {#if cert.synced}
                      <IconButton icon="pin" label="Make local: keep this copy as this node's own certificate" disabled={busy} onclick={() => localize(cert)} />
                    {:else if cert.acme}
                      <IconButton icon="refresh" label={cert.not_after ? 'Renew now: ask the CA for a new certificate' : 'Retry: ask the CA for the certificate again'} disabled={busy || cert.acme.status === 'pending'} onclick={() => renew(cert)} />
                    {:else}
                      <IconButton icon="upload" label="Replace: upload a renewed certificate under this name" onclick={() => openReplace(cert)} />
                    {/if}
                    <IconButton
                      icon="delete"
                      variant="danger"
                      disabled={busy || cert.synced || cert.in_use?.length > 0}
                      title={cert.in_use?.length ? `Used by ${cert.in_use.join(', ')}: choose another certificate in Settings first` : `Delete ${cert.name}`}
                      label="Delete {cert.name}"
                      onclick={() => remove(cert)}
                    />
                  </div>
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <div class="spread">
    <p class="muted help" style="margin: 0">
      Choose the web console's certificate in Settings → General, and the
      encrypted DNS listeners' in Settings → DNS Listeners. Replacing a
      certificate in use applies at once. For the web console, upload one
      issued for the name you browse to, so browsers trust it.
    </p>
  </div>
</div>

{#if form}
  <Modal labelledBy="cert-title" width={680} onDismiss={() => closeForm()}>
    <form onsubmit={saveCert}>
      <div class="spread modal-title">
        <h3 id="cert-title" style="margin: 0">{form.replacing ? `Replace Certificate - ${form.replacing}` : 'Add Certificate'}</h3>
        <button type="button" class="secondary" style="padding: 2px 10px" onclick={closeForm} aria-label="Close">✕</button>
      </div>
      {#if formError}<p class="dialog-error">{formError}</p>{/if}

      {#if !form.replacing}
        <div class="choices" role="radiogroup" aria-label="Certificate source">
          <label class="choice" class:on={form.mode === 'self'}>
            <input type="radio" bind:group={form.mode} value="self" />
            <span>
              <strong>Generate Self-Signed</strong>
              <small>Quick and free. Clients will only accept it if they are told to trust it, so it suits testing and private networks.</small>
            </span>
          </label>
          <label class="choice" class:on={form.mode === 'acme'}>
            <input type="radio" bind:group={form.mode} value="acme" />
            <span>
              <strong>Let's Encrypt</strong>
              <small>Free and trusted everywhere, issued and renewed automatically. You prove the names are yours over the web or DNS (including Cloudflare).</small>
            </span>
          </label>
          <label class="choice" class:on={form.mode === 'upload'}>
            <input type="radio" bind:group={form.mode} value="upload" />
            <span>
              <strong>Upload Certificate</strong>
              <small>From any certificate authority. Trusted by clients automatically; you replace it before it expires.</small>
            </span>
          </label>
        </div>
        <label class="full">
          <span>Name</span>
          <input type="text" bind:value={form.name} placeholder="lan-dns" autocomplete="off" spellcheck="false" />
        </label>
        <p class="muted help">How the certificate is listed and picked in Settings.</p>
      {:else}
        <p class="muted help" style="margin-top: 0">
          Upload the renewed certificate and its key. Listeners using
          '{form.replacing}' switch to it straight away.
        </p>
      {/if}

      {#if form.mode === 'acme'}
        <label class="full">
          <span>Domain Names (one per line)</span>
          <textarea rows="3" bind:value={form.domains} placeholder={'dns.example.com\n*.example.com'} spellcheck="false"></textarea>
        </label>
        <div class="choices spaced" role="radiogroup" aria-label="How to prove the names are yours">
          <label class="choice" class:on={form.challenge === 'http'}>
            <input type="radio" bind:group={form.challenge} value="http" />
            <span>
              <strong>Web Console (HTTP)</strong>
              <small>{caName()} connects to each name on port 80, which must reach this console's HTTP listener (directly, or forwarded by your router).</small>
            </span>
          </label>
          <label class="choice" class:on={form.challenge === 'dns'}>
            <input type="radio" bind:group={form.challenge} value="dns" />
            <span>
              <strong>DNS Zone Hosted Here</strong>
              <small>A temporary TXT record in the name's zone on this server, which must be the zone's public DNS server. If the domain's DNS is elsewhere, add a CNAME there once from <code>_acme-challenge.&lt;name&gt;</code> to a name in a zone this server serves publicly. Needed for wildcards (*.example.com), such as DNS accounts' *.dns.example.com.</small>
            </span>
          </label>
          <label class="choice" class:on={form.challenge === 'cloudflare'}>
            <input type="radio" bind:group={form.challenge} value="cloudflare" />
            <span>
              <strong>Cloudflare DNS</strong>
              <small>For a domain whose DNS is at Cloudflare: a temporary TXT record is added there with your API token and removed afterwards. Nothing here needs to be reachable from the internet. Works for wildcards.</small>
            </span>
          </label>
        </div>
        {#if form.challenge === 'cloudflare'}
          <label class="full">
            <span>Cloudflare API Token</span>
            <input type="password" bind:value={form.cloudflareToken} placeholder={acme?.settings?.cloudflare_api_token ? 'Saved; leave blank to keep it' : 'Token with Zone → DNS → Edit'} autocomplete="off" spellcheck="false" />
            <small class="muted">Create it at Cloudflare under My Profile → API Tokens with the "Edit zone DNS" template, limited to the domain's zone. Don't keep a CNAME at <code>_acme-challenge.&lt;name&gt;</code> there: it would conflict with the TXT record.</small>
          </label>
        {/if}
        {#if !acme?.settings?.agree_terms}
          <label class="full">
            <span>Email for Expiry Notices (Optional)</span>
            <input type="email" bind:value={form.email} placeholder="you@example.com" autocomplete="email" />
          </label>
          <label class="check full">
            <input type="checkbox" bind:checked={form.agree} />
            <span>I accept the terms of service of {caName()}{#if caName().startsWith('Let')}{' '}(<a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener">Subscriber Agreement</a>){/if}.</span>
          </label>
        {/if}
        <p class="muted help">
          The certificate is renewed {acme?.settings?.renew_days || 30} days before it expires, and listeners
          using it switch to the renewal straight away.
        </p>
      {:else if form.mode === 'self'}
        <label class="full">
          <span>Server Name</span>
          <input type="text" bind:value={form.serverName} placeholder="dns.example.com" autocomplete="off" spellcheck="false" />
        </label>
        <p class="muted help">The name clients use to reach this server; the certificate is issued for it (and for localhost).</p>
        <label class="full">
          <span>IP Addresses (Optional)</span>
          <input type="text" bind:value={form.addresses} placeholder="192.168.1.10, fd00::53" autocomplete="off" spellcheck="false" />
        </label>
        <p class="muted help">
          This server's addresses, separated by commas. Windows and Apple devices only switch to encrypted DNS
          by themselves (Automatic Discovery) when the certificate names the address they use for plain DNS,
          and they must also trust this certificate.
        </p>
      {:else}
        <div class="grid2">
          <label>
            <span>Certificate (PEM)</span>
            <input type="file" accept=".pem,.crt,.cer" onchange={(e) => pickFile(e.currentTarget, 'cert')} />
            <textarea rows="5" bind:value={form.certPem} placeholder="-----BEGIN CERTIFICATE-----&#10;... or paste here" spellcheck="false"></textarea>
          </label>
          <label>
            <span>Private Key (PEM)</span>
            <input type="file" accept=".pem,.key" onchange={(e) => pickFile(e.currentTarget, 'key')} />
            <textarea rows="5" bind:value={form.keyPem} placeholder="-----BEGIN PRIVATE KEY-----&#10;... or paste here" spellcheck="false"></textarea>
          </label>
        </div>
        <p class="muted help">
          Use the full chain (your certificate first, then the intermediates;
          Let's Encrypt calls it <code>fullchain.pem</code>) and the matching
          private key. The pair is checked before it is saved.
        </p>
      {/if}

      <div class="row actions">
        <button type="submit" disabled={busy || !form.name.trim()}>
          {busy ? 'Saving...' : form.replacing ? 'Replace Certificate' : form.mode === 'self' ? 'Create Certificate' : form.mode === 'acme' ? 'Request Certificate' : 'Upload Certificate'}
        </button>
        <button type="button" class="secondary" onclick={closeForm} disabled={busy}>Cancel</button>
      </div>
    </form>
  </Modal>
{/if}

{#if acmeForm}
  <Modal labelledBy="acme-title" width={680} onDismiss={() => !busy && (acmeForm = null)}>
    <form onsubmit={saveAcme}>
      <div class="spread modal-title">
        <h3 id="acme-title" style="margin: 0">Let's Encrypt Settings</h3>
        <button type="button" class="secondary" style="padding: 2px 10px" onclick={() => (acmeForm = null)} aria-label="Close">✕</button>
      </div>
      {#if acmeError}<p class="dialog-error">{acmeError}</p>{/if}
      {#if acmeSynced}<p class="muted help" style="margin-top: 0">{acmeSynced}</p>{/if}
      <fieldset class="plain" disabled={!!acmeSynced}>
      <label>
        <span>Certificate Authority</span>
        <select bind:value={acmeForm.ca}>
          <option value="letsencrypt">Let's Encrypt</option>
          <option value="staging">Let's Encrypt Staging (for testing, not trusted)</option>
          <option value="custom">Another ACME CA</option>
        </select>
      </label>
      {#if acmeForm.ca === 'custom'}
        <label class="full">
          <span>Directory URL</span>
          <input type="url" bind:value={acmeForm.directory} placeholder="https://ca.internal/acme/acme/directory" spellcheck="false" />
        </label>
        <label class="full">
          <span>CA Root Certificate (PEM, if not publicly trusted)</span>
          <textarea rows="4" bind:value={acmeForm.ca_certificate} placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false"></textarea>
        </label>
      {/if}
      <div class="grid2">
        <label>
          <span>Email for Expiry Notices (Optional)</span>
          <input type="email" bind:value={acmeForm.email} placeholder="you@example.com" autocomplete="email" />
        </label>
        <label>
          <span>Renew Days Before Expiry</span>
          <input type="number" min="1" max="60" bind:value={acmeForm.renew_days} />
        </label>
      </div>
      <label class="full">
        <span>Cloudflare API Token (for the Cloudflare DNS challenge)</span>
        <input type="password" bind:value={acmeForm.cloudflare_api_token} placeholder="Token with Zone → DNS → Edit" autocomplete="off" spellcheck="false" />
      </label>
      <label class="check full">
        <input type="checkbox" bind:checked={acmeForm.agree_terms} />
        <span>I accept the CA's terms of service{#if acmeForm.ca !== 'custom'}{' '}(<a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener">Let's Encrypt Subscriber Agreement</a>){/if}.</span>
      </label>
      <p class="muted help">
        Certificates are checked twice a day and renewed automatically. A
        private CA such as step-ca works too: give its ACME directory and,
        if browsers do not trust it, its root certificate.
      </p>
      </fieldset>
      <div class="row actions">
        <button type="submit" disabled={busy || !!acmeSynced}>{busy ? 'Saving...' : 'Save Settings'}</button>
        <button type="button" class="secondary" onclick={() => (acmeForm = null)} disabled={busy}>Cancel</button>
      </div>
    </form>
  </Modal>
{/if}

<style>
  /* Groups the Let's Encrypt fields to disable them together, without
     changing the dialog's layout. */
  fieldset.plain { display: contents; }
  .check { flex-direction: row; align-items: flex-start; gap: 8px; }
  .check input { width: auto; margin-top: 2px; }
  .check span { color: var(--text); }
  .acme { margin-top: 4px; font-size: 0.8rem; }
  .choices.spaced { margin-top: 12px; }
  label { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; }
  label span { color: var(--muted); }
  .full { margin-top: 12px; }
  .nowrap { white-space: nowrap; }
  .nowrap div { margin-bottom: 4px; }
  .pill.used { border-color: var(--accent); margin-right: 4px; }
  .pill.warn { color: var(--warn); border-color: var(--warn); }
  .warn-card { border-color: var(--warn); }
  .warn-card.expired { border-color: var(--danger); }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 12px; }
  textarea { font: 0.8rem/1.4 ui-monospace, 'Cascadia Code', Consolas, monospace; width: 100%; }
  input[type='file'] { font-size: 0.8rem; }
  .choices { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
  .choice {
    flex-direction: row;
    align-items: flex-start;
    gap: 8px;
    padding: 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
    cursor: pointer;
  }
  .choice.on { border-color: var(--accent); background: rgb(91 140 255 / 0.1); }
  .choice input { width: auto; margin-top: 3px; }
  .choice span { display: flex; flex-direction: column; gap: 4px; }
  .choice strong { color: var(--text); font-weight: 600; }
  .choice small { color: var(--muted); font-size: 0.78rem; line-height: 1.35; }
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  .modal-title { margin-bottom: 12px; }
  .actions { margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border); }
  @media (max-width: 640px) {
    .grid2, .choices { grid-template-columns: 1fr; }
  }
</style>
