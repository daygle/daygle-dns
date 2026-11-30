<script>
  import { api } from '../api.js';

  let username = $state('');
  let password = $state('');
  let confirmPassword = $state('');
  // Optional profile fields shown on the initial admin account.
  let firstName = $state('');
  let lastName = $state('');
  let email = $state('');
  let error = $state('');
  let loading = $state(false);

  async function submit() {
    if (loading) return;
    error = '';
    if (username.trim().length < 1) {
      error = 'Choose a username.';
      return;
    }
    if (username.trim().length > 64) {
      error = 'Username must be at most 64 characters.';
      return;
    }
    if (/\s/.test(username)) {
      error = 'Username must not contain spaces.';
      return;
    }
    if ([...password].length < 8) {
      error = 'Password must be at least 8 characters.';
      return;
    }
    if (password.length > 1024) {
      error = 'Password must be at most 1024 characters.';
      return;
    }
    if (password !== confirmPassword) {
      error = 'Passwords do not match.';
      return;
    }

    loading = true;
    try {
      const resp = await api.setup(username.trim(), password, firstName, lastName, email);
      if (resp && resp.token) {
        window.location.href = '/';
      } else {
        error = 'Setup completed but no session was returned.';
      }
    } catch (e) {
      error = e && e.message ? e.message : (String(e) || 'Failed to create the administrator account.');
    } finally {
      loading = false;
    }
  }
</script>

<main class="auth-page">
  <section class="card auth-panel">
    <div class="brand"><span class="logo" aria-hidden="true">⬡</span> Daygle DNS</div>
    <h1>Create your administrator account</h1>
    <p class="muted">
      You can add more accounts later on the Users page.
    </p>
    <form onsubmit={(e) => { e.preventDefault(); submit(); }} class="auth-form">
      <label for="username">Username</label>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="username" type="text" bind:value={username} autocomplete="username" autofocus spellcheck="false" />

      <label for="password">Password</label>
      <input id="password" type="password" bind:value={password} autocomplete="new-password" aria-describedby="password-hint" />
      <p id="password-hint" class="muted help">At least 8 characters.</p>

      <label for="confirmPassword">Confirm Password</label>
      <input id="confirmPassword" type="password" bind:value={confirmPassword} autocomplete="new-password" />

      <label for="first-name">First name <span class="muted">(optional)</span></label>
      <input id="first-name" bind:value={firstName} autocomplete="given-name" />

      <label for="last-name">Last name <span class="muted">(optional)</span></label>
      <input id="last-name" bind:value={lastName} autocomplete="family-name" />

      <label for="email">Email <span class="muted">(optional)</span></label>
      <input id="email" type="email" bind:value={email} placeholder="you@example.com" autocomplete="email" />

      {#if error}
        <div class="auth-error" role="alert">{error}</div>
      {/if}

      <button type="submit" disabled={loading}>{loading ? 'Creating...' : 'Create Account and Sign In'}</button>
    </form>
  </section>
</main>
