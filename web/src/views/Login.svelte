<script>
  import { tick } from 'svelte';
  import { api } from '../api.js';

  let username = $state('');
  let password = $state('');
  // Second step for accounts with two-factor login.
  let needCode = $state(false);
  let code = $state('');
  let error = $state('');
  let loading = $state(false);
  let codeInput = $state();
  let usernameInput = $state();

  async function startOver() {
    needCode = false;
    code = '';
    error = '';
    password = '';
    await tick();
    usernameInput?.focus();
  }

  async function submit() {
    if (loading) return;
    error = '';
    if (username.trim().length < 1) {
      error = 'Enter your username.';
      return;
    }
    if (password.length < 1) {
      error = 'Enter your password.';
      return;
    }

    if (needCode && code.trim().length < 1) {
      error = 'Enter the code from your authenticator app.';
      return;
    }

    loading = true;
    try {
      const resp = await api.login(username.trim(), password, needCode ? code.trim() : '');
      if (resp && resp.token) {
        window.location.href = '/';
      } else {
        error = 'Login failed.';
      }
    } catch (e) {
      if (e?.data?.two_factor) {
        // The password was right; ask for the code (or say it was wrong).
        if (needCode) error = e.message;
        needCode = true;
        code = '';
        await tick();
        codeInput?.focus();
        return;
      }
      error = e && e.message ? e.message : (String(e) || 'Login failed.');
    } finally {
      loading = false;
    }
  }
</script>

<main class="auth-page">
  <section class="card auth-panel">
    <div class="brand"><span class="logo" aria-hidden="true">⬡</span> Daygle DNS</div>
    <h1>{needCode ? 'Verify your sign-in' : 'Sign in'}</h1>
    <form onsubmit={(e) => { e.preventDefault(); submit(); }} class="auth-form">
      {#if needCode}
        <p id="sign-in-hint" class="muted help">
          Enter the 6-digit code from your authenticator app for <strong>{username.trim()}</strong>.
          Lost your phone? Use one of your recovery codes instead.
        </p>
        <label for="code">Code</label>
        <input id="code" bind:this={codeInput} aria-describedby="sign-in-hint" type="text" bind:value={code} autocomplete="one-time-code" inputmode="text" spellcheck="false" />
      {:else}
        <label for="username">Username</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="username" bind:this={usernameInput} type="text" bind:value={username} autocomplete="username" autofocus spellcheck="false" />

        <label for="password">Password</label>
        <input id="password" type="password" bind:value={password} autocomplete="current-password" />
      {/if}

      {#if error}
        <div class="auth-error" role="alert">{error}</div>
      {/if}

      <button type="submit" disabled={loading}>{loading ? 'Signing In...' : needCode ? 'Verify' : 'Sign In'}</button>
      {#if needCode}
        <button type="button" class="secondary" onclick={startOver} disabled={loading}>Start Over</button>
      {/if}
    </form>
  </section>
</main>
