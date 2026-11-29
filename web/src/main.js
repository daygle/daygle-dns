import { mount } from 'svelte';
import App from './App.svelte';
import { autoStackTables } from './stacked.js';
import './app.css';
import './theme.svelte.js';

const app = mount(App, { target: document.getElementById('app') });

// Decides, per table, whether its card is wide enough for it to stay a table.
autoStackTables();

export default app;
