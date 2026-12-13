// Hand a Blob to the browser as a download. The link is attached for the
// click (Firefox ignores clicks on detached links) and the object URL is
// revoked afterwards: revoking it in the same tick can cancel the download
// before it starts.
export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Hand `text` to the browser as a download (see saveBlob).
export function saveText(text, type, filename) {
  saveBlob(new Blob([text], { type }), filename);
}

// The name of an export file: `daygle-ai-<what>-<YYYY-MM-DD>.<ext>`, so it
// says where it came from and what it holds, sorts by date in a downloads
// folder, and a second export on another day does not replace the first.
export function exportFilename(what, ext, now = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  const day = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
  return `daygle-ai-${what}-${day}.${ext}`;
}

// A list endpoint's query string for its CSV download: the same filters,
// without the paging (the server returns every matching row).
export function csvQuery(qs) {
  const params = new URLSearchParams(qs);
  params.delete('page');
  params.delete('per_page');
  params.set('format', 'csv');
  return params.toString();
}

// Whether a list query narrows the list (anything beyond paging).
export function isFiltered(qs) {
  const params = new URLSearchParams(qs);
  params.delete('page');
  params.delete('per_page');
  return [...params.keys()].length > 0;
}
