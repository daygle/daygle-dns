// Hand the browser `text` as a file download named `filename`.
export function saveText(text, type, filename) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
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
