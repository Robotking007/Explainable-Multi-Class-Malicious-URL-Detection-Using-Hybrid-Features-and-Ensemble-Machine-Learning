export function webUrl(value) {
  const input = value.trim();
  if (!input || input.length > 4096 || /\s/.test(input)) throw new Error('Enter a valid HTTP or HTTPS URL.');
  const url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(input) ? input : 'https://' + input);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new Error('Use an HTTP or HTTPS URL without embedded credentials.');
  }
  return url.href;
}
