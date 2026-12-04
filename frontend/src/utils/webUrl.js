export function webUrl(value) {
  const input = value.trim();
  if (!input || input.length > 4096 || /[\s\\\x00-\x1F\x7F]/.test(input)) throw new Error('Enter a valid HTTP or HTTPS URL.');
  const afterScheme = input.replace(/^https?:\/\//i, '');
  if (afterScheme.startsWith('/')) throw new Error('Enter a URL with a hostname after https://.');
  if (/^https?(?:\/\/|:(?!\d))/i.test(afterScheme)) {
    throw new Error('Check the URL prefix. Use https:// once, followed by the hostname.');
  }
  const url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(input) ? input : 'https://' + input);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new Error('Use an HTTP or HTTPS URL without embedded credentials.');
  }
  return url.href;
}
