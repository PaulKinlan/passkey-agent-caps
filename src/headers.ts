export const CSP_POLICY =
  [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
  ].join('; ') + ';';

export function isNoCacheAssetPath(pathname: string): boolean {
  return (
    pathname === '/' ||
    pathname === '/index.html' ||
    pathname === '/agent-runner.html' ||
    pathname === '/styles.css' ||
    pathname === '/app.js' ||
    pathname === '/agent-runner.js' ||
    (pathname.startsWith('/lib/') && pathname.endsWith('.js'))
  );
}

export function applySecurityHeaders(
  response: Response,
  isHtml: boolean,
  pathname = '',
  method = 'GET',
): Response {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set(
    'Permissions-Policy',
    'camera=(), geolocation=(), microphone=(), focus-without-user-activation=()',
  );
  headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  headers.delete('X-Frame-Options');

  if (isHtml) {
    headers.set('Content-Security-Policy', CSP_POLICY);
    headers.set('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    headers.set('Cache-Control', 'no-cache');
  } else if (isNoCacheAssetPath(pathname)) {
    headers.set('Cache-Control', 'no-cache');
  }

  return new Response(method === 'HEAD' ? null : response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
