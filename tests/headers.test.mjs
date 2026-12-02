import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  CSP_POLICY,
  applySecurityHeaders,
  isNoCacheAssetPath,
} from '../src/headers.ts';

test('index.html uses responsive @container diagram with zero <text> in <svg> and safe external links', () => {
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(html, /class="diagram-card"/);
  assert.doesNotMatch(html, /<svg[\s\S]*?<text[\s>]/i);

  const externalLinks = html.match(/<a\b[^>]*href="https?:\/\/[^"]+"[^>]*>/gi) ?? [];
  assert.ok(externalLinks.length >= 6);
  for (const tag of externalLinks) {
    assert.match(tag, /target="_blank"/i, `External link missing target=_blank: ${tag}`);
    assert.match(tag, /rel="noopener noreferrer"/i, `External link missing rel=noopener noreferrer: ${tag}`);
  }
});

test('CSP_POLICY permits aifoc.us and localhost frame-ancestors without X-Frame-Options', () => {
  assert.match(
    CSP_POLICY,
    /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/,
  );

  const htmlRes = applySecurityHeaders(
    new Response('<!doctype html>', {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Frame-Options': 'DENY',
      },
    }),
    true,
    '/',
  );

  assert.equal(htmlRes.headers.get('content-security-policy'), CSP_POLICY);
  assert.equal(htmlRes.headers.get('x-frame-options'), null);
  assert.equal(htmlRes.headers.get('cache-control'), 'no-cache');
  assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
});

test('Static assets (/, /index.html, /styles.css, /app.js, /lib/*.js) receive Cache-Control: no-cache', () => {
  const paths = [
    '/',
    '/index.html',
    '/styles.css',
    '/app.js',
    '/lib/webcrypto-cap.js',
    '/lib/syntax-highlight.js',
  ];

  for (const p of paths) {
    assert.equal(isNoCacheAssetPath(p), true, `Expected ${p} to be no-cache`);
    const isHtml = p === '/' || p === '/index.html';
    const res = applySecurityHeaders(new Response('ok', { status: 200 }), isHtml, p);
    assert.equal(res.headers.get('cache-control'), 'no-cache', `Expected no-cache on ${p}`);
    assert.equal(res.headers.get('x-frame-options'), null);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  }
});
