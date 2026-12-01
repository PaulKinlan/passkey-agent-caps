import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detectLanguage, tokenizeCode } from '../public/lib/syntax-highlight.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');

describe('CSP-safe syntax highlighter', () => {
  it('tokenizes JS + HTML setup snippets losslessly with expected token classes', () => {
    const sample = [
      '<!-- 1. Page HTML Setup (public/index.html) -->',
      '<form id="mint-form">',
      '  <input type="number" id="input-max-spend" value="5.00" required>',
      '</form>',
      '// Comparison must not misparse as an HTML tag',
      'const withinCap = nextSpend <= 5 && nowSec < exp;',
      'const token = await signCapabilityToken(claims, privateKey);',
    ].join('\n');

    assert.equal(detectLanguage(sample), 'js');
    const tokens = tokenizeCode(sample, 'js');
    assert.equal(tokens.map((t) => t.value).join(''), sample);

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has('cm'));
    assert.ok(types.has('tag'));
    assert.ok(types.has('attr'));
    assert.ok(types.has('str'));
    assert.ok(types.has('kw'));
    assert.ok(types.has('num'));
    assert.ok(types.has('fn'));

    const expToken = tokens.find((t) => t.value.includes('exp'));
    assert.equal(expToken?.type, 'plain');
  });

  it('tokenizes JSON capability claims and verification responses losslessly', () => {
    const sample = JSON.stringify(
      {
        decision: 'allow',
        reason: 'verified',
        deniedReason: 'spend_cap_exceeded',
        maxSpendUsd: 5,
        ok: true,
      },
      null,
      2,
    );

    assert.equal(detectLanguage(sample), 'json');
    const tokens = tokenizeCode(sample, 'json');
    assert.equal(tokens.map((t) => t.value).join(''), sample);

    assert.ok(tokens.some((t) => t.type === 'key' && t.value === '"decision"'));
    assert.ok(tokens.some((t) => t.type === 'ok' && t.value === '"allow"'));
    assert.ok(tokens.some((t) => t.type === 'ok' && t.value === '"verified"'));
    assert.ok(tokens.some((t) => t.type === 'deny' && t.value === '"spend_cap_exceeded"'));
    assert.ok(tokens.some((t) => t.type === 'num' && t.value === '5'));
    assert.ok(tokens.some((t) => t.type === 'kw' && t.value === 'true'));
  });

  it('tokenizes Authorization: Cap <payload>.<sig> wire headers losslessly', () => {
    const sample = 'Authorization: Cap eyJ0b2tlbklkIjoiY2FwXzEyMyJ9.abcdef0123456789';
    assert.equal(detectLanguage(sample), 'wire');
    const tokens = tokenizeCode(sample, 'wire');
    assert.equal(tokens.map((t) => t.value).join(''), sample);

    assert.ok(tokens.some((t) => t.type === 'hdr' && t.value === 'Authorization:'));
    assert.ok(tokens.some((t) => t.type === 'kw' && t.value === 'Cap'));
    assert.ok(tokens.some((t) => t.type === 'str' && t.value.startsWith('eyJ')));
    assert.ok(tokens.some((t) => t.type === 'num' && t.value === 'abcdef0123456789'));
  });

  it('keeps client code, worker, and HTML free of unsafe HTML/script sinks', () => {
    const files = [
      'public/lib/syntax-highlight.js',
      'public/lib/webcrypto-cap.js',
      'public/app.js',
      'src/capability.ts',
      'src/headers.ts',
      'src/worker.ts',
    ];
    const sinkRe =
      /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write)\b|\beval\s*\(|\bnew\s+Function\b|\bsrcdoc\s*=/;

    for (const relPath of files) {
      const src = fs.readFileSync(path.join(root, relPath), 'utf8');
      assert.equal(sinkRe.test(src), false, `Unsafe sink found in ${relPath}`);
    }

    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, 'Inline <script> found');
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, 'Inline event handler attribute found');
    assert.equal(/\bsrcdoc\s*=/i.test(html), false, 'srcdoc attribute found');
  });
});
