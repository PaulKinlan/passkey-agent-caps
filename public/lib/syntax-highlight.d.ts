export type TokenType =
  | 'plain'
  | 'kw'
  | 'str'
  | 'cm'
  | 'num'
  | 'fn'
  | 'tag'
  | 'attr'
  | 'key'
  | 'hdr'
  | 'ok'
  | 'deny';

export interface HighlightToken {
  type: TokenType;
  value: string;
}

export type HighlightLanguage = 'auto' | 'js' | 'json' | 'wire' | 'plain';

export function detectLanguage(source: string): HighlightLanguage;
export function tokenizeCode(
  source: string,
  language?: HighlightLanguage,
): HighlightToken[];
export function highlightElement(
  codeEl: HTMLElement | null,
  sourceText?: string | null,
  language?: HighlightLanguage,
): void;
