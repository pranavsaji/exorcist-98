// Reject source files that contain bidi control or zero-width characters.
const FORBIDDEN = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;

export function hasHiddenUnicode(src: string): boolean {
  return FORBIDDEN.test(src);
}
