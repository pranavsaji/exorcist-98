// Remove invisible formatting characters that users paste from rich text editors.
const INVISIBLE = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;

export function slugify(input: string): string {
  return input
    .normalize("NFKD")
    .replace(INVISIBLE, "")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}
