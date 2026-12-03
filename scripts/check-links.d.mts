export interface BrokenLink { file: string; line: number; target: string; reason: string }
export function slug(heading: string): string;
export function checkLinks(root: string, files: string[]): BrokenLink[];
