export interface Counts { commits: number; added: number; removed: number }
export function classify(logText: string): { total: Counts; outsideAi: Counts; other: Counts };
