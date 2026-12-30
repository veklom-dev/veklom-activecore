/**
 * Two-pass sorted-range policy lookup (RCPT-1428).
 * Eliminates O(L * R) nested policy scans via sorted intervals + O(log N) binary search.
 */

export interface PolicyRange {
  readonly start: number;
  readonly end: number; // inclusive
  readonly policyId: string;
  readonly allow: boolean;
}

export class SortedRangePolicyIndex {
  private readonly ranges: PolicyRange[];

  constructor(input: readonly PolicyRange[]) {
    // Pass 1: validate and sort by start ascending, end ascending.
    this.ranges = [...input]
      .filter((r) => r.end >= r.start)
      .sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  }

  /**
   * Pass 2: binary search for candidate range containing `value`.
   */
  lookup(value: number): {matched: boolean; policyId: string | null; allow: boolean} {
    let lo = 0;
    let hi = this.ranges.length - 1;
    let candidate = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (this.ranges[mid].start <= value) {
        candidate = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (candidate === -1) {
      // Fail closed when no policy range matches
      return {matched: false, policyId: null, allow: false};
    }
    const r = this.ranges[candidate];
    if (value >= r.start && value <= r.end) {
      return {matched: true, policyId: r.policyId, allow: r.allow};
    }
    return {matched: false, policyId: null, allow: false};
  }

  size(): number {
    return this.ranges.length;
  }
}
