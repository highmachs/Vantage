"""Independent Python reference verification for ordering inversion rate (PRD §15, AC08)."""
import random

def inversion_rate_ref(items):
    num = 0
    den = 0
    n = len(items)
    for i in range(n):
        for j in range(i + 1, n):
            if items[i][0] != items[j][0]:
                den += 1
                if items[i][1] < items[j][1]:
                    num += 1
    return 0.0 if den == 0 else num / den

def fenwick_ref(items):
    n = len(items)
    if n < 2:
        return 0.0
    taus = sorted(set(t for _, t in items))
    rank = {t: i for i, t in enumerate(taus)}
    m = len(taus)

    def count_inc(ranks):
        bit = [0] * (m + 1)
        tot = 0
        for r in ranks:
            idx = r
            while idx > 0:
                tot += bit[idx]
                idx -= idx & -idx
            idx = r + 1
            while idx <= m:
                bit[idx] += 1
                idx += idx & -idx
        return tot

    total_inv = count_inc([rank[t] for _, t in items])
    by_sender = {}
    for s, t in items:
        by_sender.setdefault(s, []).append(rank[t])
    same_pairs = sum(len(v) * (len(v) - 1) // 2 for v in by_sender.values())
    same_inv = sum(count_inc(v) for v in by_sender.values() if len(v) >= 2)
    denom = n * (n - 1) // 2 - same_pairs
    return 0.0 if denom == 0 else (total_inv - same_inv) / denom

if __name__ == "__main__":
    rng = random.Random(20261212)
    for b in range(100):
        n = rng.randint(0, 80)
        items = [(rng.randint(1, 12), rng.randint(0, 500)) for _ in range(n)]
        r1 = inversion_rate_ref(items)
        r2 = fenwick_ref(items)
        assert abs(r1 - r2) < 1e-12, f"block {b}: {r1} != {r2}"
    print("PASS: 100 random blocks matched reference exactly")
