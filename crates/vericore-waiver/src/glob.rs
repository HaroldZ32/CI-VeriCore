//! Deterministic wildcard glob matcher for rule IDs, signals, and hierarchical paths.

/// Matches `text` against a wildcard `pattern` supporting `*`, `?`, and `**`.
///
/// For dotted hierarchy paths (`top.u_sub.u_alu.sig`):
/// - `*` matches zero or more characters within a single segment (everything except `.`)
/// - `**` matches zero or more characters across segment boundaries (including `.`)
/// - `?` matches any single character except `.`
#[must_use]
pub fn matches_hier_glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;

    let mut pi = 0usize;
    while pi < p.len() {
        let is_double_star = p[pi] == '*' && pi + 1 < p.len() && p[pi + 1] == '*';
        if is_double_star {
            // `**` spans p[pi..pi+2]
            for ti in 0..=t.len() {
                if dp[pi][ti] {
                    dp[pi + 2][ti] = true;
                }
                if ti > 0 && dp[pi + 2][ti - 1] {
                    dp[pi + 2][ti] = true;
                }
            }
            pi += 2;
        } else if p[pi] == '*' {
            for ti in 0..=t.len() {
                if dp[pi][ti] {
                    dp[pi + 1][ti] = true;
                }
                if ti > 0 && dp[pi + 1][ti - 1] && t[ti - 1] != '.' {
                    dp[pi + 1][ti] = true;
                }
            }
            pi += 1;
        } else if p[pi] == '?' {
            for ti in 1..=t.len() {
                if dp[pi][ti - 1] && t[ti - 1] != '.' {
                    dp[pi + 1][ti] = true;
                }
            }
            pi += 1;
        } else {
            for ti in 1..=t.len() {
                if dp[pi][ti - 1] && t[ti - 1] == p[pi] {
                    dp[pi + 1][ti] = true;
                }
            }
            pi += 1;
        }
    }

    dp[p.len()][t.len()]
}

/// Matches a flat identifier (rule ID or signal name) where `*` matches any sequence of
/// characters and `?` matches any single character.
#[must_use]
pub fn matches_simple_glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;

    for pi in 0..p.len() {
        if p[pi] == '*' {
            for ti in 0..=t.len() {
                if dp[pi][ti] || (ti > 0 && dp[pi + 1][ti - 1]) {
                    dp[pi + 1][ti] = true;
                }
            }
        } else {
            for ti in 1..=t.len() {
                if dp[pi][ti - 1] && (p[pi] == '?' || p[pi] == t[ti - 1]) {
                    dp[pi + 1][ti] = true;
                }
            }
        }
    }
    dp[p.len()][t.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hier_glob_respects_segment_boundaries() {
        assert!(matches_hier_glob("top.u_core.alu", "top.u_core.alu"));
        assert!(matches_hier_glob("top.*.alu", "top.u_core.alu"));
        assert!(!matches_hier_glob("top.*.alu", "top.a.b.alu"));
        assert!(matches_hier_glob("top.**.alu", "top.a.b.alu"));
        assert!(matches_hier_glob("**.sig_?", "top.u_sub.sig_0"));
        assert!(!matches_hier_glob("**.sig_?", "top.u_sub.sig_10"));
    }

    #[test]
    fn simple_glob_matches_rule_ids() {
        assert!(matches_simple_glob("VC-L2-WIDTH-*", "VC-L2-WIDTH-TRUNC"));
        assert!(matches_simple_glob("VC-L2-WIDTH-*", "VC-L2-WIDTH-EXPAND"));
        assert!(!matches_simple_glob("VC-L2-WIDTH-*", "VC-L2-INFER-LATCH"));
    }
}
