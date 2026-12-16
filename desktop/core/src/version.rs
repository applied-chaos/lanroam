//! Semver ordering, matching lanroamd's own, to tell whether the running service is older than the app.
use std::cmp::Ordering;

#[derive(Debug, PartialEq, Eq)]
struct Version<'a> {
    core: [u64; 3],
    pre: Vec<&'a str>,
}

fn parse(s: &str) -> Option<Version<'_>> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let mut out = [0u64; 3];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = p.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let pre = match pre {
        None => vec![],
        Some(p) => {
            let ids: Vec<_> = p.split('.').collect();
            if ids
                .iter()
                .any(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            {
                return None;
            }
            ids
        }
    };
    Some(Version { core: out, pre })
}

/// Semver 11.3-11.4: a release outranks its pre-releases; numeric ids sort below alphanumeric ones.
fn compare_pre(a: &[&str], b: &[&str]) -> Ordering {
    if a.is_empty() || b.is_empty() {
        return b.len().cmp(&a.len());
    }
    for (x, y) in a.iter().zip(b) {
        let c = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if c != Ordering::Equal {
            return c;
        }
    }
    a.len().cmp(&b.len())
}

/// True when both are semver and `running` sorts below `bundled`. A dev build on either side never counts,
/// and a newer service is left alone rather than downgraded.
pub fn older(running: &str, bundled: &str) -> bool {
    let (Some(r), Some(b)) = (parse(running), parse(bundled)) else {
        return false;
    };
    r.core.cmp(&b.core).then_with(|| compare_pre(&r.pre, &b.pre)) == Ordering::Less
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_by_semver_precedence() {
        for (running, bundled, want) in [
            ("1.2.3", "1.2.4", true),
            ("1.2.4", "1.2.3", false),
            ("1.2.3", "1.2.3", false),
            ("v1.2.3", "1.3.0", true),
            ("1.9.0", "1.10.0", true),
            ("1.2.3-rc.1", "1.2.3", true),
            ("1.2.3", "1.2.3-rc.1", false),
            ("1.2.3-rc.2", "1.2.3-rc.10", true),
            ("1.2.3-rc.1", "1.2.3-rc.1.1", true),
            ("1.2.3-1", "1.2.3-rc", true),
            ("1.2.3-alpha", "1.2.3-beta", true),
        ] {
            assert_eq!(older(running, bundled), want, "{running} vs {bundled}");
        }
    }

    #[test]
    fn dev_and_malformed_versions_never_count() {
        for (running, bundled) in [
            ("dev", "1.2.3"),
            ("1.2.3", "dev"),
            ("", "1.2.3"),
            ("1.2", "1.2.3"),
            ("1.2.3.4", "1.2.4"),
            ("1.2.x", "1.2.4"),
            ("1.2.3-", "1.2.4"),
            ("1.2.3-a..b", "1.2.4"),
        ] {
            assert!(!older(running, bundled), "{running} vs {bundled}");
        }
    }
}
