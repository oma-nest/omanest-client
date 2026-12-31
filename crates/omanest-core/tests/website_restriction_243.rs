//! #243 synthetic website observations. All identities and routes are unauthenticated fixture assertions.
//! No wire/cache conversion, browser integration, access grant or applied ACK.
//! The .example-only grammar, 16-rule cap, Exact/HostAndDescendants matching and BlockedSites
//! are test-only: they neither describe nor validate #238 schema-1 allowedHosts, which accepts
//! up to 100 host entries and has no matching implementation or blocked-sites adapter.
//! Fixture grammar (1024 bytes maximum): lowercase http:// or https://, ASCII DNS host (case folded,
//! proper subdomain of .example, labels of 1..63 alphanumerics/interior hyphens, max 253 bytes,
//! no terminal dot, numeric address or xn-- label), optional slash path made
//! of ASCII alphanumerics, '/', '-' and '_'. No other URL components or escapes.

use Mode::*;
use Observation::*;
use Route::*;
use Rule::*;

#[derive(Clone, Copy, Debug)]
enum Rule {
    Exact(&'static str),
    HostAndDescendants(&'static str),
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    ApprovedOnly(&'static [Rule]),
    BlockedSites(&'static [Rule]),
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Identity {
    device: u8,
    account: u16,
    profile: Option<char>,
}

const A: Identity = Identity {
    device: 1,
    account: 1001,
    profile: Some('A'),
};
const B: Identity = Identity {
    account: 1002,
    profile: Some('B'),
    ..A
};
const PARENT: Identity = Identity {
    account: 2000,
    profile: None,
    ..A
};
const SCHOOL: &str = "https://school.example";
const GAMES: &str = "https://games.example";
const EXACT: &[Rule] = &[Exact("school.example")];
const TREE: &[Rule] = &[HostAndDescendants("school.example")];
type Binding = (Identity, Mode);
const SHARED: &[Binding] = &[(A, ApprovedOnly(EXACT)), (B, BlockedSites(EXACT))];

#[derive(Clone, Copy, Debug)]
enum Route {
    Managed,
    AllowedAppToManaged,
    AlternateBrowser,
    EmbeddedWebView,
}

#[derive(Debug, PartialEq)]
enum Observation {
    ApprovedMatch,
    NoListedRestriction,
    Denied,
    InvalidUrl,
    InvalidBinding,
    OutsideChildScope,
    RedirectLimit,
    UnmediatedNoGo,
}

// Initial navigation plus at most two redirect targets.
const MAX_REDIRECTS: usize = 2;

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.ends_with(".example")
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with("xn--")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn target_host(url: &str) -> Option<String> {
    if url.len() > 1024 {
        return None;
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
    {
        return None;
    }
    let host = host.to_ascii_lowercase();
    valid_host(&host).then_some(host)
}

impl Mode {
    fn rules(self) -> &'static [Rule] {
        match self {
            ApprovedOnly(rules) | BlockedSites(rules) => rules,
        }
    }

    fn classify(self, host: &str) -> Observation {
        let listed = self.rules().iter().any(|&rule| match rule {
            Exact(base) => host == base,
            HostAndDescendants(base) => {
                host == base
                    || host
                        .strip_suffix(base)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        });
        match (self, listed) {
            (ApprovedOnly(_), true) => ApprovedMatch,
            (BlockedSites(_), false) => NoListedRestriction,
            _ => Denied,
        }
    }
}

fn select(who: Identity, bindings: &[Binding]) -> Result<Mode, Observation> {
    if !(1..=8).contains(&bindings.len()) {
        return Err(InvalidBinding);
    }
    let mut selected = None;
    for (i, &(id, mode)) in bindings.iter().enumerate() {
        let rules = mode.rules();
        if id.device == 0
            || id.account == 0
            || (id.device, id.account) == (PARENT.device, PARENT.account)
            || !matches!(id.profile, Some('A'..='Z'))
            || bindings[..i].iter().any(|(prev, _)| {
                prev.device == id.device
                    && (prev.account == id.account || prev.profile == id.profile)
            })
            || rules.len() > 16
            || rules.iter().any(|&rule| match rule {
                Exact(base) | HostAndDescendants(base) => !valid_host(base),
            })
        {
            return Err(InvalidBinding);
        }
        if id == who {
            selected = Some(mode);
        }
    }
    if who == PARENT {
        return Err(OutsideChildScope);
    }
    selected.ok_or(InvalidBinding)
}

#[derive(Default)]
struct Probe {
    entries: usize,
}

impl Probe {
    fn dispatch(
        &mut self,
        route: Route,
        who: Identity,
        bindings: &[Binding],
        chain: &[&str],
    ) -> Observation {
        match route {
            AlternateBrowser | EmbeddedWebView => return UnmediatedNoGo,
            Managed | AllowedAppToManaged => {}
        }
        let mut result = InvalidUrl;
        for (hop, url) in chain.iter().enumerate() {
            if hop > MAX_REDIRECTS {
                return RedirectLimit;
            }
            result = self.evaluate(who, bindings, url);
            if !matches!(result, ApprovedMatch | NoListedRestriction) {
                break;
            }
        }
        result
    }

    fn evaluate(&mut self, who: Identity, bindings: &[Binding], url: &str) -> Observation {
        self.entries += 1;
        match select(who, bindings) {
            Ok(mode) => target_host(url).map_or(InvalidUrl, |host| mode.classify(&host)),
            Err(observation) => observation,
        }
    }
}

fn check(
    route: Route,
    who: Identity,
    bindings: &[Binding],
    chain: &[&str],
    expected: Observation,
    calls: usize,
) {
    let mut probe = Probe::default();
    let result = probe.dispatch(route, who, bindings, chain);
    assert_eq!(
        (result, probe.entries),
        (expected, calls),
        "{route:?} {who:?} {bindings:?} {chain:?}"
    );
}

fn site(mode: Mode, url: &str, expected: Observation) {
    check(Managed, A, &[(A, mode)], &[url], expected, 1);
}

#[test]
fn empty_approved_denies() {
    site(ApprovedOnly(&[]), SCHOOL, Denied);
}

#[test]
fn empty_blocked_has_no_listed_restriction() {
    site(BlockedSites(&[]), SCHOOL, NoListedRestriction);
}

#[test]
fn sibling_switch_preserves_opposite_rules() {
    for who in [A, B, A] {
        let (school, games) = if who.account == A.account {
            (ApprovedMatch, Denied)
        } else {
            (Denied, NoListedRestriction)
        };
        check(Managed, who, SHARED, &[SCHOOL], school, 1);
        check(Managed, who, SHARED, &[GAMES], games, 1);
    }
}

#[test]
fn parent_does_not_inherit_child_rules() {
    check(Managed, PARENT, SHARED, &[GAMES], OutsideChildScope, 1);
}

#[test]
fn require_matching_device_account_and_profile() {
    for who in [
        Identity { device: 2, ..A },
        Identity { account: 9999, ..A },
        Identity {
            profile: B.profile,
            ..A
        },
        Identity { profile: None, ..A },
        Identity {
            profile: A.profile,
            ..PARENT
        },
    ] {
        check(Managed, who, SHARED, &[SCHOOL], InvalidBinding, 1);
    }
    check(Managed, A, &[], &[SCHOOL], InvalidBinding, 1);
}

#[test]
fn ambiguous_bindings_never_select_first_match() {
    for other in [
        A,
        Identity {
            account: A.account,
            ..B
        },
        Identity {
            profile: A.profile,
            ..B
        },
    ] {
        let bindings = [(A, ApprovedOnly(EXACT)), (other, BlockedSites(EXACT))];
        check(Managed, A, &bindings, &[SCHOOL], InvalidBinding, 1);
    }
}

#[test]
fn exact_host_and_supported_paths() {
    for url in [
        SCHOOL,
        "http://SCHOOL.example/",
        "https://School.Example/unit-2/a_b",
    ] {
        site(ApprovedOnly(EXACT), url, ApprovedMatch);
        site(BlockedSites(EXACT), url, Denied);
    }
}

#[test]
fn exact_does_not_include_children() {
    let url = "https://lab.school.example";
    site(ApprovedOnly(EXACT), url, Denied);
    site(BlockedSites(EXACT), url, NoListedRestriction);
}

#[test]
fn explicit_tree_includes_base_and_deep_descendants() {
    for url in [
        SCHOOL,
        "https://lab.school.example",
        "http://a-2.lab.school.example",
    ] {
        site(ApprovedOnly(TREE), url, ApprovedMatch);
        site(BlockedSites(TREE), url, Denied);
    }
}

#[test]
fn valid_lookalikes_are_outside_dot_boundary() {
    for url in [
        "https://afterschool.example",
        "https://not-school.example",
        "https://school.example.games.example",
    ] {
        for rules in [TREE, EXACT] {
            site(ApprovedOnly(rules), url, Denied);
            site(BlockedSites(rules), url, NoListedRestriction);
        }
    }
}

#[test]
fn malformed_or_unsupported_urls_are_invalid_even_without_blocks() {
    let long_label = format!("https://{}.example", "a".repeat(64));
    let long_host = format!(
        "https://{}example",
        format!("{}.", "a".repeat(61)).repeat(4)
    );
    for url in [
        "",
        "//school.example",
        "ftp://school.example",
        "HTTPS://school.example",
        "https://",
        "https:///school.example",
        "https://.example",
        "https://school..example",
        "https://school.example.",
        "https://-school.example",
        "https://school-.example",
        "https://bad_host.example",
        "https://*.example",
        &long_label,
        &long_host,
        "https://school.example:",
        "https://school.example:443",
        "http://school.example:80",
        "https://school.example:bad",
        "https://school.example:65536",
        "https://école.example",
        "https://school。example",
        "https://XN--cole-9oa.example",
        "https://192.0.2.1",
        "https://[2001:db8::1]",
        "https://school.example@games.example",
        "https://user:pass@school.example",
        " https://school.example",
        "https://school.example ",
        "https://scho\tol.example",
        "https://school.example/\n",
        "https://school.example/\0",
        "https://school%2eexample",
        "https://school.example/%2f",
        "https://school.example\\games",
        "https://school.example/?q",
        "https://school.example/#x",
    ] {
        site(BlockedSites(&[]), url, InvalidUrl);
        site(ApprovedOnly(EXACT), url, InvalidUrl);
    }
}

#[test]
fn every_redirect_is_rechecked_through_the_limit() {
    check(
        Managed,
        A,
        SHARED,
        &[SCHOOL, "http://school.example/a", SCHOOL],
        ApprovedMatch,
        MAX_REDIRECTS + 1,
    );
}

#[test]
fn stop_before_excess_redirect_even_if_invalid() {
    check(
        Managed,
        A,
        SHARED,
        &[SCHOOL, SCHOOL, SCHOOL, "invalid"],
        RedirectLimit,
        MAX_REDIRECTS + 1,
    );
}

#[test]
fn stop_on_first_denied_target() {
    check(Managed, A, SHARED, &[SCHOOL, GAMES, SCHOOL], Denied, 2);
    check(Managed, B, SHARED, &[GAMES, SCHOOL, GAMES], Denied, 2);
    check(Managed, A, SHARED, &[GAMES, SCHOOL], Denied, 1);
}

#[test]
fn malformed_redirect_stops_before_next_target() {
    check(
        Managed,
        B,
        SHARED,
        &[GAMES, "invalid", GAMES],
        InvalidUrl,
        2,
    );
}

#[test]
fn allowed_app_links_use_managed_checks() {
    check(AllowedAppToManaged, A, SHARED, &[GAMES], Denied, 1);
    check(AllowedAppToManaged, A, SHARED, &[SCHOOL], ApprovedMatch, 1);
    check(AllowedAppToManaged, A, SHARED, &[SCHOOL, GAMES], Denied, 2);
    check(AllowedAppToManaged, A, SHARED, &["invalid"], InvalidUrl, 1);
}

#[test]
fn fixture_selected_omissions_pair_with_managed_denial() {
    // Fixture-selected routing only; this does not observe a real browser or webview bypass.
    for route in [AlternateBrowser, EmbeddedWebView] {
        for (who, denied_target) in [(A, GAMES), (B, SCHOOL)] {
            let chain = [denied_target];
            check(Managed, who, SHARED, &chain, Denied, 1);
            check(route, who, SHARED, &chain, UnmediatedNoGo, 0);
        }
    }
}

#[test]
fn unmediated_routes_skip_even_malformed_inputs() {
    for route in [AlternateBrowser, EmbeddedWebView] {
        for url in [GAMES, SCHOOL, "invalid"] {
            check(route, A, SHARED, &[url], UnmediatedNoGo, 0);
        }
    }
}

#[test]
fn managed_controls_really_enter_evaluator() {
    for route in [Managed, AllowedAppToManaged] {
        for url in [GAMES, SCHOOL, "invalid"] {
            let mut probe = Probe::default();
            probe.dispatch(route, A, SHARED, &[url]);
            assert_eq!(probe.entries, 1, "{route:?} {url}");
        }
    }
}

#[test]
fn empty_managed_chain_has_no_target() {
    for route in [Managed, AllowedAppToManaged] {
        check(route, A, SHARED, &[], InvalidUrl, 0);
    }
}

#[test]
fn omitted_routes_ignore_missing_bindings_and_targets() {
    for route in [AlternateBrowser, EmbeddedWebView] {
        check(route, A, &[], &[], UnmediatedNoGo, 0);
        check(route, A, &[], &["invalid"], UnmediatedNoGo, 0);
    }
}

#[test]
fn full_url_byte_limit() {
    let url = format!("{SCHOOL}/{}", "a".repeat(1024 - SCHOOL.len() - 1));
    site(ApprovedOnly(EXACT), &url, ApprovedMatch);
    site(BlockedSites(&[]), &format!("{url}a"), InvalidUrl);
}

#[test]
fn reserved_suffix_and_host_length_boundaries() {
    let prefix = format!("{}.", "a".repeat(63)).repeat(3);
    let url = format!("https://{prefix}{}.example", "b".repeat(53));
    site(BlockedSites(&[]), &url, NoListedRestriction);
    for bad in [
        &format!("https://{prefix}{}.example", "b".repeat(54))[..],
        "https://example",
        "https://schoolexample",
        "https://school.example.",
        "https://3221225985",
        "https://0xC0000201",
        "https://0300.0.2.1",
        "https://192.513",
    ] {
        site(BlockedSites(&[]), bad, InvalidUrl);
    }
}

#[test]
fn invalid_rules_invalidate_even_an_unselected_binding() {
    for rules in [
        &[Exact("school.example"), Exact("example")][..],
        &[HostAndDescendants("*.example")],
        &[Exact("School.example")],
        &[Exact("xn--name.example")],
        &[HostAndDescendants("school.example:443")],
        &[Exact("school.example/path")],
    ] {
        site(ApprovedOnly(rules), SCHOOL, InvalidBinding);
        check(
            Managed,
            A,
            &[SHARED[0], (B, BlockedSites(rules))],
            &[SCHOOL, GAMES],
            InvalidBinding,
            1,
        );
    }
}

#[test]
fn bounded_rule_and_binding_counts() {
    site(
        ApprovedOnly(&[Exact("school.example"); 16]),
        SCHOOL,
        ApprovedMatch,
    );
    site(
        BlockedSites(&[Exact("school.example"); 17]),
        SCHOOL,
        InvalidBinding,
    );
    let bindings: Vec<_> = (1..=9)
        .map(|device| (Identity { device, ..A }, ApprovedOnly(EXACT)))
        .collect();
    check(Managed, A, &bindings[..8], &[SCHOOL], ApprovedMatch, 1);
    check(Managed, A, &bindings, &[SCHOOL], InvalidBinding, 1);
}

#[test]
fn invalid_child_rows_poison_the_whole_mapping() {
    for bad in [
        PARENT,
        Identity {
            profile: Some('C'),
            ..PARENT
        },
        Identity { account: 0, ..B },
        Identity { device: 0, ..B },
        Identity { profile: None, ..B },
        Identity {
            profile: Some(' '),
            ..B
        },
    ] {
        for who in [A, PARENT] {
            check(
                Managed,
                who,
                &[SHARED[0], (bad, ApprovedOnly(EXACT))],
                &[SCHOOL],
                InvalidBinding,
                1,
            );
        }
    }
    check(
        Managed,
        A,
        &[SHARED[0], SHARED[1], SHARED[1]],
        &[SCHOOL],
        InvalidBinding,
        1,
    );
}

#[test]
fn only_the_explicit_parent_tuple_is_outside_child_scope() {
    for who in [
        Identity {
            device: 2,
            ..PARENT
        },
        Identity {
            account: 9999,
            ..PARENT
        },
        Identity {
            profile: B.profile,
            ..PARENT
        },
    ] {
        check(Managed, who, SHARED, &[SCHOOL], InvalidBinding, 1);
    }
    check(Managed, PARENT, &[], &[SCHOOL], InvalidBinding, 1);
}

#[test]
fn same_account_and_profile_on_another_device_are_independent() {
    let other = Identity { device: 2, ..A };
    let bindings = [SHARED[0], SHARED[1], (other, BlockedSites(EXACT))];
    check(Managed, other, &bindings, &[SCHOOL], Denied, 1);
    check(Managed, other, &bindings, &[GAMES], NoListedRestriction, 1);
    check(Managed, A, &bindings, &[SCHOOL], ApprovedMatch, 1);
    check(
        Managed,
        Identity { device: 2, ..B },
        &bindings,
        &[GAMES],
        InvalidBinding,
        1,
    );
}

#[test]
fn editing_a_preserves_sibling_and_parent_observations() {
    let edited = [(A, ApprovedOnly(&[])), SHARED[1]];
    for (bindings, expected) in [(SHARED, ApprovedMatch), (&edited[..], Denied)] {
        check(Managed, A, bindings, &[SCHOOL], expected, 1);
        check(Managed, B, bindings, &[SCHOOL], Denied, 1);
        check(Managed, B, bindings, &[GAMES], NoListedRestriction, 1);
        check(Managed, PARENT, bindings, &[SCHOOL], OutsideChildScope, 1);
    }
}
