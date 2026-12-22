//! I1 (`docs/design-v1.md` §7): `check` decides every generated case as
//! the reference checker does, step for step.

mod oracle;

use std::collections::BTreeMap;

use hl_delegation::check::{check, Config};
use hl_delegation::scope::Action;
use oracle::gen::{case, Rng};

/// Refusals the generator must keep reaching, as `check` names them, so
/// that a narrower generator fails here instead of agreeing on less.
const REACHED: &[&str] = &[
    "Request(TooLarge)",
    "Request(Open(Cbor(Trailing)))",
    "Request(Open(NotAMap))",
    "Request(Open(UnsupportedVersion(0)))",
    "Request(Open(UnsupportedVersion(2)))",
    "Request(Open(BadField(\"sig\")))",
    "Request(UnknownKey)",
    "Request(Missing(\"agent\"))",
    "Request(Bad(\"agent\"))",
    "Request(Bad(\"aud\"))",
    "Request(Bad(\"action\"))",
    "Request(Bad(\"body\"))",
    "Request(Bad(\"time\"))",
    "Request(Bad(\"id\"))",
    "Request(Bad(\"grant\"))",
    "Request(Audience)",
    "Request(Action(Resource))",
    "Request(Signature(BadSignature))",
    "Request(Signature(InvalidKey))",
    "Audience",
    "Body",
    "Action",
    "Time",
    "Grant(TooLarge)",
    "Grant(Open(Cbor(Trailing)))",
    "Grant(Open(BadField(\"sig\")))",
    "Grant(UnknownKey)",
    "Grant(Missing(\"nbf\"))",
    "Grant(Bad(\"issuer\"))",
    "Grant(Bad(\"agent\"))",
    "Grant(Bad(\"scopes\"))",
    "Grant(Bad(\"nbf\"))",
    "Grant(Count(\"aud\"))",
    "Grant(Count(\"scopes\"))",
    "Grant(Audience)",
    "Grant(Scope(Service))",
    "Grant(Scope(Action))",
    "Grant(Scope(Resource))",
    "Grant(Order(\"aud\"))",
    "Grant(Window)",
    "Grant(Lifetime)",
    "Grant(SelfGrant)",
    "Grant(Signature(BadSignature))",
    "Grant(Signature(InvalidKey))",
    "NotARoot",
    "Agent",
    "GrantAudience",
    "Window",
    "Containment",
    "Covering",
];

#[test]
fn check_agrees_with_the_reference_on_every_generated_case() {
    let mut rng = Rng::new(1);
    let mut kinds = BTreeMap::<String, usize>::new();
    let n = 6000;
    for i in 0..n {
        let c = case(&mut rng);
        let want = oracle::check(&c.request, &c.payload, &c.expected_action, &c.config, c.now);
        let roots: Vec<_> = c
            .config
            .roots
            .iter()
            .map(|r| (r.key, r.scopes.iter().map(String::as_str).collect()))
            .collect();
        let config = Config::new(&c.config.aud, &roots).unwrap();
        let expected = Action::parse(&c.expected_action).unwrap();
        let got = check(&c.request, &c.payload, &expected, &config, c.now);
        let kind = match &got {
            Ok(_) => "allowed".to_string(),
            Err(r) => format!("{:?}", r.why),
        };
        *kinds.entry(kind).or_default() += 1;
        let got = got
            .map(|ok| oracle::Allowed {
                principal: *ok.principal(),
                agent: *ok.agent(),
                action: ok.action().to_string(),
                grant_hash: *ok.grant_hash(),
                id: *ok.id(),
                time: ok.time(),
            })
            .map_err(|r| r.step);
        assert_eq!(got, want, "case {i}");
    }
    let allowed = kinds.get("allowed").copied().unwrap_or(0);
    assert!(
        allowed * 5 >= n && (n - allowed) * 5 >= n,
        "{allowed} of {n} allowed"
    );
    let rare: Vec<_> = REACHED
        .iter()
        .filter(|k| kinds.get(**k).copied().unwrap_or(0) < 3)
        .collect();
    assert!(
        rare.is_empty(),
        "reached under 3 times: {rare:?}\nall: {kinds:#?}"
    );
}
