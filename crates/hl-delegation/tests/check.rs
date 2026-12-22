//! `check`, case by case: I2 (each check broken alone), the order of its
//! steps, and I3 (field tamper).

mod common;
mod near;

use std::collections::BTreeSet;

use common::request::{cases, World};
use common::{other, text};
use hl_delegation::check::{Config, ConfigError, Why};
use hl_delegation::grant::{self, GrantError};
use hl_delegation::request::{self, Request, RequestError};
use hl_delegation::scope::{Action, ScopeError};
use hl_identity::cbor::{self, Value};
use hl_identity::{AgentKey, Fingerprint};

fn step(change: fn(&mut World)) -> u8 {
    let mut w = World::base();
    change(&mut w);
    w.build().check().map_or_else(|r| r.step, |_| 0)
}

#[test]
fn each_case_is_decided_at_its_step() {
    assert!(World::base().build().check().is_ok());
    for (name, change, want) in cases() {
        assert_eq!(step(change), want, "{name}");
    }
}

/// Two checks broken at once: the one at the earlier step is reported,
/// for every pair of cases at different steps. A pair whose cases change
/// the same part of the world proves nothing (the later change may undo
/// the earlier), so such pairs are counted apart and must stay few.
#[test]
fn the_earliest_failing_step_is_reported() {
    let refused: Vec<_> = cases().into_iter().filter(|c| c.2 > 0).collect();
    let (mut kept, mut overlapping) = (0, 0);
    for (a, change_a, step_a) in &refused {
        for (b, change_b, step_b) in refused.iter().filter(|b| b.2 > *step_a) {
            if World::overlap(&World::footprint(*change_a), &World::footprint(*change_b)) {
                overlapping += 1;
                continue;
            }
            let mut w = World::base();
            change_b(&mut w);
            change_a(&mut w);
            let got = w.build().check().map_or_else(|r| r.step, |_| 0);
            assert_eq!(got, *step_a, "{a} (step {step_a}) with {b} (step {step_b})");
            kept += 1;
        }
    }
    assert!(
        kept >= 500 && kept >= 9 * overlapping,
        "{kept} kept, {overlapping} overlapping"
    );
}

fn map(bytes: &[u8]) -> Vec<(Value, Value)> {
    let Value::Map(entries) = cbor::decode_canonical(bytes).unwrap() else {
        unreachable!()
    };
    entries
}

/// A value of the same type and width, but different.
fn tweak(v: &Value) -> Value {
    match v {
        Value::Bytes(b) => {
            let mut b = b.clone();
            *b.last_mut().unwrap() ^= 1;
            Value::Bytes(b)
        }
        Value::Text(t) => {
            let mut t = t.clone();
            let last = if t.ends_with('a') { 'b' } else { 'a' };
            t.pop();
            t.push(last);
            Value::Text(t)
        }
        Value::Uint(n) => Value::Uint(n ^ 1),
        Value::Array(items) => {
            let mut items = items.clone();
            items[0] = tweak(&items[0]);
            Value::Array(items)
        }
        other => panic!("no tweak for {other:?}"),
    }
}

/// Each field of `signed`, which must be exactly the table's, changed in
/// turn under the old `sig`: what `refused` says of each re-encoding.
fn each_field_tampered(signed: &[u8], table: &[&str], refused: impl Fn(Vec<u8>) -> Why) {
    let entries = map(signed);
    let keys: Vec<Value> = entries.iter().map(|(k, _)| k.clone()).collect();
    let mut want: Vec<Value> = table.iter().map(|k| text(k)).collect();
    want.sort_by_key(cbor::encode);
    assert_eq!(keys, want, "the signed map holds exactly the table");
    for (i, (key, value)) in entries.iter().enumerate() {
        let Value::Text(key) = key else {
            unreachable!()
        };
        if key == "sig" {
            continue;
        }
        let mut tampered = entries.clone();
        tampered[i].1 = tweak(value);
        let why = refused(cbor::encode(&Value::Map(tampered)));
        let opened = matches!(
            why,
            Why::Request(RequestError::Open(_)) | Why::Grant(GrantError::Open(_))
        );
        let signature = matches!(
            why,
            Why::Request(RequestError::Signature(_)) | Why::Grant(GrantError::Signature(_))
        );
        // `v` changed is a version no reader opens, before any signature.
        assert!(
            if key == "v" { opened } else { signature },
            "{key}: {why:?}"
        );
    }
    let mut added = entries.clone();
    added.push((text("x"), Value::Uint(0)));
    let why = refused(cbor::encode(&Value::Map(added)));
    assert!(
        matches!(
            why,
            Why::Request(RequestError::UnknownKey) | Why::Grant(GrantError::UnknownKey)
        ),
        "{why:?}"
    );
}

#[test]
fn a_tampered_request_is_refused_at_its_signature() {
    let w = World::base();
    each_field_tampered(&w.build().request, &request::FIELDS, |bytes| {
        let mut b = w.build();
        b.request = bytes;
        b.check().unwrap_err().why
    });
}

/// A grant changed under its old `sig`, carried in a request the agent
/// signs afresh, so that the grant's own check is what refuses it.
#[test]
fn a_tampered_grant_is_refused_at_its_signature() {
    each_field_tampered(&World::base().grant_bytes(), &grant::FIELDS, |bytes| {
        let mut w = World::base();
        w.grant_bytes = Some(bytes);
        w.build().check().unwrap_err().why
    });
}

#[test]
fn a_signed_request_is_the_table_s_map_and_parses_back() {
    let w = World::base();
    let agent = AgentKey::from_seed(&w.signer);
    let action = Action::parse(&w.action).unwrap();
    let grant = w.grant_bytes();
    let r = Request::sign(&agent, &w.aud, &action, &w.payload, w.time, [9; 16], &grant).unwrap();
    assert_eq!(r.bytes(), w.build().request);
    assert_eq!(Request::parse(r.bytes()), Ok(r));

    let sign = |aud: &str, grant: &[u8]| {
        Request::sign(&agent, aud, &action, b"", w.time, [9; 16], grant).map(|_| ())
    };
    assert_eq!(sign("bad aud", &grant), Err(RequestError::Audience));

    // Junk for a grant, sized to put the request at its bound and past it.
    let len = Request::sign(&agent, &w.aud, &action, b"", w.time, [9; 16], &[0; 4097])
        .unwrap()
        .bytes()
        .len();
    let at = |total: usize| vec![0; 4097 + total - len];
    let signed = Request::sign(&agent, &w.aud, &action, b"", w.time, [9; 16], &at(5120));
    assert_eq!(signed.unwrap().bytes().len(), 5120);
    assert_eq!(sign(&w.aud, &at(5121)), Err(RequestError::TooLarge));
}

#[test]
fn a_config_refuses_a_bad_audience_a_root_twice_and_a_scope_that_does_not_parse() {
    let (a, b) = (common::issuer().public(), other().public());
    let fp = Fingerprint::of(&[0x77; 32]).to_string();
    let roots = [(a, vec!["*:*:*"]), (b, vec!["x:y:z"])];
    for aud in [
        format!("q.{fp}"),
        format!("a.b-c.{fp}"),
        format!("{}.{fp}", "n".repeat(75)),
    ] {
        assert!(Config::new(&aud, &roots).is_ok(), "{aud}");
    }
    let mut loose = fp.clone();
    loose.replace_range(..1, &fp[..1].to_uppercase());
    for aud in [
        fp.clone(),
        format!(".{fp}"),
        format!("bad name.{fp}"),
        format!("q.{}", &fp[1..]),
        format!("q.{fp}0"),
        format!("q.{loose}"),
        format!("q.{}", "o".repeat(52)),
        format!("{}.{fp}", "n".repeat(76)),
        "q.a1".into(),
    ] {
        assert_eq!(
            Config::new(&aud, &roots).unwrap_err(),
            ConfigError::Audience,
            "{aud}"
        );
    }
    let aud = format!("q.{fp}");
    let [first, last] = near::misses(a);
    let mut roots = [a, first, last, b].map(|key| (key, vec!["*:*:*"])).to_vec();
    assert!(Config::new(&aud, &roots).is_ok());
    roots.push((a, vec!["x:y:z"]));
    let twice = Config::new(&aud, &roots).unwrap_err();
    assert_eq!(twice, ConfigError::DuplicateRoot(a));
    let scope = Config::new(&aud, &[(a, vec!["*:*:*", "x:y:/*"])]).unwrap_err();
    let want = ConfigError::Scope("x:y:/*".into(), ScopeError::Resource);
    assert_eq!(scope, want);
    let texts = [ConfigError::Audience, twice, scope].map(|e| e.to_string());
    assert!(texts.iter().all(|t| !t.is_empty()), "{texts:?}");
    assert_eq!(BTreeSet::from(texts).len(), 3);
}
