//! `vectors/grant-vectors.json` is the contract with other implementations.
//! `HL_DELEGATION_WRITE_VECTORS=1 cargo test -p hl-delegation --test
//! grant_vectors` rewrites it from the generator in `common`.

mod common;

use common::{code, unhex};
use hl_delegation::grant::Grant;
use hl_identity::IdentityKey;
use serde_json::Value as Json;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/grant-vectors.json");

#[test]
fn the_vector_file_is_what_the_generator_makes() {
    let made = common::vectors_json();
    if std::env::var("HL_DELEGATION_WRITE_VECTORS").as_deref() == Ok("1") {
        // Renamed into place, so every_vector_holds, running alongside,
        // reads the old file or the new one, never a truncated one.
        let tmp = format!("{PATH}.tmp");
        std::fs::write(&tmp, &made).unwrap();
        std::fs::rename(&tmp, PATH).unwrap();
    }
    let file = std::fs::read_to_string(PATH).unwrap();
    assert!(file == made, "{PATH} differs from the generator's output");
}

fn bytes(j: &Json, k: &str) -> Vec<u8> {
    unhex(j[k].as_str().unwrap_or_else(|| panic!("no {k}")))
}

fn strings(j: &Json) -> Vec<String> {
    j.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

/// Read from the file alone, so the file holds even if the generator
/// changes with the code.
#[test]
fn every_vector_holds() {
    let v: Json = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let mut keys = Vec::new();
    for name in ["issuer", "agent", "other"] {
        let k = &v["keys"][name];
        let key = IdentityKey::from_seed(&bytes(k, "seed_hex").try_into().unwrap());
        assert_eq!(key.public().to_vec(), bytes(k, "public_hex"), "{name}");
        keys.push(key);
    }
    let valid = v["valid"].as_array().unwrap();
    assert!(valid.len() >= 4);
    for g in valid {
        let name = g["name"].as_str().unwrap();
        let f = &g["fields"];
        let grant = Grant::parse(&bytes(g, "grant_hex")).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(grant.issuer().to_vec(), bytes(f, "issuer_hex"), "{name}");
        assert_eq!(grant.agent().to_vec(), bytes(f, "agent_hex"), "{name}");
        assert_eq!(grant.aud(), strings(&f["aud"]), "{name}");
        let scopes: Vec<String> = grant.scopes().iter().map(|s| s.to_string()).collect();
        assert_eq!(scopes, strings(&f["scopes"]), "{name}");
        assert_eq!(Some(grant.nbf()), f["nbf"].as_u64(), "{name}");
        assert_eq!(Some(grant.exp()), f["exp"].as_u64(), "{name}");
        assert_eq!(grant.name().to_vec(), bytes(g, "sha256_hex"), "{name}");

        let issuer = keys.iter().find(|k| k.public() == *grant.issuer()).unwrap();
        let aud = strings(&f["aud"]);
        let aud: Vec<&str> = aud.iter().map(String::as_str).collect();
        let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
        let again = Grant::sign(
            issuer,
            grant.agent(),
            &aud,
            &scopes,
            grant.nbf(),
            grant.exp(),
        );
        assert_eq!(again.unwrap().bytes(), grant.bytes(), "{name} re-signs");
    }
    let refused = v["refused"].as_array().unwrap();
    assert!(refused.len() >= 40);
    for g in refused {
        let name = g["name"].as_str().unwrap();
        let got = Grant::parse(&bytes(g, "grant_hex"))
            .map(|_| ())
            .map_err(|e| code(&e));
        assert_eq!(got, Err(g["error"].as_str().unwrap().to_owned()), "{name}");
    }
}
