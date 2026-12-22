//! `vectors/request-vectors.json` is the contract with other
//! implementations. `HL_DELEGATION_WRITE_VECTORS=1 cargo test -p
//! hl-delegation --test request_vectors` rewrites it from `common::request`.

mod common;

use common::unhex;
use hl_delegation::check::{check, Config};
use hl_delegation::scope::Action;
use serde_json::Value as Json;

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/request-vectors.json");

#[test]
fn the_vector_file_is_what_the_generator_makes() {
    let made = common::request::vectors_json();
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

/// Read from the file alone, so the file holds even if the generator
/// changes with the code.
#[test]
fn every_vector_holds() {
    let v: Json = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let mut by_step = [0; 9];
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let roots: Vec<([u8; 32], Vec<&str>)> = c["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let scopes = r["scopes"].as_array().unwrap();
                let scopes = scopes.iter().map(|s| s.as_str().unwrap()).collect();
                (bytes(r, "key_hex").try_into().unwrap(), scopes)
            })
            .collect();
        let config = Config::new(c["aud"].as_str().unwrap(), &roots).unwrap();
        let action = Action::parse(c["expected_action"].as_str().unwrap()).unwrap();
        let now = c["now"].as_u64().unwrap();
        let got = check(
            &bytes(c, "request_hex"),
            &bytes(c, "payload_hex"),
            &action,
            &config,
            now,
        );
        let step = c["step"].as_u64().unwrap() as u8;
        match got {
            Ok(ok) => {
                assert_eq!(step, 0, "{name}: allowed");
                assert_eq!(ok.principal().to_vec(), bytes(c, "principal_hex"), "{name}");
                assert_eq!(ok.agent().to_vec(), bytes(c, "agent_hex"), "{name}");
                assert_eq!(
                    ok.grant_hash().to_vec(),
                    bytes(c, "grant_sha256_hex"),
                    "{name}"
                );
                assert_eq!(ok.id().to_vec(), bytes(c, "id_hex"), "{name}");
                assert_eq!(Some(ok.time()), c["time"].as_u64(), "{name}");
            }
            Err(r) => assert_eq!(r.step, step, "{name}: {r}"),
        }
        by_step[step as usize] += 1;
    }
    assert!(by_step.iter().all(|&n| n >= 2), "{by_step:?}");
}
