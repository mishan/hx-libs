use std::path::Path;

use hl_delegation::check::{check, Refused, Why};
use hl_delegation::scope::Action;
use hl_delegation::verify::{verify, Allowed};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::db::{listed, Cause, Database};
use crate::Error;

/// A decision. That nothing could be decided is an [`Error`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "it says whether to act"]
pub enum Answer {
    Allowed {
        allowed: Allowed,
        /// SHA-256 of the payload: act only on bytes with this hash.
        body: [u8; 32],
    },
    Refused {
        /// The reason, from the table in `docs/delegation.md` §4.1.
        word: &'static str,
        refused: Refused,
    },
}

/// Answers one request, and records it if allowed: the answer is on disk
/// before this returns. `action` is what the service derived from
/// `payload`. `clock` is read twice, since the wait for the database may
/// be long: once to turn a bad request away without waiting, and again
/// under the lock, for the decision itself.
///
/// Nothing else in the process may open the database file while this runs,
/// `clock` included: closing it again would drop SQLite's locks.
pub fn decide(
    config: &Config,
    db: &Path,
    request: &[u8],
    payload: &[u8],
    action: &Action,
    mut clock: impl FnMut() -> Result<u64, Error>,
) -> Result<Answer, Error> {
    if let Err(refused) = check(request, payload, action, &config.checked, clock()?) {
        return answer(refused, None);
    }
    let mut db = Database::open(db)?;
    let mut tx = db.begin()?;
    // All that decides is read from here on, under the lock: read sooner,
    // it could miss a revoke, or a file put in this one's place.
    if tx.audience() != config.audience() {
        let what = format!("database is for {}, not the config's", tx.audience());
        return Err(Error(what));
    }
    let now = clock()?;
    let revoked = listed(&tx.revoked()?);
    let config = &config.checked;
    match verify(request, payload, action, config, &revoked, now, &mut tx) {
        Ok(allowed) => Ok(Answer::Allowed {
            allowed,
            body: Sha256::digest(payload).into(),
        }),
        Err(refused) => answer(refused, tx.cause()),
    }
}

fn answer(refused: Refused, cause: Option<Cause>) -> Result<Answer, Error> {
    let word = match (word(&refused.why), cause) {
        (Some(word), None) => word,
        (None, Some(Cause::Mark)) => "mark",
        (None, Some(Cause::Limit)) => "limit",
        (_, Some(Cause::Failure(e))) => return Err(e),
        (_, _) => return Err(Error::new(refused)),
    };
    Ok(Answer::Refused { word, refused })
}

/// None for the store's own reasons, which [`Cause`] tells apart.
fn word(why: &Why) -> Option<&'static str> {
    Some(match why {
        Why::Request(_) => "request",
        Why::Audience => "audience",
        Why::Body => "body",
        Why::Action => "action",
        Why::Time => "time",
        Why::Grant(_) => "grant",
        Why::NotARoot => "not-a-root",
        Why::Agent => "agent",
        Why::GrantAudience => "grant-audience",
        Why::Window => "window",
        Why::Containment => "containment",
        Why::Covering => "covering",
        Why::GrantRevoked => "grant-revoked",
        Why::PrincipalRevoked => "principal-revoked",
        Why::AgentRevoked => "agent-revoked",
        Why::Replay => "replay",
        Why::SeenStore(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use hl_delegation::grant::GrantError;
    use hl_delegation::request::RequestError;

    use super::*;

    /// Every `Why` there is, by its source, against the table people read.
    #[test]
    fn the_table_of_words_is_what_is_said() {
        let whys = [
            Why::Request(RequestError::TooLarge),
            Why::Audience,
            Why::Body,
            Why::Action,
            Why::Time,
            Why::Grant(GrantError::TooLarge),
            Why::NotARoot,
            Why::Agent,
            Why::GrantAudience,
            Why::Window,
            Why::Containment,
            Why::Covering,
            Why::GrantRevoked,
            Why::PrincipalRevoked,
            Why::AgentRevoked,
            Why::Replay,
            Why::SeenStore(String::new()),
        ];
        let source = include_str!("../../hl-delegation/src/check.rs");
        let source = source.split("pub enum Why {").nth(1).unwrap();
        let variants = source.split("\n}").next().unwrap().lines();
        let variants = variants.filter(|l| l.trim().starts_with(|c: char| c.is_uppercase()));
        assert_eq!(whys.len(), variants.count());

        let mut said = vec![];
        for why in whys {
            let refused = Refused::from(why);
            let causes = match refused.why {
                Why::SeenStore(_) => vec![Some(Cause::Mark), Some(Cause::Limit)],
                _ => vec![None],
            };
            for cause in causes {
                let Ok(Answer::Refused { word, refused }) = answer(refused.clone(), cause) else {
                    panic!("{refused}");
                };
                said.push((refused.step.to_string(), format!("`{word}`")));
            }
        }
        let doc = include_str!("../../hl-delegation/docs/delegation.md");
        let doc = doc.split("### 4.1").nth(1).unwrap();
        let doc = doc.split("\n## ").next().unwrap();
        let rows = doc.lines().filter(|l| l.starts_with("| ")).skip(1);
        let cells = rows.map(|l| {
            let mut cells = l.split('|').map(|c| c.trim().to_string()).skip(1);
            (cells.next().unwrap(), cells.next().unwrap())
        });
        assert_eq!(cells.collect::<Vec<_>>(), said);
        let words: BTreeSet<_> = said.iter().map(|(_, word)| word).collect();
        assert_eq!(words.len(), said.len());
    }

    #[test]
    fn a_store_that_fails_is_never_a_refusal() {
        let refused = Refused::from(Why::SeenStore("x".into()));
        let failed = Cause::Failure(Error::new("x"));
        assert!(answer(refused.clone(), Some(failed)).is_err());
        assert!(answer(refused, None).is_err());
    }
}
