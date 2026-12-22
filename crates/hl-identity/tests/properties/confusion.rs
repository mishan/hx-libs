//! No object is read as another type (P4).

use crate::catalog::{items, world, PARSERS};

/// Every object, handed to every parser that does not read its kind, is
/// refused: a parser that skipped its domain check and found the fields
/// it wants would read another type's object. `Record::parse` is the one
/// parser that reads several kinds, by design.
#[test]
fn no_object_is_read_as_another_type() {
    let w = world();
    let mut tried = 0;
    for item in items() {
        for parser in PARSERS.iter().filter(|p| !p.reads.contains(&item.kind)) {
            assert!(
                parser
                    .read(w, &item.input(&item.bytes, &item.texts))
                    .is_err(),
                "{} ({:?}) is read by {}",
                item.path,
                item.kind,
                parser.name
            );
            tried += 1;
        }
    }
    assert!(tried > 0);
}
