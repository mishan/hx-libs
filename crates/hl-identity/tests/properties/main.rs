//! Properties of `hl-identity`'s parsers of untrusted bytes, over every
//! object in the vector files, objects generated from each type's fields,
//! and random bytes. The codec's own are in `src/cbor.rs`.

mod builders;
mod catalog;
mod confusion;
mod no_panic;
mod size;
mod tamper;
mod version;
