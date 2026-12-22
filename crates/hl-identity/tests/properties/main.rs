//! Properties of `hl-identity`'s parsers of untrusted bytes, over every
//! object in the vector files and random bytes. The codec's own are in
//! `src/cbor.rs`.

mod catalog;
mod confusion;
mod no_panic;
mod signature;
mod tamper;
mod version;
