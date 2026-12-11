//! Decoding of the ERC-4527 `crypto-keypath` (derivation path).

use ciborium::value::Value;
use signer_core::{ChildNumber, DerivationPath, SignerError};

use crate::value::{as_array, as_closed_map, as_int, err, get, untag};

/// Decode a `crypto-keypath` map into a [`DerivationPath`].
///
/// `components` (key 1) is a flat CBOR array alternating `child-index` and
/// `is-hardened`: `[i0, h0, i1, h1, ...]`. Only concrete indices are supported
/// (index ranges and wildcards are meaningless for a signing path).
pub fn decode_keypath(v: &Value) -> Result<DerivationPath, SignerError> {
    let map = as_closed_map(v, &[1, 2, 3])?;

    if let Some(fingerprint) = get(map, 2) {
        let fingerprint =
            as_int(fingerprint).ok_or_else(|| err("source-fingerprint is not an integer"))?;
        if !(1..=u32::MAX as i128).contains(&fingerprint) {
            return Err(err("source-fingerprint out of range"));
        }
    }
    if let Some(depth) = get(map, 3) {
        let depth = as_int(depth).ok_or_else(|| err("depth is not an integer"))?;
        if !(0..=u8::MAX as i128).contains(&depth) {
            return Err(err("depth out of range"));
        }
    }

    let comps = get(map, 1).ok_or_else(|| err("keypath missing components (key 1)"))?;
    let arr = as_array(comps).ok_or_else(|| err("keypath components is not an array"))?;

    if arr.len() % 2 != 0 {
        return Err(err("keypath components must be index/hardened pairs"));
    }

    let mut components = Vec::with_capacity(arr.len() / 2);
    for pair in arr.chunks_exact(2) {
        let index =
            as_int(&pair[0]).ok_or_else(|| err("path index is not an integer (ranges/wildcards unsupported)"))?;
        if !(0..=0x7fff_ffff).contains(&index) {
            return Err(err("path index out of range"));
        }
        let hardened = match untag(&pair[1]) {
            Value::Bool(b) => *b,
            _ => return Err(err("path hardened flag is not a bool")),
        };
        components.push(ChildNumber {
            index: index as u32,
            hardened,
        });
    }

    Ok(DerivationPath { components })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Integer;

    fn keypath(components: Vec<Value>) -> Value {
        Value::Map(vec![(Value::Integer(Integer::from(1)), Value::Array(components))])
    }

    #[test]
    fn decodes_tagged_and_untagged_keypaths() {
        let comps = vec![
            Value::Integer(Integer::from(44)),
            Value::Bool(true),
            Value::Integer(Integer::from(60)),
            Value::Bool(true),
            Value::Integer(Integer::from(0)),
            Value::Bool(false),
        ];
        let plain = keypath(comps.clone());
        assert_eq!(decode_keypath(&plain).unwrap().to_string(), "m/44'/60'/0");
        let tagged = Value::Tag(304, Box::new(keypath(comps)));
        assert_eq!(decode_keypath(&tagged).unwrap().to_string(), "m/44'/60'/0");
    }

    #[test]
    fn rejects_ranges_and_out_of_range_indices() {
        let range = keypath(vec![Value::Array(vec![]), Value::Bool(false)]);
        assert!(decode_keypath(&range).is_err());
        let big = keypath(vec![Value::Integer(Integer::from(0x8000_0000u64)), Value::Bool(false)]);
        assert!(decode_keypath(&big).is_err());
        let odd = keypath(vec![Value::Integer(Integer::from(1))]);
        assert!(decode_keypath(&odd).is_err());
    }
}
