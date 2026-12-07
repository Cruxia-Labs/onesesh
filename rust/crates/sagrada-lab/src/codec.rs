//! The scientific artifact codec is separate from the integer-only lab command
//! codec. It preserves finite JSON numbers and every native serialized field.
use crate::{Error, Result};
use serde::{
    de::{DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserializer, Serialize,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn digest(value: &str) -> Result<()> {
    if value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        Ok(())
    } else {
        Err(Error::Invalid("expected a lowercase SHA-256 digest".into()))
    }
}

pub(crate) fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let value = serde_json::to_value(value)
        .map_err(|_| Error::Invalid("scientific value cannot be serialized".into()))?;
    encode_value(&value)
}

pub(crate) fn encode_value(value: &Value) -> Result<Vec<u8>> {
    fn visit(value: &Value, depth: usize, out: &mut Vec<u8>) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Invalid(
                "scientific artifact nesting exceeds 64".into(),
            ));
        }
        match value {
            Value::Array(values) => {
                out.push(b'[');
                for (i, value) in values.iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    visit(value, depth + 1, out)?;
                }
                out.push(b']');
            }
            Value::Object(values) => {
                out.push(b'{');
                let mut keys: Vec<_> = values.keys().collect();
                keys.sort_unstable();
                for (i, key) in keys.into_iter().enumerate() {
                    if i != 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, key)
                        .map_err(|_| Error::Invalid("scientific key encoding failed".into()))?;
                    out.push(b':');
                    visit(&values[key], depth + 1, out)?;
                }
                out.push(b'}');
            }
            _ => serde_json::to_writer(&mut *out, value)
                .map_err(|_| Error::Invalid("scientific JSON encoding failed".into()))?,
        }
        if out.len() > MAX_ARTIFACT_BYTES {
            return Err(Error::Invalid("scientific artifact exceeds 16 MiB".into()));
        }
        Ok(())
    }
    let mut out = Vec::new();
    visit(value, 0, &mut out)?;
    Ok(out)
}

/// Accept only this version's complete canonical typed document. This rejects
/// unknown native fields instead of silently discarding them through serde.
pub(crate) fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(Error::Invalid("scientific artifact exceeds 16 MiB".into()));
    }
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    parser.disable_recursion_limit();
    let value = UniqueValue(0).deserialize(&mut parser).map_err(|_| {
        Error::Invalid("scientific JSON is malformed, duplicated or too deep".into())
    })?;
    parser
        .end()
        .map_err(|_| Error::Invalid("scientific JSON has trailing bytes".into()))?;
    let parsed: T = serde_json::from_value(value)
        .map_err(|_| Error::Invalid("scientific document fields or types are invalid".into()))?;
    if encode(&parsed)? != bytes {
        return Err(Error::Invalid(
            "scientific document is noncanonical or has unrecognized fields".into(),
        ));
    }
    Ok(parsed)
}

struct UniqueValue(usize);
impl<'de> DeserializeSeed<'de> for UniqueValue {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.0 > MAX_DEPTH {
            return Err(serde::de::Error::custom("too deeply nested"));
        }
        deserializer.deserialize_any(UniqueVisitor(self.0))
    }
}
struct UniqueVisitor(usize);
impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("finite JSON with unique keys")
    }
    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite number"))
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(UniqueValue(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate scientific field"));
            }
            values.insert(key, map.next_value_seed(UniqueValue(self.0 + 1))?);
        }
        Ok(Value::Object(values))
    }
}
