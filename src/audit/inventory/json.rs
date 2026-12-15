//! Build the inventory JSON tree in one pass. Ordinary Value deserialization
//! silently overwrites duplicate keys, including entire package lists.
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Decode a single SBOM without exposing untrusted field names in errors.
pub(super) fn document(text: &str) -> Result<Value, String> {
    let Node(doc) = serde_json::from_str(text).map_err(|error| {
        // A duplicate is the only data error emitted by this JSON visitor.
        if error.is_data() {
            "duplicate JSON field in the SBOM. Keep one value per field".to_owned()
        } else {
            format!("invalid SBOM. {}", super::FORMATS)
        }
    })?;
    Ok(doc)
}

struct Node(Value);

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Json).map(Self)
    }
}

struct Json;

impl<'de> Visitor<'de> for Json {
    type Value = Value;

    fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("a JSON value")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Value, M::Error> {
        unique_object(map)
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let mut array = Vec::new();
        while let Some(Node(item)) = seq.next_element()? {
            array.push(item);
        }
        Ok(Value::Array(array))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
}

fn unique_object<'de, M: MapAccess<'de>>(mut map: M) -> Result<Value, M::Error> {
    let mut object = serde_json::Map::new();
    while let Some(key) = map.next_key::<String>()? {
        if object.contains_key(&key) {
            return Err(M::Error::custom("duplicate JSON field"));
        }
        object.insert(key, map.next_value::<Node>()?.0);
    }
    Ok(Value::Object(object))
}
