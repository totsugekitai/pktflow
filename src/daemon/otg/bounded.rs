//! Types and deserializers that bound the memory a request body takes once it
//! is read.

use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

/// For `map_err`: names the `field` of which the value could not be read, as
/// the position in a body of one line says little. `serde_json` takes the
/// position of an error back out of its message, so it stays at the end, once.
pub fn in_field<E: de::Error>(field: &str) -> impl FnOnce(E) -> E {
    // Escaped, as a field can be named by the client.
    move |error| E::custom(format!("{field:?}: {error}"))
}

/// For `deserialize_with`: reads a list of which only the first `LIMIT + 1`
/// elements are kept; the rest are checked to be JSON and dropped.
///
/// Every user must refuse a list longer than `LIMIT`, or elements would be lost
/// silently. The one element beyond it is what tells that the limit was
/// exceeded. Refusing is left to the validation, which can name what the list
/// belongs to.
pub fn at_most_one_beyond<'de, D, T, const LIMIT: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Bounded<T, const LIMIT: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for Bounded<T, LIMIT> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a sequence")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let kept = LIMIT + 1;
            let mut list = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(kept));
            while list.len() < kept {
                match seq.next_element()? {
                    Some(element) => list.push(element),
                    None => return Ok(list),
                }
            }
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(list)
        }
    }

    deserializer.deserialize_seq(Bounded::<T, LIMIT>(PhantomData))
}

/// The longest compact text of one [`KeptJson`], which also bounds the tree
/// made of it.
const MAX_KEPT_JSON_BYTES: usize = 16 * 1024;

/// The refusal of a value whose compact text is longer than
/// [`MAX_KEPT_JSON_BYTES`]. Its length is not stated, as it is not read whole.
fn too_long<E: de::Error>() -> E {
    E::custom(format!(
        "a JSON value is longer than the limit of {MAX_KEPT_JSON_BYTES} bytes"
    ))
}

/// Reads a [`Value`] of which the compact text takes at most `budget` bytes,
/// and stops as soon as it is known to take more. Each element is charged
/// before it is stored, with no more than its text takes at least, so the tree
/// is never larger than a text of the budget can make it.
struct Budgeted<'a> {
    budget: &'a mut usize,
}

impl Budgeted<'_> {
    fn charge<E: de::Error>(&mut self, bytes: usize) -> Result<(), E> {
        *self.budget = self.budget.checked_sub(bytes).ok_or_else(too_long)?;
        Ok(())
    }

    fn scalar<E: de::Error>(mut self, value: impl Into<Value>) -> Result<Value, E> {
        self.charge(1)?;
        Ok(value.into())
    }

    /// The seed of an element of this one.
    fn element(&mut self) -> Budgeted<'_> {
        Budgeted {
            budget: self.budget,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Budgeted<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Budgeted<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.scalar(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        self.scalar(v)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        self.scalar(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        self.scalar(v)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        self.scalar(v)
    }

    fn visit_str<E: de::Error>(mut self, v: &str) -> Result<Value, E> {
        // With its quotes.
        self.charge(v.len() + 2)?;
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Value, A::Error> {
        self.charge(2)?;
        let mut list = Vec::new();
        while let Some(element) = seq.next_element_seed(self.element())? {
            list.push(element);
        }
        Ok(Value::Array(list))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        self.charge(2)?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            self.charge(key.len() + 2)?;
            let value = map.next_value_seed(self.element())?;
            // The last of a key given twice counts.
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// A JSON value that pktflow keeps to return it from `GET /config`, or reads
/// later. It is stored as compact text with sorted keys, not as a tree, which
/// takes many times the memory of the text.
#[derive(Debug, Clone, PartialEq)]
pub struct KeptJson(Box<str>);

impl<'de> Deserialize<'de> for KeptJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut budget = MAX_KEPT_JSON_BYTES;
        let value = Budgeted {
            budget: &mut budget,
        }
        .deserialize(deserializer)?;
        let text = value.to_string();
        // The budget counts no more than the text takes at least.
        if text.len() > MAX_KEPT_JSON_BYTES {
            return Err(too_long());
        }
        Ok(Self(text.into_boxed_str()))
    }
}

impl Serialize for KeptJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // One tree at a time, which the limit on the text bounds.
        self.value().serialize(serializer)
    }
}

impl KeptJson {
    /// The value as a tree.
    pub fn value(&self) -> Value {
        // Cannot fail: the text was written from a tree that the deserializer
        // of the request had already limited to the nesting of 128 levels
        // that this one allows.
        serde_json::from_str(&self.0).expect("the text is that of a tree read from JSON")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read<T: for<'de> Deserialize<'de>>(json: &str) -> serde_json::Result<Vec<T>> {
        at_most_one_beyond::<_, T, 3>(&mut serde_json::Deserializer::from_str(json))
    }

    #[test]
    fn a_bounded_list_keeps_its_first_elements_and_one_beyond_the_limit() {
        for (sent, kept) in [
            ("[]", vec![]),
            ("[1]", vec![1]),
            ("[1,2,3]", vec![1, 2, 3]),
            ("[1,2,3,4]", vec![1, 2, 3, 4]),
            ("[1,2,3,4,5,6,7,8,9]", vec![1, 2, 3, 4]),
        ] {
            assert_eq!(read::<u32>(sent).unwrap(), kept, "{sent}");
        }
        for bad in [
            "null",
            "{}",
            "1",
            "\"a\"",
            "[1,2,3,4,5,]",
            "[1,2,3,4,5,{\"a\"}]",
            "[1,2,3,4,5",
        ] {
            assert!(read::<u32>(bad).is_err(), "{bad}");
        }
        for not_a_list in ["null", "{}", "1", "\"a\""] {
            let err = read::<u32>(not_a_list).unwrap_err().to_string();
            assert!(err.contains("expected a sequence"), "{not_a_list}: {err}");
        }
    }

    #[test]
    fn elements_beyond_the_one_after_the_limit_are_not_converted() {
        /// Accepts only the numbers up to 4.
        #[derive(Debug, PartialEq)]
        struct UpToFour(u32);

        impl<'de> Deserialize<'de> for UpToFour {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let n = u32::deserialize(deserializer)?;
                if n > 4 {
                    return Err(serde::de::Error::custom("converted"));
                }
                Ok(Self(n))
            }
        }

        let kept = read::<UpToFour>(r#"[1,2,3,4,5,"six",{}]"#).unwrap();
        assert_eq!(kept, [1, 2, 3, 4].map(UpToFour));
    }

    fn kept(json: &str) -> KeptJson {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn kept_json_is_returned_as_compact_canonical_text() {
        for (sent, returned) in [
            (
                r#" { "b" : [ 1, -2, 2.5, true ], "a" : { "d" : null, "c" : "x\n\"y\u0041" } } "#,
                r#"{"a":{"c":"x\n\"yA","d":null},"b":[1,-2,2.5,true]}"#,
            ),
            ("[ ]", "[]"),
            ("null", "null"),
            ("18446744073709551615", "18446744073709551615"),
            ("1E2", "100.0"),
        ] {
            let kept = kept(sent);
            assert_eq!(serde_json::to_string(&kept).unwrap(), returned);
            let value: Value = serde_json::from_str(sent).unwrap();
            assert_eq!(kept.value(), value, "{sent}");
            assert_eq!(serde_json::to_value(&kept).unwrap(), value, "{sent}");
            let converted: KeptJson = serde_json::from_value(value).unwrap();
            assert_eq!(serde_json::to_string(&converted).unwrap(), returned);
        }
        // What `Value` refuses is refused.
        for bad in ["1e400", r#""\ud800""#, "[1,]"] {
            assert!(serde_json::from_str::<KeptJson>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn kept_json_is_compared_by_value_not_by_spelling() {
        assert_eq!(
            kept(r#"{"a":1,"b":[2]}"#),
            kept(r#"{ "b": [ 2 ], "a": 1 }"#)
        );
        for other in [r#"{"a":1,"b":[3]}"#, r#"{"a":1}"#, r#"{"a":1,"b":[2.0]}"#] {
            assert_ne!(kept(r#"{"a":1,"b":[2]}"#), kept(other), "{other}");
        }
    }

    const TOO_LONG: &str = "a JSON value is longer than the limit of 16384 bytes";

    fn refusal(json: &str) -> String {
        serde_json::from_str::<KeptJson>(json)
            .expect_err("accepted")
            .to_string()
    }

    #[test]
    fn kept_json_takes_a_compact_text_of_up_to_16384_bytes() {
        // Strings, lists and numbers, whose texts take different amounts beyond
        // the lower bound that is counted while reading.
        let string = |len: usize| format!("\"{}\"", "a".repeat(len - 2));
        let list = |len: usize| {
            format!(
                "[{}{}]",
                "1,".repeat((len - 3) / 2),
                "1".repeat(2 - len % 2)
            )
        };
        // Each number is written out longer than it is sent.
        let grown = |len: usize| {
            let count = 862;
            // The brackets, and the quotes of the string that fills up.
            let rest = len - (count * "1000000000000000.0,".len() + 4);
            format!("[{}\"{}\"]", "1e15,".repeat(count), "a".repeat(rest))
        };
        for text in [string(16384), list(16384)] {
            assert_eq!(text.len(), 16384);
            assert_eq!(serde_json::to_string(&kept(&text)).unwrap(), text);
        }
        assert_eq!(
            serde_json::to_string(&kept(&grown(16384))).unwrap().len(),
            16384
        );
        for text in [string(16385), list(16385), grown(16385)] {
            let msg = refusal(&text);
            assert!(msg.starts_with(TOO_LONG), "{msg}");
        }
    }

    #[test]
    fn whitespace_as_sent_does_not_count_towards_the_limit_of_kept_json() {
        let sent = format!("[{}1]", " ".repeat(20_000));
        assert_eq!(serde_json::to_string(&kept(&sent)).unwrap(), "[1]");
    }

    #[test]
    fn kept_json_that_is_too_long_is_not_read_to_its_end() {
        // None of these is JSON after the point where the limit is exceeded.
        for sent in [
            format!("[{}!", "0,".repeat(20_000)),
            format!("[{}!", "[],".repeat(10_000)),
            format!("[{}!", "{},".repeat(10_000)),
            // The quotes of a string or a key count, also of an empty one.
            format!("[{}!", r#""","#.repeat(10_000)),
            format!("{{{}!", r#""":0,"#.repeat(10_000)),
            // Each kind of scalar is charged on its own.
            format!("[{}!", "null,".repeat(20_000)),
            format!("[{}!", "true,".repeat(20_000)),
            format!("[{}!", "-1,".repeat(20_000)),
            format!("[{}!", "0.5,".repeat(20_000)),
            format!("{{{}!", r#""k":0,"#.repeat(5_000)),
            format!(r#"["{}",!"#, "a".repeat(20_000)),
            format!(r#"{{"{}":!"#, "a".repeat(20_000)),
        ] {
            let msg = refusal(&sent);
            assert!(msg.starts_with(TOO_LONG), "{msg}");
        }
    }

    #[test]
    fn a_key_given_twice_in_kept_json_counts_each_time_towards_the_limit() {
        // What is kept would be within the limit, but reading charges both.
        let member = format!(r#""a":"{}""#, "x".repeat(9000));
        let msg = refusal(&format!("{{{member},{member}}}"));
        assert!(msg.starts_with(TOO_LONG), "{msg}");
        kept(&format!("{{{member}}}"));
    }

    /// Returns `sent` as it is kept, having checked that it is what `Value`
    /// reads and that it is accepted again.
    fn returned(sent: &str) -> String {
        let value: Value = serde_json::from_str(sent).unwrap();
        let entry = kept(sent);
        let text = serde_json::to_string(&entry).unwrap();
        assert_eq!(entry.value(), value, "{sent}");
        assert_eq!(text, value.to_string(), "{sent}");
        assert_eq!(kept(&text), entry, "{sent}");
        text
    }

    #[test]
    fn kept_json_reads_every_kind_of_value_as_value_does() {
        for sent in [
            "null",
            "true",
            "false",
            "0",
            "-0",
            "-9223372036854775808",
            "9223372036854775808",
            "18446744073709551615",
            "18446744073709551616",
            "2.5",
            "-1.25e-7",
            "1e300",
            r#""""#,
            r#""\u0000\b\f\n\r\t\"\\\/ é \ud83d\ude00""#,
            r#"[[],{},[1,[2]]]"#,
            r#"{"b":{"a":null},"a":[true]}"#,
        ] {
            returned(sent);
        }
        assert_eq!(returned(r#"{"a":1,"b":2,"a":3}"#), r#"{"a":3,"b":2}"#);
    }

    #[test]
    fn kept_json_returns_floats_exactly_as_they_were_sent() {
        // Written as `serde_json` writes them. Without `float_roundtrip` it
        // reads some a few units in the last place off.
        for sent in [
            "1.0715660391465826e-75",
            "1.0715660391465825e-75",
            "1.7976931348623157e+308",
        ] {
            let entry = kept(sent);
            let text = serde_json::to_string(&entry).unwrap();
            assert_eq!(text, sent);
            assert_eq!(kept(&text), entry, "{sent}");
        }
    }

    /// A key that `serde_json` gives a meaning of its own with `raw_value`.
    const RAW_KEY: &str = "$serde_json::private::RawValue";

    #[test]
    fn kept_json_takes_every_key_as_an_ordinary_one() {
        let nested = |inner: &str| format!("{}{inner}{}", "[".repeat(100), "]".repeat(100));
        let deep = format!(r#"{{"{RAW_KEY}":"{}"}}"#, nested(""));
        for sent in [
            nested(&deep),
            format!(r#"{{"a":1,"{RAW_KEY}":"1"}}"#),
            format!(r#"{{"{RAW_KEY}":"[1]"}}"#),
        ] {
            returned(&sent);
        }
    }

    #[test]
    fn a_string_of_nested_json_is_not_parsed() {
        // A list around an object whose string is such a list again, twelve
        // times over, as a test thread's stack of 2 MiB has to take it.
        for levels_each in [60, 126] {
            let wrap = |inner: &str| {
                format!(
                    "{}{inner}{}",
                    "[".repeat(levels_each),
                    "]".repeat(levels_each)
                )
            };
            let sent = (1..12).fold(wrap(""), |text, _| {
                let text = serde_json::to_string(&text).unwrap();
                wrap(&format!(r#"{{"{RAW_KEY}":{text}}}"#))
            });
            assert!(sent.len() <= 16384, "{}", sent.len());
            returned(&sent);
        }
    }

    #[test]
    fn kept_json_nested_beyond_128_levels_is_refused() {
        let sent = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        returned(&sent(127));
        for levels in [128, 8000] {
            let msg = refusal(&sent(levels));
            assert!(msg.contains("recursion limit exceeded"), "{msg}");
        }
    }
}
