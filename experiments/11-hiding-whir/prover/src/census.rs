//! A census of a proof's contents: how many base-field elements, extension-field elements and
//! digest bytes it carries, by section.
//!
//! It is a `serde::Serializer`. It walks the proof as Plonky3 serializes it and counts:
//! - every extension element once (Plonky3's `ExtField` struct), whatever its degree;
//! - every other `u32`/`u64` as one base-field element (KoalaBear and Goldilocks serialize as
//!   one integer each in human-readable mode, which this serializer reports);
//! - every `u8` as one byte of a digest (Keccak digests are `[u8; 32]`).
//!
//! Lengths and enum tags are not counted: an EVM verifier fixes the proof's shape from its
//! configuration, so they are not transmitted. Each count is keyed by the path of struct field
//! names that leads to it (sequence indices dropped), so the caller can attribute bytes to
//! sections and price the same proof in a field of another width.
//!
//! It also writes the proof as calldata would carry it: every field element, extension
//! coefficients included, as a fixed-width big-endian integer in the form Plonky3 holds it
//! (Montgomery form for KoalaBear, canonical for Goldilocks), and every digest byte as is.

use std::collections::BTreeMap;
use std::fmt;

use serde::ser::{self, Serialize};

#[derive(Default, Debug)]
pub struct Census {
    /// (path, kind) -> count, kind in {"base", "ext", "digest_bytes"}.
    pub counts: BTreeMap<(String, &'static str), usize>,
    /// The fixed-width encoding: no lengths, no tags.
    pub bytes: Vec<u8>,
    path: Vec<&'static str>,
    ext_depth: usize,
}

#[derive(Debug)]
pub struct Never;

impl fmt::Display for Never {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("census error")
    }
}
impl std::error::Error for Never {}
impl ser::Error for Never {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Never
    }
}

impl Census {
    pub fn of<T: Serialize>(value: &T) -> Self {
        let mut c = Census::default();
        value.serialize(&mut c).expect("census never fails");
        c
    }

    fn bump(&mut self, kind: &'static str) {
        let visible: Vec<&str> = self.path.iter().copied().filter(|p| !p.starts_with('\u{0}')).collect();
        let key = (visible.join("."), kind);
        *self.counts.entry(key).or_default() += 1;
    }

    fn scalar(&mut self) {
        // Coefficients of an extension element are counted once, at the struct.
        if self.ext_depth == 0 {
            self.bump("base");
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = self
            .counts
            .iter()
            .map(|((path, kind), n)| serde_json::json!({"path": path, "kind": kind, "count": n}))
            .collect();
        serde_json::Value::Array(rows)
    }
}

macro_rules! scalar_methods {
    ($($name:ident: $ty:ty),*) => {
        $(fn $name(self, _: $ty) -> Result<(), Never> { self.scalar(); Ok(()) })*
    };
}

impl<'a> ser::Serializer for &'a mut Census {
    type Ok = ();
    type Error = Never;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn is_human_readable(&self) -> bool {
        // Plonky3's fields then emit one integer each, rather than a byte array.
        true
    }

    // A proof holds no integers other than field elements and digest bytes.
    scalar_methods!(serialize_u16: u16, serialize_u128: u128,
        serialize_i8: i8, serialize_i16: i16, serialize_i32: i32, serialize_i64: i64, serialize_f32: f32, serialize_f64: f64);

    fn serialize_u32(self, v: u32) -> Result<(), Never> {
        self.scalar();
        self.bytes.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_u64(self, v: u64) -> Result<(), Never> {
        self.scalar();
        self.bytes.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_u8(self, v: u8) -> Result<(), Never> {
        self.bump("digest_bytes");
        self.bytes.push(v);
        Ok(())
    }
    fn serialize_bool(self, _: bool) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_char(self, _: char) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_str(self, _: &str) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), Never> {
        for &b in v {
            self.bump("digest_bytes");
            self.bytes.push(b);
        }
        Ok(())
    }
    fn serialize_none(self) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<(), Never> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, v: &T) -> Result<(), Never> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        v: &T,
    ) -> Result<(), Never> {
        self.path.push(variant);
        v.serialize(&mut *self)?;
        self.path.pop();
        Ok(())
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self, Never> {
        Ok(self)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self, Never> {
        Ok(self)
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self, Never> {
        Ok(self)
    }
    fn serialize_tuple_variant(self, _: &'static str, _: u32, v: &'static str, _: usize) -> Result<Self, Never> {
        self.path.push(v);
        Ok(self)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self, Never> {
        Ok(self)
    }
    fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self, Never> {
        if name == "ExtField" {
            if self.ext_depth == 0 {
                self.bump("ext");
            }
            self.ext_depth += 1;
        }
        // Marks the struct boundary so `end` can undo exactly what this pushed.
        self.path.push(if name == "ExtField" { "\u{0}ext" } else { "\u{0}struct" });
        Ok(self)
    }
    fn serialize_struct_variant(self, _: &'static str, _: u32, v: &'static str, _: usize) -> Result<Self, Never> {
        self.path.push(v);
        self.path.push("\u{0}struct");
        Ok(self)
    }
}

impl Census {
    /// Pops the marker `serialize_struct` pushed, leaving an extension element if it was one.
    fn end_struct(&mut self) {
        let marker = self.path.pop();
        if marker == Some("\u{0}ext") {
            self.ext_depth -= 1;
        }
    }
}

macro_rules! compound {
    ($tr:ident, $method:ident) => {
        impl<'a> ser::$tr for &'a mut Census {
            type Ok = ();
            type Error = Never;
            fn $method<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Never> {
                v.serialize(&mut **self)
            }
            fn end(self) -> Result<(), Never> {
                Ok(())
            }
        }
    };
}
compound!(SerializeSeq, serialize_element);
compound!(SerializeTuple, serialize_element);
compound!(SerializeTupleStruct, serialize_field);

impl<'a> ser::SerializeTupleVariant for &'a mut Census {
    type Ok = ();
    type Error = Never;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Never> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), Never> {
        self.path.pop();
        Ok(())
    }
}

impl<'a> ser::SerializeMap for &'a mut Census {
    type Ok = ();
    type Error = Never;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, _: &T) -> Result<(), Never> {
        Ok(())
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), Never> {
        v.serialize(&mut **self)
    }
    fn end(self) -> Result<(), Never> {
        Ok(())
    }
}

impl<'a> ser::SerializeStruct for &'a mut Census {
    type Ok = ();
    type Error = Never;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, v: &T) -> Result<(), Never> {
        self.path.push(key);
        v.serialize(&mut **self)?;
        self.path.pop();
        Ok(())
    }
    fn end(self) -> Result<(), Never> {
        self.end_struct();
        Ok(())
    }
}

impl<'a> ser::SerializeStructVariant for &'a mut Census {
    type Ok = ();
    type Error = Never;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, key: &'static str, v: &T) -> Result<(), Never> {
        self.path.push(key);
        v.serialize(&mut **self)?;
        self.path.pop();
        Ok(())
    }
    fn end(self) -> Result<(), Never> {
        self.end_struct();
        self.path.pop();
        Ok(())
    }
}
