//! Counts what a proof component is made of, by serialising it into a counter.
//!
//! Plonky3 serialises a KoalaBear element as four raw bytes and a Keccak-256
//! digest as four `u64` words; everything else in a proof is framing (vector
//! lengths and option tags) that a verifier with a fixed configuration does not
//! need. So a component's flat size, the bytes an on-chain verifier would read,
//! is its `u8` count plus eight bytes per `u64`.

use serde::ser::{self, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Count {
    /// Field-element bytes (4 per KoalaBear element).
    pub element_bytes: usize,
    /// 64-bit words; four make a Keccak-256 digest.
    pub words: usize,
    /// Vector lengths and option tags: framing a fixed layout does not carry.
    pub framing: usize,
}

impl Count {
    pub fn of<T: Serialize + ?Sized>(value: &T) -> Self {
        let mut c = Counter(Count::default());
        value.serialize(&mut c).expect("counting cannot fail");
        c.0
    }

    pub fn elements(&self) -> usize {
        self.element_bytes / 4
    }

    pub fn digests(&self) -> usize {
        self.words / 4
    }

    /// Bytes in a fixed layout: 4 per element, 32 per digest.
    pub fn flat_bytes(&self) -> usize {
        self.element_bytes + 8 * self.words
    }
}

impl core::ops::Add for Count {
    type Output = Self;
    fn add(self, o: Self) -> Self {
        Self {
            element_bytes: self.element_bytes + o.element_bytes,
            words: self.words + o.words,
            framing: self.framing + o.framing,
        }
    }
}

struct Counter(Count);

#[derive(Debug)]
struct Unsupported(String);

impl core::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unsupported {}

impl ser::Error for Unsupported {
    fn custom<T: core::fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

type R = Result<(), Unsupported>;

fn unsupported(what: &str) -> R {
    Err(Unsupported(format!("a proof should not contain {what}")))
}

impl ser::Serializer for &mut Counter {
    type Ok = ();
    type Error = Unsupported;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn is_human_readable(&self) -> bool {
        false
    }
    fn serialize_u8(self, _: u8) -> R {
        self.0.element_bytes += 1;
        Ok(())
    }
    fn serialize_u64(self, _: u64) -> R {
        self.0.words += 1;
        Ok(())
    }
    fn serialize_bool(self, _: bool) -> R {
        self.0.framing += 1;
        Ok(())
    }
    fn serialize_none(self) -> R {
        self.0.framing += 1;
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> R {
        self.0.framing += 1;
        v.serialize(self)
    }
    fn serialize_unit(self) -> R {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> R {
        Ok(())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, v: &T) -> R {
        v.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self, Unsupported> {
        self.0.framing += 1;
        Ok(self)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self, Unsupported> {
        Ok(self)
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self, Unsupported> {
        Ok(self)
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self, Unsupported> {
        Ok(self)
    }

    fn serialize_i8(self, _: i8) -> R {
        unsupported("i8")
    }
    fn serialize_i16(self, _: i16) -> R {
        unsupported("i16")
    }
    fn serialize_i32(self, _: i32) -> R {
        unsupported("i32")
    }
    fn serialize_i64(self, _: i64) -> R {
        unsupported("i64")
    }
    fn serialize_u16(self, _: u16) -> R {
        unsupported("u16")
    }
    fn serialize_u32(self, _: u32) -> R {
        unsupported("u32")
    }
    fn serialize_f32(self, _: f32) -> R {
        unsupported("f32")
    }
    fn serialize_f64(self, _: f64) -> R {
        unsupported("f64")
    }
    fn serialize_char(self, _: char) -> R {
        unsupported("char")
    }
    fn serialize_str(self, _: &str) -> R {
        unsupported("str")
    }
    fn serialize_bytes(self, _: &[u8]) -> R {
        unsupported("bytes")
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> R {
        unsupported("an enum")
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> R {
        unsupported("an enum")
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Unsupported> {
        Err(Unsupported("a proof should not contain an enum".into()))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self, Unsupported> {
        Err(Unsupported("a proof should not contain a map".into()))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self, Unsupported> {
        Err(Unsupported("a proof should not contain an enum".into()))
    }
}

macro_rules! compound {
    ($trait:ident, $method:ident $(, $key:ident)?) => {
        impl ser::$trait for &mut Counter {
            type Ok = ();
            type Error = Unsupported;
            fn $method<T: Serialize + ?Sized>(&mut self, $($key: &'static str,)? v: &T) -> R {
                $(let _ = $key;)?
                v.serialize(&mut **self)
            }
            fn end(self) -> R {
                Ok(())
            }
        }
    };
}

compound!(SerializeSeq, serialize_element);
compound!(SerializeTuple, serialize_element);
compound!(SerializeTupleStruct, serialize_field);
compound!(SerializeTupleVariant, serialize_field);
compound!(SerializeStruct, serialize_field, key);
compound!(SerializeStructVariant, serialize_field, key);

impl ser::SerializeMap for &mut Counter {
    type Ok = ();
    type Error = Unsupported;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, k: &T) -> R {
        k.serialize(&mut **self)
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> R {
        v.serialize(&mut **self)
    }
    fn end(self) -> R {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_elements_digests_and_framing() {
        // Two "elements" of 4 bytes, one digest of four words, two vector lengths.
        let value = (vec![[1u8, 2, 3, 4], [5, 6, 7, 8]], vec![[9u64, 10, 11, 12]]);
        let c = Count::of(&value);
        assert_eq!((c.elements(), c.digests(), c.framing), (2, 1, 2));
        assert_eq!(c.flat_bytes(), 8 + 32);
    }
}
