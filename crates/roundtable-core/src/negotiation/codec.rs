use super::{Error, Id};
use bitcoin::hashes::{sha256, Hash};
use minicbor::{data::Type, Decoder, Encoder};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
}

impl Value {
    pub fn array(&self, len: usize) -> Result<&[Value], Error> {
        match self {
            Self::Array(v) if v.len() == len => Ok(v),
            _ => Err(Error::Malformed),
        }
    }
    pub fn list(&self, max: usize) -> Result<&[Value], Error> {
        match self {
            Self::Array(v) if v.len() <= max => Ok(v),
            _ => Err(Error::Bounds),
        }
    }
    pub fn uint(&self, min: u64, max: u64) -> Result<u64, Error> {
        match self {
            Self::Uint(v) if (min..=max).contains(v) => Ok(*v),
            _ => Err(Error::Malformed),
        }
    }
    pub fn bytes(&self, min: usize, max: usize) -> Result<&[u8], Error> {
        match self {
            Self::Bytes(v) if (min..=max).contains(&v.len()) => Ok(v),
            _ => Err(Error::Malformed),
        }
    }
    pub fn fixed<const N: usize>(&self) -> Result<[u8; N], Error> {
        self.bytes(N, N)?.try_into().map_err(|_| Error::Malformed)
    }
    pub fn text(&self, min: usize, max: usize) -> Result<&str, Error> {
        match self {
            Self::Text(v) if (min..=max).contains(&v.len()) => Ok(v),
            _ => Err(Error::Malformed),
        }
    }
}

pub fn a(v: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(v.into_iter().collect())
}
pub fn b(v: impl AsRef<[u8]>) -> Value {
    Value::Bytes(v.as_ref().to_vec())
}
pub fn u(v: impl Into<u64>) -> Value {
    Value::Uint(v.into())
}
pub fn t(v: impl Into<String>) -> Value {
    Value::Text(v.into())
}

pub fn encode(value: &Value) -> Vec<u8> {
    fn write(value: &Value, e: &mut Encoder<Vec<u8>>) {
        match value {
            Value::Uint(n) => {
                e.u64(*n).expect("Vec encoding");
            }
            Value::Bytes(v) => {
                e.bytes(v).expect("Vec encoding");
            }
            Value::Text(v) => {
                e.str(v).expect("Vec encoding");
            }
            Value::Array(v) => {
                e.array(v.len() as u64).expect("Vec encoding");
                for item in v {
                    write(item, e);
                }
            }
        }
    }
    let mut e = Encoder::new(Vec::new());
    write(value, &mut e);
    e.into_writer()
}

pub fn decode(bytes: &[u8], cap: usize) -> Result<Value, Error> {
    if bytes.len() > cap {
        return Err(Error::Bounds);
    }
    fn read(d: &mut Decoder<'_>, depth: usize, count: &mut usize) -> Result<Value, Error> {
        *count += 1;
        if depth > 12 || *count > 4096 {
            return Err(Error::Bounds);
        }
        Ok(match d.datatype().map_err(|_| Error::Malformed)? {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                Value::Uint(d.u64().map_err(|_| Error::Malformed)?)
            }
            Type::Bytes => Value::Bytes(d.bytes().map_err(|_| Error::Malformed)?.to_vec()),
            Type::String => Value::Text(d.str().map_err(|_| Error::Malformed)?.to_owned()),
            Type::Array => {
                let n = d
                    .array()
                    .map_err(|_| Error::Malformed)?
                    .ok_or(Error::Malformed)?;
                if n > (4096 - *count) as u64 {
                    return Err(Error::Bounds);
                }
                let mut values = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    values.push(read(d, depth + 1, count)?);
                }
                Value::Array(values)
            }
            _ => return Err(Error::Malformed),
        })
    }
    let mut d = Decoder::new(bytes);
    let value = read(&mut d, 1, &mut 0)?;
    if d.position() != bytes.len() || encode(&value) != bytes {
        return Err(Error::Malformed);
    }
    Ok(value)
}

pub fn hash(kind: &str, value: &Value) -> Id {
    let tag =
        sha256::Hash::hash(format!("Roundtable/Negotiation/{kind}").as_bytes()).to_byte_array();
    let mut body = Vec::with_capacity(64 + 256);
    body.extend_from_slice(&tag);
    body.extend_from_slice(&tag);
    body.extend_from_slice(&encode(value));
    sha256::Hash::hash(&body).to_byte_array()
}

pub fn set(value: &Value, max: u8, nonempty: bool) -> Result<Vec<u8>, Error> {
    let out = value
        .list(max as usize + 1)?
        .iter()
        .map(|v| v.uint(0, max as u64).map(|n| n as u8))
        .collect::<Result<Vec<_>, _>>()?;
    if (nonempty && out.is_empty()) || out.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::Malformed);
    }
    Ok(out)
}
pub fn ints(values: &[u8]) -> Value {
    a(values.iter().map(|x| u(*x)))
}
