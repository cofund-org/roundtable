//! The byte format between this worker and the helper. `js/helper.js` reads and
//! writes the same layout: little-endian integers, strings and byte strings as
//! a `u32` length then the bytes.

/// A file or directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// An ordinary file.
    File,
    /// A directory.
    Directory,
}

/// What a stat reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stat {
    /// File or directory.
    pub kind: Kind,
    /// Size in bytes; zero for a directory.
    pub size: u64,
    /// Last modification, in milliseconds since 1970, as the browser keeps it;
    /// zero for a directory.
    pub modified_ms: u64,
    /// The entry's identity while this page runs: it survives a rename and is
    /// never reused for another entry.
    pub id: u64,
}

/// Why a call failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Nothing at the path.
    NotFound,
    /// Something is already at the path.
    Exists,
    /// A path component is a file.
    NotDirectory,
    /// A directory where a file was needed.
    IsDirectory,
    /// The directory still has entries.
    NotEmpty,
    /// Held elsewhere: a lock, a file another tab has open, or a directory
    /// with open files that a rename would move.
    Busy,
    /// The browser's storage quota refused the write.
    NoSpace,
    /// A malformed request or unknown handle.
    Invalid,
    /// Any other failure.
    Io,
    /// Not running in a browser worker with the bridge installed.
    Unsupported,
}

/// How [`crate::browser_files::open`] opens a file.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct OpenOptions {
    /// Create the file if it is missing.
    pub create: bool,
    /// Create the file, failing if it exists.
    pub create_new: bool,
    /// Cut the file to zero length on open.
    pub truncate: bool,
}

pub(crate) const STATUS_UNSUPPORTED: u8 = 10;

pub(crate) enum Request<'a> {
    Stat {
        path: &'a str,
    },
    Open {
        path: &'a str,
        options: OpenOptions,
    },
    Close {
        handle: u32,
    },
    Read {
        handle: u32,
        offset: u64,
        length: u32,
    },
    Write {
        handle: u32,
        offset: u64,
        bytes: &'a [u8],
    },
    Fstat {
        handle: u32,
    },
    Truncate {
        handle: u32,
        length: u64,
    },
    Flush {
        handle: u32,
    },
    Mkdir {
        path: &'a str,
    },
    Remove {
        path: &'a str,
    },
    Rename {
        from: &'a str,
        to: &'a str,
        no_replace: bool,
    },
    List {
        path: &'a str,
    },
    Lock {
        path: &'a str,
    },
    Unlock {
        lock: u32,
    },
    Available,
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&bytes[..length as usize]);
}

impl Request<'_> {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Stat { path } => {
                out.push(1);
                put_bytes(&mut out, path.as_bytes());
            }
            Self::Open { path, options } => {
                out.push(2);
                put_bytes(&mut out, path.as_bytes());
                out.push(
                    u8::from(options.create)
                        | (u8::from(options.create_new) << 1)
                        | (u8::from(options.truncate) << 2),
                );
            }
            Self::Close { handle } => {
                out.push(3);
                out.extend_from_slice(&handle.to_le_bytes());
            }
            Self::Read {
                handle,
                offset,
                length,
            } => {
                out.push(4);
                out.extend_from_slice(&handle.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&length.to_le_bytes());
            }
            Self::Write {
                handle,
                offset,
                bytes,
            } => {
                out.push(5);
                out.extend_from_slice(&handle.to_le_bytes());
                out.extend_from_slice(&offset.to_le_bytes());
                put_bytes(&mut out, bytes);
            }
            Self::Fstat { handle } => {
                out.push(6);
                out.extend_from_slice(&handle.to_le_bytes());
            }
            Self::Truncate { handle, length } => {
                out.push(7);
                out.extend_from_slice(&handle.to_le_bytes());
                out.extend_from_slice(&length.to_le_bytes());
            }
            Self::Flush { handle } => {
                out.push(8);
                out.extend_from_slice(&handle.to_le_bytes());
            }
            Self::Mkdir { path } => {
                out.push(9);
                put_bytes(&mut out, path.as_bytes());
            }
            Self::Remove { path } => {
                out.push(10);
                put_bytes(&mut out, path.as_bytes());
            }
            Self::Rename {
                from,
                to,
                no_replace,
            } => {
                out.push(11);
                put_bytes(&mut out, from.as_bytes());
                put_bytes(&mut out, to.as_bytes());
                out.push(u8::from(*no_replace));
            }
            Self::List { path } => {
                out.push(12);
                put_bytes(&mut out, path.as_bytes());
            }
            Self::Lock { path } => {
                out.push(13);
                put_bytes(&mut out, path.as_bytes());
            }
            Self::Unlock { lock } => {
                out.push(14);
                out.extend_from_slice(&lock.to_le_bytes());
            }
            Self::Available => out.push(15),
        }
        out
    }
}

pub(crate) struct Response(Vec<u8>);

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Io);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Error::Io)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Io)?,
        ))
    }
    fn kind(&mut self) -> Result<Kind, Error> {
        match self.u8()? {
            1 => Ok(Kind::File),
            2 => Ok(Kind::Directory),
            _ => Err(Error::Io),
        }
    }
}

impl Response {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Some((&status, payload)) = bytes.split_first() else {
            return Err(Error::Io);
        };
        match status {
            0 => Ok(Self(payload.to_vec())),
            1 => Err(Error::NotFound),
            2 => Err(Error::Exists),
            3 => Err(Error::NotDirectory),
            4 => Err(Error::IsDirectory),
            5 => Err(Error::NotEmpty),
            6 => Err(Error::Busy),
            7 => Err(Error::NoSpace),
            8 => Err(Error::Invalid),
            STATUS_UNSUPPORTED => Err(Error::Unsupported),
            _ => Err(Error::Io),
        }
    }
    pub(crate) fn unit(self) -> Result<(), Error> {
        Ok(())
    }
    pub(crate) fn handle(self) -> Result<u32, Error> {
        Reader(&self.0).u32()
    }
    pub(crate) fn count(self) -> Result<usize, Error> {
        usize::try_from(Reader(&self.0).u32()?).map_err(|_| Error::Io)
    }
    pub(crate) fn count64(self) -> Result<u64, Error> {
        Reader(&self.0).u64()
    }
    pub(crate) fn bytes(self) -> Vec<u8> {
        self.0
    }
    pub(crate) fn stat(self) -> Result<Stat, Error> {
        let mut reader = Reader(&self.0);
        Ok(Stat {
            kind: reader.kind()?,
            size: reader.u64()?,
            modified_ms: reader.u64()?,
            id: reader.u64()?,
        })
    }
    pub(crate) fn entries(self) -> Result<Vec<(String, Kind)>, Error> {
        let mut reader = Reader(&self.0);
        let count = reader.u32()?;
        let mut out = Vec::new();
        for _ in 0..count {
            let kind = reader.kind()?;
            let length = reader.u32()? as usize;
            let name = std::str::from_utf8(reader.take(length)?).map_err(|_| Error::Io)?;
            out.push((name.to_owned(), kind));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natively_every_call_reports_unsupported() {
        assert_eq!(crate::browser_files::stat("/x"), Err(Error::Unsupported));
        assert_eq!(crate::browser_files::available(), Err(Error::Unsupported));
    }

    #[test]
    fn responses_decode_as_the_helper_encodes_them() {
        let mut stat = vec![0, 1];
        stat.extend_from_slice(&7u64.to_le_bytes());
        stat.extend_from_slice(&1_700_000_000_000u64.to_le_bytes());
        stat.extend_from_slice(&3u64.to_le_bytes());
        assert_eq!(
            Response::decode(&stat).unwrap().stat().unwrap(),
            Stat {
                kind: Kind::File,
                size: 7,
                modified_ms: 1_700_000_000_000,
                id: 3
            }
        );
        let mut list = vec![0];
        list.extend_from_slice(&1u32.to_le_bytes());
        list.push(2);
        list.extend_from_slice(&3u32.to_le_bytes());
        list.extend_from_slice(b"abc");
        assert_eq!(
            Response::decode(&list).unwrap().entries().unwrap(),
            vec![("abc".to_owned(), Kind::Directory)]
        );
        assert!(matches!(Response::decode(&[6]), Err(Error::Busy)));
    }
}
