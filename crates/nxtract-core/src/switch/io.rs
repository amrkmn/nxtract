use std::io::{self, Read, Seek, SeekFrom};

pub use crate::nup::checked_name;

/// Bounded `Read + Seek` view over `[base, base + len)` of an underlying reader.
///
/// All reads and seeks are clamped to `[0, len]` using checked 64-bit arithmetic
/// so the underlying stream is never accessed outside `[base, base + len)`.
#[derive(Debug)]
pub struct SubReader<R> {
    inner: R,
    base: u64,
    len: u64,
    pos: u64,
}

impl<R: Read + Seek> SubReader<R> {
    /// Create a new bounded sub-reader starting at `base` with length `len`.
    pub fn new(mut inner: R, base: u64, len: u64) -> io::Result<Self> {
        if base.checked_add(len).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sub-reader range overflow: base=0x{base:X}, len=0x{len:X}"),
            ));
        }
        inner.seek(SeekFrom::Start(base))?;
        Ok(Self {
            inner,
            base,
            len,
            pos: 0,
        })
    }

    /// Create a nested sub-reader flattened directly against the underlying reader.
    pub fn into_sub_slice(self, rel_offset: u64, len: u64) -> io::Result<Self> {
        let end = rel_offset.checked_add(len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sub-slice range overflow: offset=0x{rel_offset:X}, len=0x{len:X}"),
            )
        })?;
        if end > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "sub-slice out of bounds: offset=0x{rel_offset:X}, len=0x{len:X}, parent_len=0x{:X}",
                    self.len
                ),
            ));
        }
        let new_base = self.base.checked_add(rel_offset).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "sub-slice base overflow")
        })?;
        Self::new(self.inner, new_base, len)
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn position(&self) -> u64 {
        self.pos
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    pub fn inner_ref(&self) -> &R {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

impl<R: Read + Seek> Read for SubReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.len.saturating_sub(self.pos);
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max_read = (buf.len() as u64).min(remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SubReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative position in SubReader",
            ));
        }
        let clamped = u64::try_from(target).unwrap_or(self.len).min(self.len);
        let abs = self.base.checked_add(clamped).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "SubReader seek overflow")
        })?;
        self.inner.seek(SeekFrom::Start(abs))?;
        self.pos = clamped;
        Ok(self.pos)
    }
}

/// Return the total byte length of a seekable stream, preserving its current position.
pub fn stream_len<R: Seek>(r: &mut R) -> io::Result<u64> {
    let cur = r.stream_position()?;
    let end = r.seek(SeekFrom::End(0))?;
    r.seek(SeekFrom::Start(cur))?;
    Ok(end)
}

pub fn read_u8<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)?;
    Ok(buf[0])
}

pub fn read_u16_le<R: Read>(r: &mut R) -> io::Result<u16> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

pub fn read_u32_le<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

pub fn read_u64_le<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

pub fn read_exact_at<R: Read + Seek>(r: &mut R, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    r.seek(SeekFrom::Start(offset))?;
    r.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn test_sub_reader_clamps_reads_and_seeks() {
        let data: Vec<u8> = (0u8..32).collect();
        let mut sub = SubReader::new(Cursor::new(data), 10, 8).unwrap();
        assert_eq!(sub.base(), 10);
        assert_eq!(sub.len(), 8);
        assert!(!sub.is_empty());

        let mut buf = [0u8; 16];
        let n = sub.read(&mut buf).unwrap();
        assert_eq!(n, 8);
        assert_eq!(&buf[..8], &[10, 11, 12, 13, 14, 15, 16, 17]);
        assert_eq!(sub.read(&mut buf).unwrap(), 0);

        // Seek past end clamps to len
        assert_eq!(sub.seek(SeekFrom::Start(999)).unwrap(), 8);
        assert_eq!(sub.read(&mut buf).unwrap(), 0);

        // Seek relative to end
        assert_eq!(sub.seek(SeekFrom::End(-3)).unwrap(), 5);
        let mut tail = [0u8; 4];
        let n = sub.read(&mut tail).unwrap();
        assert_eq!(n, 3);
        assert_eq!(&tail[..3], &[15, 16, 17]);

        // Negative seek fails
        assert!(sub.seek(SeekFrom::Current(-100)).is_err());
        assert!(sub.seek(SeekFrom::End(-9)).is_err());
    }

    #[test]
    fn test_sub_reader_overflow_and_nested_slice() {
        let data = vec![0u8; 64];
        assert!(SubReader::new(Cursor::new(data.clone()), u64::MAX - 4, 10).is_err());

        let sub = SubReader::new(Cursor::new(data), 16, 32).unwrap();
        let nested = sub.into_sub_slice(8, 12).unwrap();
        assert_eq!(nested.base(), 24);
        assert_eq!(nested.len(), 12);

        let sub2 = SubReader::new(Cursor::new(vec![0u8; 64]), 16, 32).unwrap();
        assert!(sub2.into_sub_slice(24, 16).is_err());
    }

    #[test]
    fn test_le_helpers_and_read_exact_at() {
        let mut raw = Vec::new();
        raw.push(0x42);
        raw.extend_from_slice(&0x1234u16.to_le_bytes());
        raw.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        raw.extend_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());

        let mut cur = Cursor::new(raw);
        assert_eq!(stream_len(&mut cur).unwrap(), 15);
        assert_eq!(read_u8(&mut cur).unwrap(), 0x42);
        assert_eq!(read_u16_le(&mut cur).unwrap(), 0x1234);
        assert_eq!(read_u32_le(&mut cur).unwrap(), 0xDEAD_BEEF);
        assert_eq!(read_u64_le(&mut cur).unwrap(), 0x0123_4567_89AB_CDEF);

        let mut at = [0u8; 4];
        read_exact_at(&mut cur, 3, &mut at).unwrap();
        assert_eq!(u32::from_le_bytes(at), 0xDEAD_BEEF);
    }
}
