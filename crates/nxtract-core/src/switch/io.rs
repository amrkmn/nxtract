use std::io::{self, Read, Seek, SeekFrom};

pub use crate::nup::checked_name;

fn inv(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

#[derive(Debug)]
pub struct SubReader<R> {
    inner: R,
    base: u64,
    len: u64,
    pos: u64,
}

impl<R: Read + Seek> SubReader<R> {
    pub fn new(mut inner: R, base: u64, len: u64) -> io::Result<Self> {
        base.checked_add(len)
            .ok_or_else(|| inv("sub-reader range overflow"))?;
        inner.seek(SeekFrom::Start(base))?;
        Ok(Self {
            inner,
            base,
            len,
            pos: 0,
        })
    }

    pub fn into_sub_slice(self, rel: u64, len: u64) -> io::Result<Self> {
        rel.checked_add(len)
            .filter(|&e| e <= self.len)
            .ok_or_else(|| inv("sub-slice OOB"))?;
        let base = self
            .base
            .checked_add(rel)
            .ok_or_else(|| inv("sub-slice overflow"))?;
        Self::new(self.inner, base, len)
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
        let take = (buf.len() as u64).min(self.len.saturating_sub(self.pos)) as usize;
        if take == 0 {
            return Ok(0);
        }
        let n = self.inner.read(&mut buf[..take])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SubReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target = match style {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(inv("negative SubReader seek"));
        }
        let clamped = u64::try_from(target).unwrap_or(self.len).min(self.len);
        let abs = self
            .base
            .checked_add(clamped)
            .ok_or_else(|| inv("SubReader seek overflow"))?;
        self.inner.seek(SeekFrom::Start(abs))?;
        self.pos = clamped;
        Ok(self.pos)
    }
}

pub fn stream_len<R: Seek>(reader: &mut R) -> io::Result<u64> {
    let cur = reader.stream_position()?;
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(cur))?;
    Ok(end)
}

macro_rules! read_le {
    ($fn:ident, $ty:ty, $n:expr) => {
        pub fn $fn<R: Read>(reader: &mut R) -> io::Result<$ty> {
            let mut buf = [0u8; $n];
            reader.read_exact(&mut buf)?;
            Ok(<$ty>::from_le_bytes(buf))
        }
    };
}
read_le!(read_u8, u8, 1);
read_le!(read_u16_le, u16, 2);
read_le!(read_u32_le, u32, 4);
read_le!(read_u64_le, u64, 8);

pub fn read_exact_at<R: Read + Seek>(r: &mut R, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    r.seek(SeekFrom::Start(offset))?;
    r.read_exact(buf)
}

#[inline]
pub fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
#[inline]
pub fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
#[inline]
pub fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
#[inline]
pub fn u16_at(b: &[u8], off: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(arr_at::<2>(b, off)?))
}
#[inline]
pub fn u32_at(b: &[u8], off: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(arr_at::<4>(b, off)?))
}
#[inline]
pub fn u64_at(b: &[u8], off: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(arr_at::<8>(b, off)?))
}
#[inline]
pub fn arr_at<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N], String> {
    b.get(off..off + N)
        .ok_or_else(|| format!("Unexpected EOF at {off}"))
        .map(|s| s.try_into().unwrap())
}

pub fn cstr(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned()
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

pub fn all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}
#[inline]
pub fn chk(ok: bool, msg: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(msg.into()) }
}

pub trait StrErr<T> {
    fn ctx(self, ctx: &str) -> Result<T, String>;
}
impl<T, E: std::fmt::Display> StrErr<T> for Result<T, E> {
    fn ctx(self, ctx: &str) -> Result<T, String> {
        self.map_err(|e| format!("{ctx}: {e}"))
    }
}
impl<T> StrErr<T> for Option<T> {
    fn ctx(self, ctx: &str) -> Result<T, String> {
        self.ok_or_else(|| ctx.into())
    }
}

pub trait BoolErr {
    fn or_err(self, msg: &str) -> Result<(), String>;
}
impl BoolErr for bool {
    fn or_err(self, msg: &str) -> Result<(), String> {
        chk(self, msg)
    }
}

pub struct Bin<'a>(pub &'a [u8]);
impl<'a> Bin<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
    pub fn take(&mut self, count: usize) -> Result<&'a [u8], String> {
        (self.0.len() >= count).or_err("Unexpected EOF")?;
        let (head, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(head)
    }
    pub fn arr<const N: usize>(&mut self) -> Result<[u8; N], String> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Result<u8, String> {
        Ok(self.arr::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    pub fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    pub fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    pub fn u32s<const N: usize>(&mut self) -> Result<[u32; N], String> {
        let mut out = [0u32; N];
        for slot in &mut out {
            *slot = self.u32()?;
        }
        Ok(out)
    }
    pub fn u64s<const N: usize>(&mut self) -> Result<[u64; N], String> {
        let mut out = [0u64; N];
        for slot in &mut out {
            *slot = self.u64()?;
        }
        Ok(out)
    }
    pub fn magic(&mut self, expected: &[u8], msg: &str) -> Result<(), String> {
        (self.take(expected.len())? == expected).or_err(msg)
    }
    pub fn zero(&mut self, count: usize, msg: &str) -> Result<(), String> {
        all_zero(self.take(count)?).or_err(msg)
    }
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let (mut val, mut unit_idx) = (bytes as f64, 0);
    while val >= 1024.0 && unit_idx + 1 < UNITS.len() {
        val /= 1024.0;
        unit_idx += 1;
    }
    match unit_idx {
        0 => format!("{bytes} B"),
        _ if val >= 100.0 => format!("{val:.0} {}", UNITS[unit_idx]),
        _ if val >= 10.0 => format!("{val:.1} {}", UNITS[unit_idx]),
        _ => format!("{val:.2} {}", UNITS[unit_idx]),
    }
}

pub struct PartitionLog {
    pub name: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub done_files: usize,
    pub done_bytes: u64,
    pub next_milestone: usize,
    pub verbose_files: bool,
}

impl PartitionLog {
    pub fn new(name: impl Into<String>, total_files: usize, total_bytes: u64) -> Self {
        Self {
            name: name.into(),
            total_files,
            total_bytes,
            done_files: 0,
            done_bytes: 0,
            next_milestone: 10,
            verbose_files: total_files <= 32,
        }
    }

    pub fn record(
        &mut self,
        rel: &str,
        size: u64,
        verbose: bool,
        suffix: &str,
        log: &mut impl FnMut(String),
    ) {
        self.done_files += 1;
        self.done_bytes = self.done_bytes.saturating_add(size);
        if verbose || self.verbose_files {
            let size_text = if size == 0 {
                "empty, 0 B".into()
            } else {
                format_size(size)
            };
            log(format!("    {rel} ({size_text}{suffix})"));
        } else if let Some(pct) = (self.done_files * 100).checked_div(self.total_files)
            && pct >= self.next_milestone
            && self.next_milestone < 100
        {
            let (done_str, total_str) =
                (format_size(self.done_bytes), format_size(self.total_bytes));
            log(format!(
                "  [{}] {pct}% · {} / {} files ({done_str} / {total_str})",
                self.name, self.done_files, self.total_files
            ));
            self.next_milestone = ((pct / 10) + 1) * 10;
        }
    }

    pub fn finish(&self, suf: &str, log: &mut impl FnMut(String)) {
        if !self.verbose_files && self.total_files > 0 {
            log(format!(
                "  [{}] done · {} files ({}{suf})",
                self.name,
                self.done_files,
                format_size(self.done_bytes)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_sub_reader_and_helpers() {
        let data: Vec<u8> = (0u8..32).collect();
        let mut sub = SubReader::new(Cursor::new(data.clone()), 10, 8).unwrap();
        assert_eq!((sub.base(), sub.len(), sub.is_empty()), (10, 8, false));
        let mut buf = [0u8; 16];
        assert_eq!(
            (sub.read(&mut buf).unwrap(), &buf[..8]),
            (8, &[10, 11, 12, 13, 14, 15, 16, 17][..])
        );
        assert_eq!(
            (
                sub.seek(SeekFrom::Start(999)).unwrap(),
                sub.seek(SeekFrom::End(-3)).unwrap()
            ),
            (8, 5)
        );
        assert_eq!(sub.read(&mut buf[..4]).unwrap(), 3);
        assert!(sub.seek(SeekFrom::Current(-100)).is_err());
        assert!(SubReader::new(Cursor::new(data), u64::MAX - 4, 10).is_err());
        let nested = SubReader::new(Cursor::new(vec![0; 64]), 16, 32)
            .unwrap()
            .into_sub_slice(8, 12)
            .unwrap();
        assert_eq!((nested.base(), nested.len()), (24, 12));
        assert!(
            SubReader::new(Cursor::new(vec![0; 64]), 16, 32)
                .unwrap()
                .into_sub_slice(24, 16)
                .is_err()
        );

        let mut raw = vec![0x42];
        raw.extend_from_slice(&0x1234u16.to_le_bytes());
        raw.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        raw.extend_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
        let mut c = Cursor::new(raw);
        assert_eq!(stream_len(&mut c).unwrap(), 15);
        assert_eq!(
            (
                read_u8(&mut c).unwrap(),
                read_u16_le(&mut c).unwrap(),
                read_u32_le(&mut c).unwrap(),
                read_u64_le(&mut c).unwrap()
            ),
            (0x42, 0x1234, 0xDEAD_BEEF, 0x0123_4567_89AB_CDEF)
        );
        let mut at = [0u8; 4];
        read_exact_at(&mut c, 3, &mut at).unwrap();
        assert_eq!(u32::from_le_bytes(at), 0xDEAD_BEEF);
    }
}
