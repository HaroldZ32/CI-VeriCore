//! Compact, versioned little-endian cache. Lengths are byte counts for UTF-8
//! strings and element counts for lists. No native layout or pointer casts.
use crate::{LibCell, LibDb, LibError, LibPin, LibPinDir, LibSeqInfo};
use std::collections::BTreeMap;

pub(crate) const MAGIC: &[u8] = b"VCLIBDB\x01";
type Result<T> = std::result::Result<T, LibError>;

trait Field: Sized {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()>;
    fn decode(src: &mut &[u8]) -> Result<Self>;
}

fn take<'a>(src: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (bytes, tail) = src.split_at_checked(n).ok_or(LibError::InvalidBinary)?;
    *src = tail;
    Ok(bytes)
}

macro_rules! integer {
    ($ty:ty) => {
        impl Field for $ty {
            fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
                bytes.extend_from_slice(&self.to_le_bytes());
                Ok(())
            }
            fn decode(src: &mut &[u8]) -> Result<Self> {
                let raw = take(src, size_of::<Self>())?;
                Ok(Self::from_le_bytes(
                    raw.try_into().map_err(|_| LibError::InvalidBinary)?,
                ))
            }
        }
    };
}
integer!(u32);
integer!(i64);

impl Field for usize {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
        u32::try_from(*self)
            .map_err(|_| LibError::InvalidBinary)?
            .encode(bytes)
    }
    fn decode(src: &mut &[u8]) -> Result<Self> {
        Ok(u32::decode(src)? as usize)
    }
}

impl Field for bool {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
        bytes.push(u8::from(*self));
        Ok(())
    }
    fn decode(src: &mut &[u8]) -> Result<Self> {
        match take(src, 1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(LibError::InvalidBinary),
        }
    }
}

impl Field for String {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
        self.len().encode(bytes)?;
        bytes.extend_from_slice(self.as_bytes());
        Ok(())
    }
    fn decode(src: &mut &[u8]) -> Result<Self> {
        let n = usize::decode(src)?;
        std::str::from_utf8(take(src, n)?)
            .map(str::to_owned)
            .map_err(|_| LibError::InvalidBinary)
    }
}

impl<T: Field> Field for Option<T> {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
        self.is_some().encode(bytes)?;
        if let Some(v) = self {
            v.encode(bytes)?;
        }
        Ok(())
    }
    fn decode(src: &mut &[u8]) -> Result<Self> {
        bool::decode(src)?.then(|| T::decode(src)).transpose()
    }
}

impl<T: Field> Field for Vec<T> {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
        self.len().encode(bytes)?;
        for v in self {
            v.encode(bytes)?;
        }
        Ok(())
    }
    fn decode(src: &mut &[u8]) -> Result<Self> {
        let n = usize::decode(src)?;
        // Never preallocate from an unvalidated count in an external cache.
        let mut values = Vec::new();
        for _ in 0..n {
            values.push(T::decode(src)?);
        }
        Ok(values)
    }
}

impl Field for LibPinDir {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
        bytes.push(match self {
            Self::Input => 0,
            Self::Output => 1,
            Self::Inout => 2,
            Self::Internal => 3,
        });
        Ok(())
    }
    fn decode(src: &mut &[u8]) -> Result<Self> {
        match take(src, 1)?[0] {
            0 => Ok(Self::Input),
            1 => Ok(Self::Output),
            2 => Ok(Self::Inout),
            3 => Ok(Self::Internal),
            _ => Err(LibError::InvalidBinary),
        }
    }
}

impl Field for BTreeMap<String, LibCell> {
    fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
        self.len().encode(bytes)?;
        for (key, cell) in self {
            key.encode(bytes)?;
            cell.encode(bytes)?;
        }
        Ok(())
    }
    fn decode(src: &mut &[u8]) -> Result<Self> {
        let mut cells = Self::new();
        for _ in 0..usize::decode(src)? {
            let key = String::decode(src)?;
            if cells.insert(key, LibCell::decode(src)?).is_some() {
                return Err(LibError::InvalidBinary);
            }
        }
        Ok(cells)
    }
}

// Exhaustive struct construction makes schema additions a compile-time check.
// Changing field order requires a new format version.
macro_rules! record {
    ($ty:ty, $($field:ident),+) => {
        impl Field for $ty {
            fn encode(&self, bytes: &mut Vec<u8>) -> Result<()> {
                $(self.$field.encode(bytes)?;)+
                Ok(())
            }
            fn decode(src: &mut &[u8]) -> Result<Self> {
                Ok(Self { $($field:Field::decode(src)?,)+ })
            }
        }
    };
}

record!(
    LibPin,
    name,
    direction,
    width,
    msb,
    lsb,
    is_clock,
    is_clock_gate_clock,
    is_clock_gate_enable,
    is_clock_gate_out,
    is_three_state,
    function,
    const_tie
);
record!(
    LibSeqInfo, is_latch, clocked_on, next_state, clear, preset, enable, data_in
);
record!(
    LibCell,
    name,
    library_name,
    is_macro,
    is_memory,
    is_pad,
    is_clock_gate,
    is_sequential_ff,
    is_latch,
    dont_use,
    dont_touch,
    seq,
    pins
);
record!(
    LibDb,
    schema_version,
    source_files,
    libraries,
    cells,
    skipped_compressed_files
);

pub(crate) fn encode(db: &LibDb) -> Result<Vec<u8>> {
    let mut bytes = MAGIC.to_vec();
    db.encode(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn decode(mut payload: &[u8]) -> Result<LibDb> {
    let db = LibDb::decode(&mut payload)?;
    if !payload.is_empty() {
        return Err(LibError::InvalidBinary);
    }
    Ok(db)
}
