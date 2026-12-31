//! Length-prefixed binary framing (`stdio-framed-jsonrpc-v1`) over stdio.

pub mod contract;

use crate::rpc::contract::MAX_WIRE_FRAME_BYTES;
use std::io::{self, Read, Write};

/// Reads one 4-byte big-endian length-prefixed JSON frame bounded by `max_bytes`.
///
/// # Errors
/// Rejects empty frames, frames exceeding `max_bytes`, or underlying I/O errors.
pub fn read_frame_with_limit<R: Read>(reader: &mut R, max_bytes: usize) -> io::Result<Vec<u8>> {
    let limit = max_bytes.min(MAX_WIRE_FRAME_BYTES);
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} out of bounds (limit {limit})"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Writes one 4-byte big-endian length-prefixed JSON frame bounded by `max_bytes` and flushes.
///
/// # Errors
/// Rejects empty frames, frames exceeding `max_bytes`, or underlying I/O errors.
pub fn write_frame_with_limit<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> io::Result<()> {
    let limit = max_bytes.min(MAX_WIRE_FRAME_BYTES);
    if payload.is_empty() || payload.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "outbound frame length {} out of bounds (limit {limit})",
                payload.len()
            ),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Reads one 4-byte big-endian length-prefixed JSON frame bounded by [`MAX_WIRE_FRAME_BYTES`].
///
/// # Errors
/// Rejects empty frames, frames exceeding [`MAX_WIRE_FRAME_BYTES`], or underlying I/O errors.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    read_frame_with_limit(reader, MAX_WIRE_FRAME_BYTES)
}

/// Writes one 4-byte big-endian length-prefixed JSON frame bounded by [`MAX_WIRE_FRAME_BYTES`].
///
/// # Errors
/// Rejects empty frames, frames exceeding [`MAX_WIRE_FRAME_BYTES`], or underlying I/O errors.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    write_frame_with_limit(writer, payload, MAX_WIRE_FRAME_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::contract::{MAX_HOST_INPUT_BYTES, MAX_SEALED_STATE_FRAME_BYTES};
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_and_bounds_check() {
        let mut wire = Vec::new();
        write_frame(&mut wire, br#"{"ok":true}"#).unwrap();
        assert_eq!(&wire[..4], &11u32.to_be_bytes());
        let decoded = read_frame(&mut Cursor::new(wire)).unwrap();
        assert_eq!(decoded, br#"{"ok":true}"#);

        assert!(write_frame(&mut Vec::new(), b"").is_err());
        let zero_len = 0u32.to_be_bytes();
        assert!(read_frame(&mut Cursor::new(zero_len)).is_err());
        let huge_len = (u32::try_from(MAX_WIRE_FRAME_BYTES).unwrap() + 1).to_be_bytes();
        assert!(read_frame(&mut Cursor::new(huge_len)).is_err());

        let over_input = (u32::try_from(MAX_HOST_INPUT_BYTES).unwrap() + 1).to_be_bytes();
        assert!(read_frame_with_limit(&mut Cursor::new(over_input), MAX_HOST_INPUT_BYTES).is_err());
        let over_sealed = (u32::try_from(MAX_SEALED_STATE_FRAME_BYTES).unwrap() + 1).to_be_bytes();
        assert!(
            read_frame_with_limit(&mut Cursor::new(over_sealed), MAX_SEALED_STATE_FRAME_BYTES)
                .is_err()
        );
    }
}
