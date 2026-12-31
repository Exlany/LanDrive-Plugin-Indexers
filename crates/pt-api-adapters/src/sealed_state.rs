//! Host-managed encrypted `sealed_state` RPC client and memory-only test backend.
//!
//! Credentials are never persisted to local disk or accepted via CLI arguments.
//! In production `managed-native-process` mode, [`StdioSealedState`] issues bounded
//! `sealed_state_request` frames (`<= 48 KiB`) over stdio so the `LanDrive` host serves
//! decrypted credential slots directly into zeroizing memory buffers.

use crate::rpc::contract::MAX_SEALED_STATE_FRAME_BYTES;
use crate::rpc::{read_frame_with_limit, write_frame_with_limit};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use zeroize::{Zeroize, Zeroizing};

/// Decrypted value returned from a `sealed_state` slot, zeroized automatically on drop.
#[derive(Clone)]
pub struct SealedValue {
    pub bytes: Zeroizing<Vec<u8>>,
    pub revision: u64,
}

impl fmt::Debug for SealedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedValue")
            .field("bytes_len", &self.bytes.len())
            .field("revision", &self.revision)
            .finish()
    }
}

/// Errors produced by `sealed_state` operations.
#[derive(Debug, thiserror::Error)]
pub enum SealedStateError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("sealed_state host error: {0}")]
    HostError(String),
    #[error("revision conflict")]
    RevisionConflict,
}

/// Narrow storage boundary for reading/writing host-managed encrypted slots.
pub trait SealedStateBackend {
    /// Reads one slot by key.
    ///
    /// # Errors
    /// Propagates framing, JSON, or host-reported `sealed_state` errors.
    fn get(&mut self, key: &str) -> Result<Option<SealedValue>, SealedStateError>;

    /// Atomically writes one slot with optional optimistic CAS revision.
    ///
    /// # Errors
    /// Returns [`SealedStateError::RevisionConflict`] on CAS mismatch or propagates I/O errors.
    fn put(
        &mut self,
        key: &str,
        value: &[u8],
        expected_revision: Option<u64>,
    ) -> Result<u64, SealedStateError>;

    /// Deletes one slot by key, returning `true` if it previously existed.
    ///
    /// # Errors
    /// Propagates framing, JSON, or host-reported errors.
    fn delete(&mut self, key: &str) -> Result<bool, SealedStateError>;
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum SealedStateWireRequest<'a> {
    Get {
        key: &'a str,
    },
    Put {
        key: &'a str,
        value_base64: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    Delete {
        key: &'a str,
    },
}

#[derive(Serialize)]
struct SealedStateRequestFrame<'a> {
    frame_type: &'static str,
    call_id: u32,
    request: SealedStateWireRequest<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedStateResponseFrame {
    frame_type: String,
    call_id: u32,
    outcome: SealedStateWireOutcome,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum SealedStateWireOutcome {
    Ok { result: SealedStateWireResult },
    Error { code: String },
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum SealedStateWireResult {
    Get {
        found: bool,
        #[serde(default)]
        value_base64: Option<String>,
        #[serde(default)]
        revision: Option<u64>,
    },
    Put {
        revision: u64,
    },
    Delete {
        deleted: bool,
    },
}

impl Drop for SealedStateWireResult {
    fn drop(&mut self) {
        if let Self::Get {
            value_base64: Some(b64),
            ..
        } = self
        {
            b64.zeroize();
        }
    }
}

/// Live `stdio-framed-jsonrpc-v1` `sealed_state` client talking to the `LanDrive` host.
pub struct StdioSealedState<'a, R: Read, W: Write> {
    reader: &'a mut R,
    writer: &'a mut W,
    next_call_id: u32,
}

impl<R: Read, W: Write> fmt::Debug for StdioSealedState<'_, R, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StdioSealedState")
            .field("next_call_id", &self.next_call_id)
            .finish_non_exhaustive()
    }
}

impl<'a, R: Read, W: Write> StdioSealedState<'a, R, W> {
    /// Wraps the host stdio pipes for bidirectional `sealed_state` callbacks.
    pub fn new(reader: &'a mut R, writer: &'a mut W) -> Self {
        Self {
            reader,
            writer,
            next_call_id: 1,
        }
    }

    fn call(
        &mut self,
        request: SealedStateWireRequest<'_>,
    ) -> Result<SealedStateWireResult, SealedStateError> {
        let call_id = self.next_call_id;
        self.next_call_id = self.next_call_id.saturating_add(1);
        let frame = SealedStateRequestFrame {
            frame_type: "sealed_state_request",
            call_id,
            request,
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&frame).map_err(|_| {
            SealedStateError::HostError("failed to encode sealed_state_request".to_owned())
        })?);
        write_frame_with_limit(self.writer, &encoded, MAX_SEALED_STATE_FRAME_BYTES)?;
        drop(encoded);

        let reply_bytes = Zeroizing::new(read_frame_with_limit(
            self.reader,
            MAX_SEALED_STATE_FRAME_BYTES,
        )?);
        let reply: SealedStateResponseFrame =
            serde_json::from_slice(&reply_bytes).map_err(|_| {
                SealedStateError::HostError("invalid sealed_state_response payload".to_owned())
            })?;
        drop(reply_bytes);

        if reply.frame_type != "sealed_state_response" || reply.call_id != call_id {
            return Err(SealedStateError::HostError(
                "mismatched sealed_state_response frame".to_owned(),
            ));
        }
        match reply.outcome {
            SealedStateWireOutcome::Ok { result } => Ok(result),
            SealedStateWireOutcome::Error { code } => {
                if code == "revision_conflict" {
                    Err(SealedStateError::RevisionConflict)
                } else {
                    Err(SealedStateError::HostError(code))
                }
            }
        }
    }
}

impl<R: Read, W: Write> SealedStateBackend for StdioSealedState<'_, R, W> {
    fn get(&mut self, key: &str) -> Result<Option<SealedValue>, SealedStateError> {
        let mut res = self.call(SealedStateWireRequest::Get { key })?;
        let SealedStateWireResult::Get {
            found,
            value_base64,
            revision,
        } = &mut res
        else {
            return Err(SealedStateError::HostError(
                "unexpected sealed_state_response op for get".to_owned(),
            ));
        };
        if !*found {
            return Ok(None);
        }
        let b64 = Zeroizing::new(
            value_base64
                .take()
                .ok_or_else(|| SealedStateError::HostError("missing value_base64".to_owned()))?,
        );
        let rev = (*revision)
            .ok_or_else(|| SealedStateError::HostError("missing revision".to_owned()))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| SealedStateError::HostError("invalid base64".to_owned()))?;
        Ok(Some(SealedValue {
            bytes: Zeroizing::new(bytes),
            revision: rev,
        }))
    }

    fn put(
        &mut self,
        key: &str,
        value: &[u8],
        expected_revision: Option<u64>,
    ) -> Result<u64, SealedStateError> {
        let value_base64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(value));
        let res = self.call(SealedStateWireRequest::Put {
            key,
            value_base64: value_base64.as_str(),
            expected_revision,
        })?;
        let SealedStateWireResult::Put { revision } = &res else {
            return Err(SealedStateError::HostError(
                "unexpected sealed_state_response op for put".to_owned(),
            ));
        };
        Ok(*revision)
    }

    fn delete(&mut self, key: &str) -> Result<bool, SealedStateError> {
        let res = self.call(SealedStateWireRequest::Delete { key })?;
        let SealedStateWireResult::Delete { deleted } = &res else {
            return Err(SealedStateError::HostError(
                "unexpected sealed_state_response op for delete".to_owned(),
            ));
        };
        Ok(*deleted)
    }
}

/// Memory-only `SealedStateBackend` for deterministic unit tests and stateless self-checks.
/// Never touches disk; all stored slot values live in [`Zeroizing`] buffers.
#[derive(Default)]
pub struct MemorySealedState {
    entries: BTreeMap<String, SealedValue>,
}

impl fmt::Debug for MemorySealedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySealedState")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl SealedStateBackend for MemorySealedState {
    fn get(&mut self, key: &str) -> Result<Option<SealedValue>, SealedStateError> {
        Ok(self.entries.get(key).cloned())
    }

    fn put(
        &mut self,
        key: &str,
        value: &[u8],
        expected_revision: Option<u64>,
    ) -> Result<u64, SealedStateError> {
        let cur_rev = self.entries.get(key).map_or(0, |e| e.revision);
        if let Some(exp) = expected_revision
            && exp != cur_rev
        {
            return Err(SealedStateError::RevisionConflict);
        }
        let next_rev = cur_rev.saturating_add(1);
        self.entries.insert(
            key.to_owned(),
            SealedValue {
                bytes: Zeroizing::new(value.to_vec()),
                revision: next_rev,
            },
        );
        Ok(next_rev)
    }

    fn delete(&mut self, key: &str) -> Result<bool, SealedStateError> {
        Ok(self.entries.remove(key).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{read_frame, write_frame};
    use serde_json::{Value, json};
    use std::io::Cursor;

    #[test]
    fn stdio_sealed_state_roundtrips_get_put_delete_and_conflict() {
        let mut responses = Vec::new();
        let val_b64 = base64::engine::general_purpose::STANDARD.encode(b"mock-slot-val");
        for frame in [
            json!({
                "frame_type": "sealed_state_response",
                "call_id": 1,
                "outcome": { "status": "ok", "result": { "op": "get", "found": true, "value_base64": val_b64, "revision": 3 } }
            }),
            json!({
                "frame_type": "sealed_state_response",
                "call_id": 2,
                "outcome": { "status": "ok", "result": { "op": "get", "found": false } }
            }),
            json!({
                "frame_type": "sealed_state_response",
                "call_id": 3,
                "outcome": { "status": "ok", "result": { "op": "put", "revision": 4 } }
            }),
            json!({
                "frame_type": "sealed_state_response",
                "call_id": 4,
                "outcome": { "status": "error", "code": "revision_conflict" }
            }),
            json!({
                "frame_type": "sealed_state_response",
                "call_id": 5,
                "outcome": { "status": "ok", "result": { "op": "delete", "deleted": true } }
            }),
        ] {
            write_frame(&mut responses, &serde_json::to_vec(&frame).unwrap()).unwrap();
        }

        let mut reader = Cursor::new(responses);
        let mut outbound = Vec::new();
        let mut client = StdioSealedState::new(&mut reader, &mut outbound);

        let entry = client.get("pt.mteam.credentials").unwrap().unwrap();
        assert_eq!(entry.bytes.as_slice(), b"mock-slot-val");
        assert_eq!(entry.revision, 3);
        assert!(format!("{entry:?}").contains("bytes_len"));
        assert!(!format!("{entry:?}").contains("mock-slot-val"));
        assert!(format!("{client:?}").contains("StdioSealedState"));

        assert!(client.get("pt.missing").unwrap().is_none());
        assert_eq!(
            client
                .put("pt.mteam.credentials", b"next", Some(3))
                .unwrap(),
            4
        );
        assert!(matches!(
            client.put("pt.mteam.credentials", b"next", Some(1)),
            Err(SealedStateError::RevisionConflict)
        ));
        assert!(client.delete("pt.mteam.credentials").unwrap());

        let mut out_cursor = Cursor::new(outbound);
        let req1: Value = serde_json::from_slice(&read_frame(&mut out_cursor).unwrap()).unwrap();
        assert_eq!(req1["frame_type"], "sealed_state_request");
        assert_eq!(req1["request"]["op"], "get");
    }

    #[test]
    fn stdio_sealed_state_rejects_oversized_host_reply_frames() {
        let mut huge_reply = Vec::new();
        let oversized = vec![b'a'; MAX_SEALED_STATE_FRAME_BYTES + 16];
        write_frame(&mut huge_reply, &oversized).unwrap();

        let mut reader = Cursor::new(huge_reply);
        let mut outbound = Vec::new();
        let mut client = StdioSealedState::new(&mut reader, &mut outbound);
        assert!(matches!(
            client.get("pt.mteam.credentials"),
            Err(SealedStateError::Io(_))
        ));
    }

    #[test]
    fn stdio_sealed_state_scrubs_malformed_json_errors() {
        let mut malformed = Vec::new();
        let canary = "canary-secret-token-never-echo";
        let bad_payload = format!(r#"{{"frame_type":"sealed_state_response","bad":"{canary}"}}"#);
        write_frame(&mut malformed, bad_payload.as_bytes()).unwrap();

        let mut reader = Cursor::new(malformed);
        let mut outbound = Vec::new();
        let mut client = StdioSealedState::new(&mut reader, &mut outbound);
        let err = client.get("pt.mteam.credentials").unwrap_err();
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains(canary));
        assert!(rendered.contains("invalid sealed_state_response payload"));
    }
}
