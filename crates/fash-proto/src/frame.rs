use bytes::{BufMut, Bytes, BytesMut};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ProtoError;
use crate::protocol::MAX_FRAME_LEN;

/// Encode a message as a length-prefixed postcard frame.
///
/// Layout: `[u32 big-endian payload length][postcard payload]`.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Bytes, ProtoError> {
    let payload = postcard::to_allocvec(msg).map_err(|e| ProtoError::Encode(e.to_string()))?;
    if payload.is_empty() {
        return Err(ProtoError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_LEN,
        });
    }
    let mut buf = BytesMut::with_capacity(4 + payload.len());
    buf.put_u32(payload.len() as u32);
    buf.extend_from_slice(&payload);
    Ok(buf.freeze())
}

/// Decode a postcard payload (without the length prefix), rejecting trailing
/// bytes.
pub fn decode_payload<T: DeserializeOwned>(payload: &[u8]) -> Result<T, ProtoError> {
    if payload.is_empty() {
        return Err(ProtoError::EmptyFrame);
    }
    let (value, rest) =
        postcard::take_from_bytes::<T>(payload).map_err(|e| ProtoError::Decode(e.to_string()))?;
    if !rest.is_empty() {
        return Err(ProtoError::Decode(format!(
            "{} trailing byte(s) after payload",
            rest.len()
        )));
    }
    Ok(value)
}

/// Decode a complete frame (length prefix + payload).
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, ProtoError> {
    if frame.len() < 4 {
        return Err(ProtoError::TruncatedFrame);
    }
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len == 0 {
        return Err(ProtoError::EmptyFrame);
    }
    if len > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    if frame.len() - 4 < len {
        return Err(ProtoError::TruncatedFrame);
    }
    if frame.len() - 4 > len {
        return Err(ProtoError::Decode(format!(
            "{} trailing byte(s) after frame",
            frame.len() - 4 - len
        )));
    }
    decode_payload(&frame[4..4 + len])
}

/// Async read of one length-prefixed frame. Returns `Ok(None)` on clean EOF at
/// a frame boundary.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, ProtoError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < len_buf.len() {
        match reader.read(&mut len_buf[filled..]).await {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(ProtoError::TruncatedFrame);
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtoError::Io(e)),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(ProtoError::EmptyFrame);
    }
    if len > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    let mut payload = vec![0u8; len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(ProtoError::TruncatedFrame)
        }
        Err(e) => return Err(ProtoError::Io(e)),
    }
    decode_payload(&payload).map(Some)
}

/// Async write of one length-prefixed frame. Does not call `flush` so QUIC
/// streams do not wait for acknowledgement before returning.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), ProtoError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let frame = encode_frame(msg)?;
    writer.write_all(&frame).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ClientMessage, ServerMessage, SessionInfo, SignalKind};

    fn client_samples() -> Vec<ClientMessage> {
        vec![
            ClientMessage::Hello {
                version: 1,
                client: "fash/test".into(),
            },
            ClientMessage::ListSessions,
            ClientMessage::AttachOrCreate {
                session_id: Some("abc123".into()),
                name: None,
                cols: 120,
                rows: 40,
            },
            ClientMessage::AttachOrCreate {
                session_id: None,
                name: Some("dev".into()),
                cols: 80,
                rows: 24,
            },
            ClientMessage::AttachTarget {
                target: "dev".into(),
                cols: 80,
                rows: 24,
            },
            ClientMessage::Resize {
                cols: 200,
                rows: 60,
            },
            ClientMessage::UrgentSignal(SignalKind::Interrupt),
            ClientMessage::UrgentSignal(SignalKind::Quit),
            ClientMessage::UrgentSignal(SignalKind::Suspend),
            ClientMessage::UrgentSignal(SignalKind::Terminate),
            ClientMessage::Detach,
            ClientMessage::KillSession("abc123".into()),
            ClientMessage::Ping(0xdead_beef_cafe_babe),
        ]
    }

    fn server_samples() -> Vec<ServerMessage> {
        vec![
            ServerMessage::Pong(42),
            ServerMessage::SessionList(vec![SessionInfo {
                id: "s1".into(),
                name: "main".into(),
                pid: 4242,
                uptime_secs: 99,
                attached: true,
            }]),
            ServerMessage::Attached {
                session_id: "s1".into(),
                replay_bytes: (0..=255u8).cycle().take(70_000).collect(),
                replay_end: 123_456,
            },
            ServerMessage::SessionExited(0),
            ServerMessage::SessionExited(130),
            ServerMessage::Error("boom".into()),
        ]
    }

    #[test]
    fn client_frames_roundtrip() {
        for msg in client_samples() {
            let frame = encode_frame(&msg).unwrap();
            let decoded: ClientMessage = decode_frame(&frame).unwrap();
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn server_frames_roundtrip() {
        for msg in server_samples() {
            let frame = encode_frame(&msg).unwrap();
            let decoded: ServerMessage = decode_frame(&frame).unwrap();
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn frame_has_big_endian_length_prefix() {
        let msg = ClientMessage::Ping(7);
        let frame = encode_frame(&msg).unwrap();
        let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(len, frame.len() - 4);
    }

    #[test]
    fn rejects_oversized_declared_length() {
        let huge = (MAX_FRAME_LEN as u32 + 1).to_be_bytes();
        let err = decode_frame::<ClientMessage>(&huge).unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));

        let mut buf = vec![0u8; 4 + 8];
        buf[..4].copy_from_slice(&(MAX_FRAME_LEN as u32 + 1).to_be_bytes());
        let err = decode_frame::<ClientMessage>(&buf).unwrap_err();
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));
    }

    #[test]
    fn rejects_truncated_and_trailing_bytes() {
        let frame = encode_frame(&ClientMessage::Detach).unwrap();
        let err = decode_frame::<ClientMessage>(&frame[..frame.len() - 1]).unwrap_err();
        assert!(matches!(err, ProtoError::TruncatedFrame));

        let mut extended = frame.to_vec();
        extended.push(0);
        let err = decode_frame::<ClientMessage>(&extended).unwrap_err();
        assert!(matches!(err, ProtoError::Decode(_)));

        let err = decode_frame::<ClientMessage>(&[0, 1]).unwrap_err();
        assert!(matches!(err, ProtoError::TruncatedFrame));
    }

    #[test]
    fn rejects_empty_payload() {
        let payload: &[u8] = &[];
        let err = decode_payload::<ClientMessage>(payload).unwrap_err();
        assert!(matches!(err, ProtoError::EmptyFrame));

        let frame = [0u8; 4];
        let err = decode_frame::<ClientMessage>(&frame).unwrap_err();
        assert!(matches!(err, ProtoError::EmptyFrame));
    }

    #[tokio::test]
    async fn async_stream_roundtrip_and_clean_eof() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let sender = tokio::spawn(async move {
            for msg in client_samples() {
                write_frame(&mut a, &msg).await.unwrap();
            }
            a.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        while let Some(msg) = read_frame::<_, ClientMessage>(&mut b).await.unwrap() {
            received.push(msg);
        }
        sender.await.unwrap();
        assert_eq!(received, client_samples());
    }

    #[tokio::test]
    async fn async_read_rejects_partial_header() {
        let (mut a, mut b) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut a, &[0, 0])
            .await
            .unwrap();
        drop(a);
        let err = read_frame::<_, ClientMessage>(&mut b).await.unwrap_err();
        assert!(matches!(err, ProtoError::TruncatedFrame));
    }
}
