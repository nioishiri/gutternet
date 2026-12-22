//! Length-prefixed framing: `u32` big-endian length + payload.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{CoreError, Result};

/// Maximum frame payload on the rendezvous relay (protocol section 2).
pub const RELAY_FRAME_MAX: usize = 8192;
/// Maximum frame payload on the direct P2P channel (protocol section 2/4).
pub const DIRECT_FRAME_MAX: usize = 65536;

/// Write a single frame (4-byte big-endian length prefix + payload) and flush.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| CoreError::FrameTooLarge(data.len()))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

/// Read a single frame, rejecting empty frames and payloads larger than `max`.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    read_exact_or_eof(r, &mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(CoreError::Protocol("empty frame".into()));
    }
    if len > max {
        return Err(CoreError::FrameTooLarge(len));
    }
    let mut data = vec![0u8; len];
    read_exact_or_eof(r, &mut data).await?;
    Ok(data)
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(CoreError::UnexpectedEof);
        }
        filled += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip_frames() {
        let (mut a, mut b) = duplex(1024);
        let writer = tokio::spawn(async move {
            write_frame(&mut a, b"hello").await.unwrap();
            write_frame(&mut a, b"world!").await.unwrap();
        });
        assert_eq!(read_frame(&mut b, RELAY_FRAME_MAX).await.unwrap(), b"hello");
        assert_eq!(
            read_frame(&mut b, RELAY_FRAME_MAX).await.unwrap(),
            b"world!"
        );
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn wire_format_is_be_length() {
        let (mut a, mut b) = duplex(64);
        let writer = tokio::spawn(async move {
            write_frame(&mut a, b"abc").await.unwrap();
        });
        let mut raw = [0u8; 7];
        b.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"\x00\x00\x00\x03abc");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_oversize() {
        let (mut a, mut b) = duplex(8192);
        let writer = tokio::spawn(async move {
            let _ = write_frame(&mut a, &[1u8; 100]).await;
        });
        let err = read_frame(&mut b, 10).await.unwrap_err();
        assert!(matches!(err, CoreError::FrameTooLarge(100)));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_zero_length() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&0u32.to_be_bytes()).await.unwrap();
        let err = read_frame(&mut b, 10).await.unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)));
    }

    #[tokio::test]
    async fn eof_at_header_and_body() {
        let (a, mut b) = duplex(64);
        drop(a);
        let err = read_frame(&mut b, 10).await.unwrap_err();
        assert!(matches!(err, CoreError::UnexpectedEof));

        let (mut a, mut b) = duplex(64);
        a.write_all(&5u32.to_be_bytes()).await.unwrap();
        a.write_all(b"ab").await.unwrap();
        drop(a);
        let err = read_frame(&mut b, 10).await.unwrap_err();
        assert!(matches!(err, CoreError::UnexpectedEof));
    }
}
