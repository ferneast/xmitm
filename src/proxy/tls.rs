//! A rustls session over a byte stream, as hyper reads and writes it: what a connection
//! relayed exchange by exchange runs on once its handshakes are done. Also the adapter for
//! the streams that carry no TLS.

use std::future::poll_fn;
use std::io::{self, BufRead, IoSlice, Read, Write};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use rustls::{ConnectionCommon, SideData};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct TlsStream<IO, C> {
    io: IO,
    session: C,
    /// Ciphertext that arrived with the handshake, given to the session before anything
    /// read later.
    received: Vec<u8>,
    received_at: usize,
    /// Output produced before the hand-over, written before anything else.
    unsent: Vec<u8>,
    unsent_at: usize,
    transport_ended: bool,
    close_sent: bool,
}

impl<IO, C, D> TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: Deref<Target = ConnectionCommon<D>> + DerefMut + Unpin,
    D: SideData,
{
    pub fn new(io: IO, session: C, received: Vec<u8>, unsent: Vec<u8>) -> TlsStream<IO, C> {
        TlsStream { io, session, received, received_at: 0, unsent, unsent_at: 0, transport_ended: false, close_sent: false }
    }

    pub fn session(&self) -> &C {
        &self.session
    }

    /// Runs a new session's handshake to its end, for a caller that has to know what it
    /// negotiated before it reads or writes.
    pub async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| loop {
            ready!(self.write_queued(cx))?;
            if !self.session.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            if ready!(self.read_ciphertext(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        })
        .await
    }

    fn wants_write(&self) -> bool {
        self.unsent_at < self.unsent.len() || self.session.wants_write()
    }

    /// One write to the transport: what was left from the handshake, then the session's.
    fn write_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.unsent_at < self.unsent.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.unsent[self.unsent_at..]))?;
            self.unsent_at += n;
            if self.unsent_at == self.unsent.len() {
                self.unsent = Vec::new();
                self.unsent_at = 0;
            }
            return Poll::Ready(Ok(n));
        }
        let mut transport = SyncIo { io: &mut self.io, cx };
        match self.session.write_tls(&mut transport) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            result => Poll::Ready(result),
        }
    }

    /// Writes what the session has queued, as far as the transport takes it now.
    fn write_queued(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wants_write() {
            if ready!(self.write_io(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Gives the session more ciphertext: what arrived with the handshake first, then
    /// what the transport has. Zero once the transport has ended.
    fn read_ciphertext(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let n = if self.received_at < self.received.len() {
            let n = self.session.read_tls(&mut &self.received[self.received_at..])?;
            self.received_at += n;
            if self.received_at == self.received.len() {
                self.received = Vec::new();
                self.received_at = 0;
            }
            n
        } else {
            let mut transport = SyncIo { io: &mut self.io, cx };
            match self.session.read_tls(&mut transport) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        };
        if let Err(e) = self.session.process_new_packets() {
            // The session queued an alert for the peer; send it if the transport takes it.
            let _ = self.write_queued(cx);
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
        }
        Poll::Ready(Ok(n))
    }
}

impl<IO, C, D> hyper::rt::Read for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: Deref<Target = ConnectionCommon<D>> + DerefMut + Unpin,
    D: SideData,
{
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, mut buf: hyper::rt::ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let mut reader = this.session.reader();
            let read = match reader.fill_buf() {
                Ok(data) => {
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    Ok(n)
                }
                Err(e) => Err(e),
            };
            match read {
                Ok(n) => {
                    reader.consume(n);
                    // Records read can leave the session something to send (a key update).
                    if this.wants_write() {
                        let _ = this.write_queued(cx);
                    }
                    // Zero: the peer sent close_notify.
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // The transport ended without close_notify. Apps and servers do that at
                // the end of a connection, so it is an end, not an error.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Poll::Ready(Ok(())),
                Err(e) => return Poll::Ready(Err(e)),
            }
            if this.transport_ended {
                return Poll::Ready(Ok(()));
            }
            if ready!(this.read_ciphertext(cx))? == 0 && this.received.is_empty() {
                this.transport_ended = true;
            }
            // What the records read made the session send (its handshake messages, and
            // plaintext written while it was in the handshake) goes out from here: the
            // peer may wait for it before sending anything. A full transport wakes this
            // task once it takes more.
            if this.wants_write() {
                if let Poll::Ready(Err(e)) = this.write_queued(cx) {
                    return Poll::Ready(Err(e));
                }
            }
        }
    }
}

impl<IO, C, D> hyper::rt::Write for TlsStream<IO, C>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    C: Deref<Target = ConnectionCommon<D>> + DerefMut + Unpin,
    D: SideData,
{
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut taken = 0;
        loop {
            // The session takes plaintext only up to its buffer limit.
            taken += this.session.writer().write(&buf[taken..])?;
            let mut blocked = false;
            while this.wants_write() {
                match this.write_io(cx) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Pending => {
                        blocked = true;
                        break;
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if taken == buf.len() {
                return Poll::Ready(Ok(taken));
            }
            if blocked {
                return if taken == 0 { Poll::Pending } else { Poll::Ready(Ok(taken)) };
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.session.writer().flush()?;
        ready!(this.write_queued(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.close_sent = true;
            this.session.send_close_notify();
        }
        ready!(this.write_queued(cx))?;
        ready!(Pin::new(&mut this.io).poll_flush(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// The transport as the blocking reader and writer rustls takes; Pending becomes
/// WouldBlock.
struct SyncIo<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}

impl<IO: AsyncRead + Unpin> Read for SyncIo<'_, '_, IO> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut buf) {
            Poll::Ready(Ok(())) => Ok(buf.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<IO: AsyncWrite + Unpin> Write for SyncIo<'_, '_, IO> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    /// rustls hands over every queued record at once.
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write_vectored(self.cx, bufs) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// A tokio stream as hyper reads and writes it, and a hyper stream as tokio does.
pub struct Compat<T>(pub T);

/// What one read through [`Compat`] takes at most.
const COMPAT_READ: usize = 16 * 1024;

impl<T: AsyncRead + Unpin> hyper::rt::Read for Compat<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, mut buf: hyper::rt::ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        let mut space = [0u8; COMPAT_READ];
        let limit = buf.remaining().min(COMPAT_READ);
        let mut read = ReadBuf::new(&mut space[..limit]);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut read))?;
        buf.put_slice(read.filled());
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for Compat<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<T: hyper::rt::Read + Unpin> AsyncRead for Compat<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut read = hyper::rt::ReadBuf::new(buf.initialize_unfilled());
        ready!(Pin::new(&mut self.0).poll_read(cx, read.unfilled()))?;
        let n = read.filled().len();
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<T: hyper::rt::Write + Unpin> AsyncWrite for Compat<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
