//! Common utilities — includes input sanitization & ReDoS protection.

pub fn generate_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// ReDoS Defense: Truncates and validates input strings to prevent regex execution over excessive lengths.
pub fn safe_regex_match(pattern: &str, text: &str, max_len: usize) -> bool {
    if text.len() > max_len {
        return false;
    }
    match regex::Regex::new(pattern) {
        Ok(re) => re.is_match(text),
        Err(_) => false,
    }
}

/// SSTI & HTML Injection Defense: Sanitizes raw strings prior to template/markdown rendering.
pub fn sanitize_html_entities(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
        .replace('/', "&#x2F;")
}

/// Clipboard & Pastejacking Defense: Strips hidden control characters and ANSI escape sequences.
pub fn sanitize_clipboard_text(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

/// Process-wide counter of log write/flush errors absorbed so broken output
/// pipes cannot crash request handling while remaining observable in-process.
static PROCESS_DROPPED_LOG_EVENTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Returns how many log write/flush errors the process tracing writer has
/// absorbed since startup.
pub fn dropped_process_log_events() -> u64 {
    PROCESS_DROPPED_LOG_EVENTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// A `std::io::Write` adapter that absorbs write and flush errors (such as
/// `BrokenPipe` when stdout/stderr pipes close) instead of surfacing them to
/// `tracing-subscriber`'s `eprintln!` fallback, which can panic on a closed
/// stderr pipe.
pub struct NonPanickingWriter<W> {
    inner: W,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<W> NonPanickingWriter<W> {
    pub fn new(inner: W, dropped: std::sync::Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self { inner, dropped }
    }
}

impl<W: std::io::Write> std::io::Write for NonPanickingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.inner.write(buf) {
            // A zero-byte write on a non-empty buffer makes `write_all` fail
            // with `ErrorKind::WriteZero`; absorb it as a dropped event too.
            Ok(0) if !buf.is_empty() => {
                self.dropped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(buf.len())
            }
            Ok(n) => Ok(n),
            Err(_) => {
                self.dropped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.inner.flush().is_err() {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }
}

/// A `MakeWriter` wrapper that hands out [`NonPanickingWriter`] instances and
/// shares a lock-free drop counter across all writers.
#[derive(Clone)]
pub struct NonPanickingMakeWriter<M> {
    inner: M,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<M> NonPanickingMakeWriter<M> {
    pub fn new(inner: M) -> (Self, std::sync::Arc<std::sync::atomic::AtomicU64>) {
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        (
            Self {
                inner,
                dropped: std::sync::Arc::clone(&dropped),
            },
            dropped,
        )
    }

    pub fn with_counter(inner: M, dropped: std::sync::Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self { inner, dropped }
    }
}

impl<'a, M> tracing_subscriber::fmt::MakeWriter<'a> for NonPanickingMakeWriter<M>
where
    M: tracing_subscriber::fmt::MakeWriter<'a>,
{
    type Writer = NonPanickingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        NonPanickingWriter::new(
            self.inner.make_writer(),
            std::sync::Arc::clone(&self.dropped),
        )
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        NonPanickingWriter::new(
            self.inner.make_writer_for(meta),
            std::sync::Arc::clone(&self.dropped),
        )
    }
}

/// A process-lifetime `MakeWriter` backed by `std::io::stdout` that never
/// triggers `tracing-subscriber`'s panicking `eprintln!` error path.
#[derive(Clone, Copy, Default)]
pub struct SafeStdoutMakeWriter;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SafeStdoutMakeWriter {
    type Writer = ProcessSafeStdoutWriter;

    fn make_writer(&'a self) -> Self::Writer {
        ProcessSafeStdoutWriter(std::io::stdout())
    }
}

pub struct ProcessSafeStdoutWriter(std::io::Stdout);

impl std::io::Write for ProcessSafeStdoutWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.write(buf) {
            Ok(0) if !buf.is_empty() => {
                PROCESS_DROPPED_LOG_EVENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(buf.len())
            }
            Ok(n) => Ok(n),
            Err(_) => {
                PROCESS_DROPPED_LOG_EVENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.0.flush().is_err() {
            PROCESS_DROPPED_LOG_EVENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Initialize the global tracing subscriber with non-panicking stdout writing
/// and `log_internal_errors(false)` so closed stdout/stderr pipes cannot cause
/// recursive panics inside `tracing-subscriber`.
pub fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,firecrow_backend=info,tower_http=info")),
        )
        .with_writer(SafeStdoutMakeWriter)
        .log_internal_errors(false)
        .init();
}

#[cfg(test)]
mod logging_tests {
    use super::NonPanickingMakeWriter;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
        type Writer = SharedBuf;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[derive(Clone, Copy)]
    struct FailingWriter(io::ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "simulated write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.0, "simulated flush failure"))
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for FailingWriter {
        type Writer = FailingWriter;

        fn make_writer(&'a self) -> Self::Writer {
            *self
        }
    }

    #[derive(Clone, Copy)]
    struct ZeroWriteWriter;

    impl Write for ZeroWriteWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Ok(0)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ZeroWriteWriter {
        type Writer = ZeroWriteWriter;

        fn make_writer(&'a self) -> Self::Writer {
            ZeroWriteWriter
        }
    }

    #[test]
    fn normal_logging_writes_events_without_drops() {
        let buf = SharedBuf::default();
        let (writer, dropped) = NonPanickingMakeWriter::new(buf.clone());
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer)
                .log_internal_errors(false),
        );

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("normal log line works");
        });

        let written = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(written.contains("normal log line works"), "got: {written}");
        assert_eq!(dropped.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn failing_writer_and_zero_write_do_not_panic_and_count_drops() {
        for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::Other] {
            let (writer, dropped) = NonPanickingMakeWriter::new(FailingWriter(kind));
            let subscriber = tracing_subscriber::registry().with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(writer)
                    .log_internal_errors(false),
            );

            tracing::subscriber::with_default(subscriber, || {
                tracing::info!("event into broken writer");
            });

            assert!(
                dropped.load(std::sync::atomic::Ordering::Relaxed) >= 1,
                "expected dropped event count for {kind:?}"
            );
        }

        let (zero_writer, zero_dropped) = NonPanickingMakeWriter::new(ZeroWriteWriter);
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(zero_writer)
                .log_internal_errors(false),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("event into zero-byte writer");
        });
        assert!(zero_dropped.load(std::sync::atomic::Ordering::Relaxed) >= 1);
    }

    #[test]
    fn flush_failure_is_absorbed_and_counted() {
        let (writer, dropped) =
            NonPanickingMakeWriter::new(FailingWriter(io::ErrorKind::BrokenPipe));
        let mut handle = tracing_subscriber::fmt::MakeWriter::make_writer(&writer);
        assert!(handle.flush().is_ok());
        assert_eq!(dropped.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[cfg(unix)]
    #[test]
    fn closed_os_pipe_yields_absorbed_broken_pipe_without_panic() {
        use std::os::unix::io::FromRawFd;

        #[derive(Clone)]
        struct SharedFile(Arc<Mutex<std::fs::File>>);

        impl Write for SharedFile {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().write(buf)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.0.lock().unwrap().flush()
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedFile {
            type Writer = SharedFile;

            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // Close the read end immediately so writes hit kernel EPIPE / BrokenPipe.
        assert_eq!(unsafe { libc::close(fds[0]) }, 0);
        let write_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };

        let (writer, dropped) =
            NonPanickingMakeWriter::new(SharedFile(Arc::new(Mutex::new(write_end))));
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer)
                .log_internal_errors(false),
        );

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("event written to closed pipe");
        });

        assert!(dropped.load(std::sync::atomic::Ordering::Relaxed) >= 1);
    }
}
