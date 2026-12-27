use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    sync::Once,
    time::{SystemTime, UNIX_EPOCH},
};

use backtrace::Backtrace;
use silver_log::error;
use tracing::level_filters::LevelFilter;
use tracing_appender::{
    non_blocking::WorkerGuard,
    rolling::{Builder, InitError, RollingFileAppender, Rotation},
};
use tracing_subscriber::{
    EnvFilter,
    fmt::{format::Writer, time, time::FormatTime},
};

pub const DEFAULT_TRACING_ENV_FILTERS: [&str; 6] = [
    "hyper::proto::h1=off",
    "trust_dns_proto=off",
    "trust_dns_resolver=off",
    "discv5=off",
    "hyper_util=off",
    "reqwest=info",
];

const TRACING_APPENDER_THREAD: &str = "tracing-appender";
const SECS_PER_DAY: u64 = 24 * 60 * 60;
const MAX_FILE_BYTES: u64 = 1 << 30;
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_RESET: &str = "\x1b[0m";

/// Starts a new file every day, and moves today's to `<prefix>.old` once it
/// holds `max_file_bytes`.
struct PinnedAppenderWriter {
    inner: RollingFileAppender,
    builder: Builder,
    log_path: PathBuf,
    filename_prefix: String,
    max_file_bytes: u64,
    file_bytes: u64,
    file_day: Option<u64>,
    in_background: bool,
    booted: bool,
    rotation_header: Option<String>,
}

impl PinnedAppenderWriter {
    fn new(
        log_path: PathBuf,
        filename_prefix: &str,
        max_log_files: usize,
        max_file_bytes: u64,
        in_background: bool,
        rotation_header: Option<&str>,
    ) -> Result<Self, InitError> {
        let builder = Builder::new()
            .filename_prefix(filename_prefix)
            .max_log_files(max_log_files)
            .rotation(Rotation::DAILY);
        Ok(Self {
            inner: builder.build(&log_path)?,
            builder,
            log_path,
            filename_prefix: filename_prefix.to_owned(),
            max_file_bytes,
            file_bytes: 0,
            file_day: None,
            in_background,
            booted: false,
            rotation_header: rotation_header.map(str::to_owned),
        })
    }

    fn boot(&mut self) {
        if self.booted {
            return;
        }
        self.booted = true;
        if self.in_background {
            silver_log::boot_in_background();
        }
    }

    fn prepare_file(&mut self) -> io::Result<()> {
        let day = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() /
            SECS_PER_DAY;
        let mut new_file = self.file_day != Some(day);
        if new_file {
            self.file_day = Some(day);
            // Not empty after a restart.
            self.file_bytes = fs::metadata(self.todays_file()).map_or(0, |file| file.len());
        }
        if self.file_bytes >= self.max_file_bytes {
            self.roll()?;
            new_file = true;
        }
        if new_file {
            self.write_header()?;
        }
        Ok(())
    }

    fn todays_file(&self) -> PathBuf {
        let timestamp = utc_timestamp();
        let date = timestamp.split('T').next().unwrap_or_default();
        self.log_path.join(format!("{}.{date}", self.filename_prefix))
    }

    fn roll(&mut self) -> io::Result<()> {
        let old = self.log_path.join(format!("{}.old", self.filename_prefix));
        match fs::rename(self.todays_file(), old) {
            // Deleted by hand, or moved by a roll that then failed to build.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            renamed => renamed?,
        }
        self.inner = self.builder.build(&self.log_path).map_err(io::Error::other)?;
        self.file_bytes = 0;
        Ok(())
    }

    fn write_header(&mut self) -> io::Result<()> {
        let Some(message) = &self.rotation_header else { return Ok(()) };

        // Byte-for-byte the fmt layer's `Full` format with thread names and
        // ansi on, so the line reads like every other INFO line in the file.
        let timestamp = utc_timestamp();
        let target = module_path!();
        let line = format!(
            "{ANSI_DIM}{timestamp}{ANSI_RESET} {ANSI_GREEN} INFO{ANSI_RESET} \
             {TRACING_APPENDER_THREAD} {ANSI_DIM}{target}{ANSI_RESET}{ANSI_DIM}:{ANSI_RESET} \
             {message}\n"
        );
        self.inner.write_all(line.as_bytes())?;
        self.file_bytes += line.len() as u64;
        Ok(())
    }
}

impl Write for PinnedAppenderWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.boot();
        self.prepare_file()?;
        let written = self.inner.write(buf)?;
        self.file_bytes += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.boot();
        self.inner.flush()
    }
}

fn utc_timestamp() -> String {
    let mut timestamp = String::new();
    time::SystemTime.format_time(&mut Writer::new(&mut timestamp)).ok();
    timestamp
}

/// Initialises tracing logger that creates daily log files. `rotation_header`
/// is logged at INFO as the first line of every file, at boot and at each
/// rotation.
pub fn initialise_tracing_log(
    filename_prefix: &str,
    max_log_files: usize,
    env_filters: Option<Vec<&str>>,
    use_stdout: bool,
    rotation_header: Option<&str>,
) -> Option<WorkerGuard> {
    initialise_tracing_log_in_background(
        filename_prefix,
        max_log_files,
        env_filters,
        use_stdout,
        false,
        rotation_header,
    )
}

/// As [`initialise_tracing_log`]; `in_background` boots the log writer with
/// [`silver_log::boot_in_background`].
pub fn initialise_tracing_log_in_background(
    filename_prefix: &str,
    max_log_files: usize,
    env_filters: Option<Vec<&str>>,
    use_stdout: bool,
    in_background: bool,
    rotation_header: Option<&str>,
) -> Option<WorkerGuard> {
    log_panics();
    let use_stdout = use_stdout || std::env::var("LOG_STDOUT").map(|_| true).unwrap_or(false);

    if use_stdout {
        tracing_subscriber::fmt()
            .with_env_filter(build_env_filter(env_filters))
            .with_thread_names(true)
            .init();
        if let Some(message) = rotation_header {
            silver_log::info!("{message}");
        }
        None
    } else {
        let log_path = std::env::var("LOG_PATH").unwrap_or("/tmp/logs".into());

        let file_appender = PinnedAppenderWriter::new(
            PathBuf::from(&log_path),
            filename_prefix,
            max_log_files,
            MAX_FILE_BYTES,
            in_background,
            rotation_header,
        )
        .unwrap_or_else(|_| panic!("failed to create log appender! path: {log_path}"));
        let (non_blocking, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .thread_name(TRACING_APPENDER_THREAD)
            .finish(file_appender);
        tracing_subscriber::fmt()
            .with_env_filter(build_env_filter(env_filters))
            .with_thread_names(true)
            .with_writer(non_blocking)
            .init();
        Some(guard)
    }
}

fn log_panics() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            error!("{info}\nFull backtrace:\n{:?}", Backtrace::new());
            previous(info);
        }));
    });
}

pub fn initialise_test_tracing_logger() {
    initialise_test_tracing_logger_with_level(LevelFilter::DEBUG);
}

pub fn initialise_test_tracing_logger_with_level(level: LevelFilter) {
    log_panics();

    // Use try_init() to avoid panicking if the subscriber is already set
    // This allows multiple tests to call this function without failing
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_max_level(level)
        .with_thread_names(true)
        .with_file(true) // Enable file display
        .with_line_number(true) // Enable line number display
        .try_init(); // just console
}

/// Builds an environment filter for logging. Uses a default set of filters plus
/// some optional extras.
pub fn build_env_filter(env_filters: Option<Vec<&str>>) -> EnvFilter {
    // Without a default an unset `RUST_LOG` enables nothing, so a panicking
    // process would leave no record of why it stopped.
    let mut env_filter =
        EnvFilter::builder().with_default_directive(LevelFilter::ERROR.into()).from_env_lossy();

    for directive in DEFAULT_TRACING_ENV_FILTERS {
        env_filter = env_filter.add_directive(directive.parse().unwrap());
    }

    if let Some(env_filters) = env_filters {
        for directive in env_filters {
            if !DEFAULT_TRACING_ENV_FILTERS.contains(&directive) {
                env_filter = env_filter.add_directive(directive.parse().unwrap());
            }
        }
    }

    env_filter
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    const HEADER: &str = "build stamp";
    const LINE_LEN: usize = 600;
    /// Two lines pass it, one line and the headers of two boots do not.
    const CAP: u64 = 1024;

    struct LogDir(TempDir);

    impl LogDir {
        fn new() -> Self {
            Self(TempDir::new().unwrap())
        }

        fn writer(&self) -> PinnedAppenderWriter {
            let path = self.0.path().to_owned();
            PinnedAppenderWriter::new(path, "silver", 10, CAP, false, Some(HEADER)).unwrap()
        }

        fn old(&self) -> PathBuf {
            self.0.path().join("silver.old")
        }

        fn today(&self) -> PathBuf {
            let today = utc_timestamp()[.."2026-12-27".len()].to_owned();
            self.0.path().join(format!("silver.{today}"))
        }
    }

    fn write_lines(writer: &mut PinnedAppenderWriter, names: &str) -> io::Result<()> {
        names.chars().try_for_each(|name| {
            let line = name.to_string().repeat(LINE_LEN - 1) + "\n";
            writer.write_all(line.as_bytes())
        })
    }

    /// `#` for a header, else the name the line was written under.
    fn lines(file: PathBuf) -> String {
        let body = fs::read_to_string(file).unwrap();
        body.lines()
            .map(|line| if line.ends_with(HEADER) { '#' } else { line.chars().next().unwrap() })
            .collect()
    }

    #[test]
    fn a_full_file_rolls_and_both_files_start_with_the_header() {
        let dir = LogDir::new();
        write_lines(&mut dir.writer(), "abc").unwrap();
        assert_eq!(lines(dir.old()), "#ab");
        assert_eq!(lines(dir.today()), "#c");
    }

    #[test]
    fn a_second_roll_replaces_the_old_file_and_keeps_earlier_days() {
        let dir = LogDir::new();
        let earlier_day = dir.0.path().join("silver.2020-01-01");
        fs::write(&earlier_day, "z\n").unwrap();
        write_lines(&mut dir.writer(), "abcde").unwrap();
        assert_eq!(lines(dir.old()), "#cd");
        assert_eq!(lines(dir.today()), "#e");
        assert_eq!(lines(earlier_day), "z");
        assert_eq!(fs::read_dir(dir.0.path()).unwrap().count(), 3);
    }

    #[test]
    fn a_restart_counts_the_bytes_already_in_todays_file() {
        let dir = LogDir::new();
        write_lines(&mut dir.writer(), "a").unwrap();
        write_lines(&mut dir.writer(), "bc").unwrap();
        assert_eq!(lines(dir.old()), "#a#b");
        assert_eq!(lines(dir.today()), "#c");
    }

    #[test]
    fn a_full_file_that_cannot_be_moved_stops_growing() {
        let dir = LogDir::new();
        let mut writer = dir.writer();
        fs::create_dir(dir.old()).unwrap();
        write_lines(&mut writer, "ab").unwrap();
        assert!(write_lines(&mut writer, "c").is_err());
        assert_eq!(lines(dir.today()), "#ab");

        fs::remove_dir(dir.old()).unwrap();
        write_lines(&mut writer, "d").unwrap();
        assert_eq!(lines(dir.old()), "#ab");
        assert_eq!(lines(dir.today()), "#d");
    }

    #[test]
    fn a_full_file_deleted_by_hand_is_started_again() {
        let dir = LogDir::new();
        let mut writer = dir.writer();
        write_lines(&mut writer, "ab").unwrap();
        fs::remove_file(dir.today()).unwrap();
        write_lines(&mut writer, "c").unwrap();
        assert_eq!(lines(dir.today()), "#c");
    }
}
