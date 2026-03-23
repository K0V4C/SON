use chrono::Local;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;

static LOG_FILE: Mutex<Option<String>> = Mutex::new(None);

pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogLevel::Info => write!(f, "INFO"),
            LogLevel::Warn => write!(f, "WARN"),
            LogLevel::Error => write!(f, "ERROR"),
        }
    }
}

pub fn set_log_file(path: &str) {
    let mut file = LOG_FILE.lock().unwrap();
    *file = Some(path.to_string());
}

/// Log a message to console and optionally to the global log file
pub fn log(level: LogLevel, message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
    let formatted = format!("[{}] [{}] {}", timestamp, level, message);

    // Print to console
    println!("{}", formatted);

    // Write to file if set
    let file_path = LOG_FILE.lock().unwrap();
    if let Some(ref path) = *file_path {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{}", formatted);
        }
    }
}

/// Log to a specific file (not the global one)
pub fn log_to_file(file_path: &str, level: LogLevel, message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
    let formatted = format!("[{}] [{}] {}", timestamp, level, message);

    // Print to console
    println!("{}", formatted);

    // Write to specific file
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(file_path) {
        let _ = writeln!(file, "{}", formatted);
    }
}

// Convenience macros
#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        crate::log::log(crate::log::LogLevel::Info, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        crate::log::log(crate::log::LogLevel::Warn, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        crate::log::log(crate::log::LogLevel::Error, &format!($($arg)*))
    };
}
