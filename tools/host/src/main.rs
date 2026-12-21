mod launcher;

use std::env;
use std::process::ExitCode;

#[cfg(windows)]
use platform_windows::process::WindowsBootstrapper;

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (Some(target_path), None) = (args.next(), args.next()) else {
        eprintln!("Usage: mbdi <file.exe>");
        return ExitCode::from(2);
    };

    #[cfg(windows)]
    let result = {
        let bootstrapper = WindowsBootstrapper;
        launcher::run(&target_path, &bootstrapper)
    };

    #[cfg(not(windows))]
    let result: std::io::Result<launcher::SessionReport> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "MBDI host necesită Windows",
    ));

    match result {
        Ok(report) => {
            println!("{report}");
            if report.exit_code != 0 {
                std::process::exit(report.exit_code as i32);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("mbdi error: {err}");
            ExitCode::FAILURE
        }
    }
}
