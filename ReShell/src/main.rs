mod saver;
mod state;
mod watchdog;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let code = match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["saver", m @ ("on" | "off")] => saver::run(*m == "on"),
        ["hotkeys"] | [] => {
            // one watchdog per session: the copy in Program Files and the one in the user folder must not both run
            unsafe {
                use windows_sys::Win32::{Foundation::{ERROR_ALREADY_EXISTS, GetLastError}, System::Threading::CreateMutexW};
                let name: Vec<u16> = "Local\\reshell-hotkeys\0".encode_utf16().collect();
                CreateMutexW(std::ptr::null(), 0, name.as_ptr());
                if GetLastError() == ERROR_ALREADY_EXISTS { std::process::exit(0); }
            }
            detach_console(); // console exe, but the watchdog needs no window
            watchdog::run(); // brings the taskbar back if topbar dies (global Win+ hotkeys live in topbar's elevated hook)
            0
        }
        _ => {
            eprintln!("{}", winrust_common::t!("usage: reshell saver on|off | hotkeys (default)", "usage: reshell saver on|off | hotkeys (default)", tw: "用法：reshell saver on|off | hotkeys（預設）"));
            2
        }
    };
    std::process::exit(code);
}

/// `%LOCALAPPDATA%\reshell`: the saver's saved refresh rate and the watchdog's log.
fn data_dir() -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default()).join("reshell");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Leaves the console reshell was started with (the logon task and `launch::program` give a console exe one of its own).
/// FreeConsole closes the console's handles but leaves them set as the std handles, and `Command` hands the std handles to
/// every child: each start failed with "The handle is invalid" (os error 6), so the watchdog never brought anything back.
/// With no std handles a child simply gets none.
fn detach_console() {
    use windows_sys::Win32::System::Console::{FreeConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
    unsafe {
        FreeConsole();
        for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            SetStdHandle(id, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{os::windows::process::CommandExt, process::Command};

    const NO_WINDOW: u32 = 0x0800_0000;

    /// The watchdog's starts in a process that has left its console. Std handles belong to the whole process and the test
    /// harness prints through them, so the check runs in a child of this test binary.
    #[test]
    fn programs_start_after_the_console_is_left() {
        if std::env::var_os("RESHELL_LEFT_CONSOLE").is_none() {
            let me = std::env::current_exe().unwrap();
            let child = Command::new(me).args(["--exact", "tests::programs_start_after_the_console_is_left"]).env("RESHELL_LEFT_CONSOLE", "1").creation_flags(NO_WINDOW).output().unwrap();
            assert!(child.status.success(), "{}{}", String::from_utf8_lossy(&child.stdout), String::from_utf8_lossy(&child.stderr));
            return;
        }
        unsafe {
            // std handles as FreeConsole leaves them: closed, but still set
            use windows_sys::Win32::{Foundation::CloseHandle, System::{Console::{STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle}, Threading::CreateEventW}};
            let gone = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                SetStdHandle(id, gone);
            }
            CloseHandle(gone);
        }
        super::detach_console();
        let run = Command::new("cmd").args(["/c", "exit", "7"]).creation_flags(NO_WINDOW).status();
        assert_eq!(run.map(|s| s.code()).map_err(|e| e.raw_os_error()), Ok(Some(7)));
    }
}
