// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main()
{
    if std::env::args().any(|arg| arg == "--cleanup")
    {
        println!("{}", leyline_engine::run_headless_cleanup());
        return;
    }

    leyline_desktop_lib::run();
}
