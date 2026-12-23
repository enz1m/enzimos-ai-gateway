// SPDX-License-Identifier: MIT
//! enzimos-ai-gateway --config FILE --socket PATH [--preferences FILE] [--control PATH] [--providers-dir DIR]
use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (mut config, mut socket, mut preferences, mut control) = (None, None, None, None);
    let mut providers = None;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let value = rest.next().cloned();
        match flag.as_str() {
            "--config" => config = value,
            "--socket" => socket = value,
            "--preferences" => preferences = value,
            "--providers-dir" => providers = value,
            "--control" => control = value.map(PathBuf::from),
            _ => return usage(),
        }
    }
    let (Some(config), Some(socket)) = (config, socket) else {
        return usage();
    };
    let Some(mut config) = enzimos_ai_gateway::read_config(std::path::Path::new(&config)) else {
        eprintln!("AI gateway: provider configuration unavailable");
        return ExitCode::FAILURE;
    };
    if let Some(dir) = providers {
        enzimos_ai_gateway::add_server_providers(&mut config, std::path::Path::new(&dir));
    }
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    runtime.block_on(async move {
        let socket = PathBuf::from(socket);
        let gateway = match enzimos_ai_gateway::Gateway::new(
            config,
            preferences.as_deref().map(std::path::Path::new),
        ) {
            Ok(gateway) => gateway,
            Err(error) => {
                eprintln!("AI gateway: {error}");
                return ExitCode::FAILURE;
            }
        };
        let listener = match enzimos_ai_gateway::bind(&socket) {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("AI gateway: {error}");
                return ExitCode::FAILURE;
            }
        };
        let control_listener = match control.as_deref().map(enzimos_ai_gateway::bind).transpose() {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("AI gateway: {error}");
                return ExitCode::FAILURE;
            }
        };
        let (Ok(mut term), Ok(mut int)) = (
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()),
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()),
        ) else {
            return ExitCode::FAILURE;
        };
        if let Some(listener) = control_listener {
            tokio::spawn(gateway.clone().serve_control(listener));
        }
        tokio::select! {
            () = gateway.serve(listener) => {}
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        for socket in control.iter().chain([&socket]) {
            let _ = std::fs::remove_file(socket);
        }
        ExitCode::SUCCESS
    })
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: enzimos-ai-gateway --config FILE --socket PATH [--preferences FILE] [--control PATH] [--providers-dir DIR]"
    );
    ExitCode::from(2)
}
