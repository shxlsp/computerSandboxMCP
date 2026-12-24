use clap::{Parser, Subcommand};
use cs_core::{CoreConfig, ToolDomain};
use cs_mcp::{run_http_server, run_stdio_bridge, SandboxService};
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "cs-ctl", about = "Computer Sandbox MCP CLI & Phase 1 control plane")]
struct Cli {
    #[arg(long, help = "Override data directory")]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the MCP Streamable HTTP server (127.0.0.1:8931 by default)
    Serve {
        #[arg(long)]
        port: Option<u16>,
    },
    /// Run in Stdio MCP bridge mode for local clients
    Stdio {
        #[arg(long)]
        caller: String,
    },
    /// Show overview status and self-check report
    Status,
    /// Workspace root management
    Root {
        #[command(subcommand)]
        action: RootAction,
    },
    /// Caller identity & token management
    Caller {
        #[command(subcommand)]
        action: CallerAction,
    },
    /// App permission management
    App {
        #[command(subcommand)]
        action: AppAction,
    },
    /// Rolling audit log operations
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Network transport plugin management (Tailscale, etc.)
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
}

#[derive(Subcommand)]
enum RootAction {
    Add { path: PathBuf },
    Remove { path: PathBuf },
    List,
}

#[derive(Subcommand)]
enum CallerAction {
    Create { name: String },
    List,
    Freeze { caller_id: String },
    Unfreeze { caller_id: String },
    Rotate { caller_id: String },
    Revoke { caller_id: String },
}

#[derive(Subcommand)]
enum AppAction {
    List,
    Revoke { app_id: String },
}

#[derive(Subcommand)]
enum AuditAction {
    Files,
    Verify,
}

#[derive(Subcommand)]
enum PluginAction {
    List,
    Diagnose { id: String },
    Start { id: String },
    Stop { id: String },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let mut cfg = CoreConfig::default();
    if let Some(d) = cli.data_dir {
        cfg.data_dir = d;
    }
    if let Commands::Serve { port: Some(p) } = &cli.cmd {
        cfg.port = *p;
    }

    let svc = match SandboxService::open(cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to initialize service: {e}");
            std::process::exit(1);
        }
    };

    match cli.cmd {
        Commands::Serve { .. } => {
            let cancel = CancellationToken::new();
            let c2 = cancel.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                c2.cancel();
            });
            if let Err(e) = run_http_server(svc, cancel).await {
                eprintln!("server error: {e}");
                std::process::exit(1);
            }
        }
        Commands::Stdio { caller } => {
            if let Err(e) = run_stdio_bridge(svc, &caller).await {
                eprintln!("stdio error: {e}");
                std::process::exit(1);
            }
        }
        Commands::Status => {
            let ov = svc.get_overview();
            let check = svc.run_self_check();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "overview": ov,
                    "self_check": check
                }))
                .unwrap()
            );
        }
        Commands::Root { action } => match action {
            RootAction::Add { path } => match svc.store.add_static_root(&path) {
                Ok(p) => println!("added root: {}", p.display()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            },
            RootAction::Remove { path } => match svc.store.remove_static_root(&path) {
                Ok(()) => println!("removed root: {}", path.display()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            },
            RootAction::List => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&svc.list_workspace_roots()).unwrap()
                );
            }
        },
        Commands::Caller { action } => match action {
            CallerAction::Create { name } => {
                let domains = vec![
                    ToolDomain::Fs,
                    ToolDomain::Cli,
                    ToolDomain::Gui,
                    ToolDomain::Web,
                ];
                match svc.store.create_caller(&name, "default", domains) {
                    Ok((rec, token)) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "caller": rec,
                                "rawTokenOnce": token,
                                "note": "Store this token safely; it will never be shown again."
                            }))
                            .unwrap()
                        );
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        std::process::exit(1);
                    }
                }
            }
            CallerAction::List => {
                println!("{}", serde_json::to_string_pretty(&svc.list_callers()).unwrap());
            }
            CallerAction::Freeze { caller_id } => {
                svc.store.set_caller_frozen(&caller_id, true).unwrap();
                println!("frozen: {caller_id}");
            }
            CallerAction::Unfreeze { caller_id } => {
                svc.store.set_caller_frozen(&caller_id, false).unwrap();
                println!("unfrozen: {caller_id}");
            }
            CallerAction::Rotate { caller_id } => {
                let tok = svc.store.rotate_caller_token(&caller_id).unwrap();
                println!("rotated token (shown once): {tok}");
            }
            CallerAction::Revoke { caller_id } => {
                svc.store.revoke_caller(&caller_id).unwrap();
                println!("revoked: {caller_id}");
            }
        },
        Commands::App { action } => match action {
            AppAction::List => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&svc.list_app_permissions()).unwrap()
                );
            }
            AppAction::Revoke { app_id } => {
                let rep = svc.revoke_app_permission(&app_id).unwrap();
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            }
        },
        Commands::Audit { action } => match action {
            AuditAction::Files => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&svc.list_audit_files()).unwrap()
                );
            }
            AuditAction::Verify => {
                let rep = svc.verify_audit_chain();
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                if !rep.ok {
                    std::process::exit(1);
                }
            }
        },
        Commands::Plugin { action } => match action {
            PluginAction::List => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&svc.list_plugins().await).unwrap()
                );
            }
            PluginAction::Diagnose { id } => {
                let steps = svc.diagnose_plugin(&id).await.unwrap();
                println!("{}", serde_json::to_string_pretty(&steps).unwrap());
            }
            PluginAction::Start { id } => {
                let h = svc.toggle_plugin(&id, true).await.unwrap();
                println!("{}", serde_json::to_string_pretty(&h).unwrap());
            }
            PluginAction::Stop { id } => {
                let h = svc.toggle_plugin(&id, false).await.unwrap();
                println!("{}", serde_json::to_string_pretty(&h).unwrap());
            }
        },
    }
}
