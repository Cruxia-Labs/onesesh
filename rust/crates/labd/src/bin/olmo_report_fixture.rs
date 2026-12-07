use std::path::PathBuf;
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [exchange, custody] = args.as_slice() else {
        eprintln!("Expected separate private exchange and coordinator custody directories");
        std::process::exit(2);
    };
    let result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("disposable runtime")
        .block_on(labd::generated_olmo_report_process::run(exchange, custody));
    if let Err(e) = result {
        eprintln!("Generated CPU TLS fixture stopped: {e}");
        std::process::exit(1);
    }
}
