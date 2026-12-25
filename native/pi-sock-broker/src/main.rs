mod bpf;
mod loader;
mod observe;
mod supervisor;
mod sys;

fn main() {
    let argv0 = std::env::var("ARGV0").unwrap_or_default();
    if argv0 == "pi-sock-loader" {
        loader::run();
    } else {
        supervisor::run();
    }
}
