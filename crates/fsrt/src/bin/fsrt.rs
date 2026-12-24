//! Thin entry point: cargo starts a library as soon as its dependencies' metadata is ready, but a
//! binary only once they are fully compiled, so the CLI itself lives in the library.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    fsrt::main()
}
