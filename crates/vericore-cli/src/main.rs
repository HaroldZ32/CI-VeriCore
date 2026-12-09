//! Headless CLI entry point for CI-VeriCore.

fn main() {}

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(env!("CARGO_PKG_NAME"), "vericore-cli");
    }
}
