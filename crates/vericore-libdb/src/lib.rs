//! Optional Liberty (.lib/.libdb) parser and cell model abstraction for CI-VeriCore.

/// Returns the crate name for workspace bootstrap verification.
#[must_use]
pub fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    use super::crate_name;

    #[test]
    fn smoke() {
        assert_eq!(crate_name(), "vericore-libdb");
    }
}
