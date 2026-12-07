//! Minimal native Cargo/Clippy/rustfmt fixture.
/// Add two integers for the smoke test.
pub fn add(a: u8, b: u8) -> u8 {
    a + b
}
#[cfg(test)]
mod tests {
    #[test]
    fn sum() {
        assert_eq!(super::add(2, 3), 5);
    }
}
