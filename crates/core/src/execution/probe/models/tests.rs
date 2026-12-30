use super::*;

#[test]
fn the_driver_has_the_language_of_most_changed_code() {
    let of = |files: &[(&str, u32)]| {
        let files: Vec<_> = files.iter().map(|&(path, additions)| FileChange { path: path.into(), old_path: None, additions, deletions: 0 }).collect();
        language_of(&files)
    };
    assert_eq!(of(&[("src/map.rs", 1)]), Some(TestLanguage::Rust));
    assert_eq!(of(&[("a.go", 3), ("b.py", 2), ("c.py", 2)]), Some(TestLanguage::Python));
    assert_eq!(of(&[("a.go", 3), ("a_test.go", 50), ("README.md", 90), ("A.java", 80)]), Some(TestLanguage::Go));
    assert_eq!(of(&[("a_test.go", 50), ("README.md", 90)]), None);
    assert_eq!(of(&[("a.go", 0)]), None);
}
