fn visit(items: &[&str]) {
    for text in items { let r = ::regex::Regex::new("x"); use_pattern(r, text); }
}
