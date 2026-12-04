fn visit(items: &[&str]) {
    let p = ::regex::Regex::new("x");
    for text in items { use_pattern(p, text); use_pattern(::regex::Regex::new(text), text); }
}
