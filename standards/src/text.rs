/// At most `n` characters of `s`, without control characters: text from a device is shown to people and agents.
pub fn clean(s: &str, n: usize) -> String { s.chars().filter(|c| !c.is_control()).take(n).collect() }
