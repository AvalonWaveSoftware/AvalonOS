use serde::{Deserialize, Serialize};
const MAX_ITEMS: usize = 200;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Rpm { pub name: String, pub nevra: String, pub arch: String, pub repo: String, pub action: String }
pub fn token(s: &str, extra: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b) || extra.as_bytes().contains(&b)) && !s.starts_with('-')
}
fn size(s: &str) -> bool {
    if s.len() > 64 || s.is_empty() { return false; }
    let mut number = true; let mut digits = 0; let mut dots = 0;
    for b in s.bytes() {
        if number && b.is_ascii_digit() { digits += 1; }
        else if number && b == b'.' { dots += 1; }
        else if b.is_ascii_alphabetic() { number = false; }
        else { return false; }
    }
    digits > 0 && dots <= 1
}
fn package(s: &str) -> bool { crate::valid_names(&[s.to_owned()]) }
pub fn repo(s: &str) -> bool { token(s, "", 255) }
fn numeric_size(s: &str) -> bool { if s.is_empty() || s.len() > 64 { return false; } let mut parts = s.split('.'); let valid = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()); valid(parts.next().unwrap_or("")) && parts.next().map_or(true, valid) && parts.next().is_none() }
fn is_nothing_to_do(line: &str) -> bool { matches!(line, "Nothing to do." | "Nothing to do") }
// DNF 5.4 renders sizes as one or two fields and may include replacing sub-rows.
pub fn parse_rpm(text: &str) -> Result<Vec<Rpm>, &'static str> {
    if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) { return Err("invalid control character"); }
    let standalone_nothing = text.lines().any(|line| is_nothing_to_do(line.trim()));
    if standalone_nothing && text.lines().any(|line| { let line = line.trim(); line == "Transaction Summary:" || line.split_ascii_whitespace().eq(["Package", "Arch", "Version", "Repository", "Size"]) || ["Upgrading:", "Installing:", "Removing:", "Replacing:", "Downgrading:", "Reinstalling:", "Installing dependencies:", "Installing weak dependencies:", "Removing dependent packages:", "Removing unused dependencies:"].contains(&line) }) { return Err("ambiguous empty transaction"); }
    let mut section = ""; let mut rows = Vec::new(); let mut saw_summary = false; let mut in_transaction = false; let mut can_replace = false; let mut previous_name = String::new(); let mut saw_nothing = false; let mut saw_header = false;
    for line in text.lines() {
        let line = line.trim();
        if line.split_ascii_whitespace().eq(["Package", "Arch", "Version", "Repository", "Size"]) { saw_header = true; can_replace = false; continue; }
        if is_nothing_to_do(line) { saw_nothing = true; continue; }
        if line == "Transaction Summary:" { saw_summary = true; break; }
        if let Some(title) = line.strip_suffix(':') {
            let next = match title { "Upgrading" => "upgrade", "Installing" | "Installing dependencies" | "Installing weak dependencies" => "install", "Removing" | "Removing dependent packages" | "Removing unused dependencies" => "remove", "Downgrading" => "downgrade", "Reinstalling" => "reinstall", "Replacing" => "replace", _ => "" };
            if next.is_empty() && (in_transaction || title.starts_with("Installing") || title.starts_with("Removing") || title.starts_with("Upgrading")) { return Err("unknown transaction section"); }
            if !next.is_empty() { in_transaction = true; }
            section = next; can_replace = false;
            continue;
        }
        if section.is_empty() {
            if line.split_ascii_whitespace().next() == Some("replacing") { return Err("unexpected replacing row"); }
            continue;
        }
        if line.is_empty() || line.split_ascii_whitespace().eq(["Package", "Arch", "Version", "Repository", "Size"]) || line.bytes().all(|b| b == b'-' || b == b' ') { can_replace = false; continue; }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let replacing = fields.first() == Some(&"replacing");
        if replacing && (!can_replace || !["upgrade", "downgrade", "reinstall", "replace"].contains(&section)) { return Err("unexpected replacing row"); }
        let offset = usize::from(replacing);
        if !(fields.len() == 5 + offset || fields.len() == 6 + offset) { return Err("unrecognized transaction row"); }
        let (name, arch, evr, source) = (fields[offset], fields[offset + 1], fields[offset + 2], fields[offset + 3]);
        let source_valid = if replacing { source.strip_prefix('@').map_or_else(|| repo(source), repo) } else { repo(source) };
        if !package(name) || !token(arch, "", 64) || !token(evr, ":~^", 255) || !source_valid || !(if fields.len() == 6 + offset { numeric_size(fields[offset + 4]) } else { size(fields[offset + 4]) }) || (fields.len() == 6 + offset && (fields[offset + 5].len() > 16 || !fields[offset + 5].bytes().all(|b| b.is_ascii_alphabetic()))) { return Err("invalid transaction row"); }
        if replacing { if name == previous_name { continue; } } else { previous_name = name.to_owned(); can_replace = true; }
        let nevra = format!("{name}-{evr}.{arch}");
        if !package(&nevra) { return Err("invalid nevra"); }
        rows.push(Rpm { name: name.into(), nevra, arch: arch.into(), repo: source.trim_start_matches('@').into(), action: if replacing { "replace".into() } else { section.into() } });
        if rows.len() > MAX_ITEMS { return Err("too many packages"); }
    }
    if saw_summary && rows.is_empty() { return Err("empty transaction summary"); }
    if saw_nothing && (in_transaction || saw_summary || saw_header) { return Err("ambiguous empty transaction"); }
    if !saw_summary && !saw_nothing { return Err("missing transaction summary"); }
    rows.sort();
    if rows.windows(2).any(|w| w[0] == w[1]) { return Err("duplicate package"); }
    Ok(rows)
}

#[cfg(test)]
mod regression {
    use super::*;
    #[test] fn rejects_header_spoofs_and_ambiguous_empty_output() {
        for text in [
            "Upgrading:\nPackage bad\nTransaction Summary:\n",
            "Upgrading:\nPackage bad\nNothing to do.\n",
            "Upgrading:\nPackage bad\nNothing to do\n",
            "Package Arch Version Repository Size\nNothing to do.\n",
            "Package Arch Version Repository Size\nNothing to do\n",
            "Error: Nothing to do.",
            "Error: Nothing to do soon",
            "Nothing to do..\n",
        ] { assert!(parse_rpm(text).is_err(), "{text:?}"); }
        assert!(parse_rpm("Nothing to do.\n").unwrap().is_empty());
        assert!(parse_rpm("Updating and loading repositories:\nRepositories loaded.\nNothing to do.\n").unwrap().is_empty());
        assert!(parse_rpm("Nothing to do\n").unwrap().is_empty());
    }
    #[test] fn separate_unit_requires_numeric_size() {
        for value in ["1KiB MiB", ".1 MiB", "1. MiB", "1.2.3 MiB"] { assert!(parse_rpm(&format!("Upgrading:\n pkg x86_64 1-1 updates {value}\nTransaction Summary:\n")).is_err()); }
        assert!(parse_rpm("Upgrading:\n pkg x86_64 1-1 updates 1.2 MiB\nTransaction Summary:\n").is_ok());
    }
    #[test] fn preserves_obsoleted_names() {
        let rows = parse_rpm("Upgrading:\n new x86_64 1-1 updates 1 KiB\n replacing systemd x86_64 1-1 @System 1 KiB\nTransaction Summary:\n").unwrap();
        assert!(rows.iter().any(|r| r.name == "systemd" && r.action == "replace"));
        let multi = parse_rpm("Upgrading:\n new x86_64 2-1 updates 1 KiB\n replacing new x86_64 1-1 @System 1 KiB\n replacing systemd x86_64 1-1 @System 1 KiB\nTransaction Summary:\n").unwrap();
        assert_eq!(multi.len(), 2);
        assert!(multi.iter().any(|r| r.name == "new" && r.action == "upgrade"));
        assert!(multi.iter().any(|r| r.name == "systemd" && r.action == "replace"));
    }
}
