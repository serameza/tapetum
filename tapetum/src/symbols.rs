//! Symbol table persisted next to the target (renames, comments and bookmarks
//! without a database): `<target>.rsym` with three record types:
//!   `RVA<TAB>name`           rename
//!   `C:<VA><TAB>comment`     regular comment
//!   `B:<VA>[<TAB>name]`      bookmark

use std::collections::BTreeMap;
use std::path::PathBuf;

pub struct Symbols {
    map: BTreeMap<u64, String>,
    comments: BTreeMap<u64, String>,
    bookmarks: BTreeMap<u64, String>,
    path: PathBuf,
}

enum Rec {
    Name(u64, String),
    Comment(u64, String),
    Bookmark(u64, String),
}

/// A value stored in one `.rsym` field: a tab or line break would split the
/// record or inject another one, so they become spaces.
fn field(s: &str) -> String {
    s.replace(['\n', '\r', '\t'], " ")
}

fn parse_line(line: &str) -> Option<Rec> {
    if let Some(rest) = line.strip_prefix("C:") {
        let mut it = rest.splitn(2, '\t');
        let va = it.next()?.parse::<u64>().ok()?;
        return Some(Rec::Comment(va, it.next().unwrap_or("").to_string()));
    }
    if let Some(rest) = line.strip_prefix("B:") {
        let mut it = rest.splitn(2, '\t');
        let va = it.next()?.parse::<u64>().ok()?;
        return Some(Rec::Bookmark(va, it.next().unwrap_or("").to_string()));
    }
    let mut it = line.splitn(2, '\t');
    let rva = it.next()?.parse::<u64>().ok()?;
    Some(Rec::Name(rva, it.next()?.trim().to_string()))
}

impl Symbols {
    pub fn load(image_path: &str) -> Symbols {
        let mut p = PathBuf::from(image_path);
        p.set_extension("rsym");
        let mut map = BTreeMap::new();
        let mut comments = BTreeMap::new();
        let mut bookmarks = BTreeMap::new();
        if let Ok(text) = std::fs::read_to_string(&p) {
            for line in text.lines() {
                match parse_line(line) {
                    Some(Rec::Name(rva, name)) => {
                        map.insert(rva, name);
                    }
                    Some(Rec::Comment(va, c)) => {
                        comments.insert(va, c);
                    }
                    Some(Rec::Bookmark(va, n)) => {
                        bookmarks.insert(va, n);
                    }
                    None => continue,
                }
            }
        }
        Symbols { map, comments, bookmarks, path: p }
    }

    fn persist(&self) -> Result<(), String> {
        let mut text = String::new();
        for (rva, n) in &self.map {
            text.push_str(&format!("{rva}\t{n}\n"));
        }
        for (va, c) in &self.comments {
            text.push_str(&format!("C:{va}\t{c}\n"));
        }
        for (va, n) in &self.bookmarks {
            text.push_str(&format!("B:{va}\t{n}\n"));
        }
        std::fs::write(&self.path, text).map_err(|e| e.to_string())
    }

    pub fn rename(&mut self, va: u64, image_base: u64, name: &str) -> Result<(), String> {
        let rva = va
            .checked_sub(image_base)
            .ok_or_else(|| format!("{va:#x} is below the image base {image_base:#x}"))?;
        self.map.insert(rva, field(name));
        self.persist()
    }

    /// Add a comment at an absolute VA (persisted as C:<VA>).
    pub fn comment(&mut self, va: u64, text: &str) -> Result<(), String> {
        self.comments.insert(va, field(text));
        self.persist()
    }

    /// Toggle a bookmark at an absolute VA.
    pub fn bookmark(&mut self, va: u64, name: &str) -> Result<bool, String> {
        if self.bookmarks.remove(&va).is_some() {
            self.persist()?;
            return Ok(false); // removed
        }
        self.bookmarks.insert(va, field(name));
        self.persist()?;
        Ok(true) // added
    }

    /// Every rename, as (VA, name).
    pub fn names(&self, image_base: u64) -> impl Iterator<Item = (u64, &str)> + '_ {
        self.map.iter().map(move |(rva, n)| (rva + image_base, n.as_str()))
    }

    pub fn name_of(&self, va: u64, image_base: u64) -> Option<&str> {
        self.map.get(&va.checked_sub(image_base)?).map(|s| s.as_str())
    }

    pub fn comment_of(&self, va: u64) -> Option<&str> {
        self.comments.get(&va).map(|s| s.as_str())
    }

    #[allow(dead_code)]
    pub fn bookmark_of(&self, va: u64) -> Option<&str> {
        self.bookmarks.get(&va).map(|s| s.as_str())
    }

    /// Every comment, as (VA, text).
    pub fn comments(&self) -> impl Iterator<Item = (u64, &str)> + '_ {
        self.comments.iter().map(|(va, c)| (*va, c.as_str()))
    }

    /// Every bookmark, as (VA, name).
    pub fn bookmarks(&self) -> impl Iterator<Item = (u64, &str)> + '_ {
        self.bookmarks.iter().map(|(va, n)| (*va, n.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_cannot_forge_records_or_underflow() {
        let dir = std::env::temp_dir().join(format!("tapetum-rsym-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("t.exe");
        let bin = bin.to_str().unwrap();
        let mut s = Symbols::load(bin);
        assert!(s.rename(0x10, 0x1000, "x").is_err());
        assert!(s.name_of(0x10, 0x1000).is_none());
        s.rename(0x1010, 0x1000, "a\nC:4096\tforged\r").unwrap();
        s.bookmark(0x1020, "b\tc\nB:1").unwrap();
        let back = Symbols::load(bin);
        assert_eq!(back.name_of(0x1010, 0x1000), Some("a C:4096 forged"));
        assert!(back.comment_of(4096).is_none());
        assert_eq!(back.bookmark_of(0x1020), Some("b c B:1"));
        assert_eq!(back.bookmarks.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
