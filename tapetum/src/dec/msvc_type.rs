//! Demangler for the MSVC type names found in RTTI TypeDescriptors
//! (`.?AV?$basic_ostringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@`):
//! scopes, templates, primitive and class types, pointers, integer template
//! arguments and name back-references. Anything else fails (None).

struct P<'a> { s: &'a [u8], i: usize }

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> { self.s.get(self.i).copied() }
    fn eat(&mut self, b: u8) -> bool { if self.peek() == Some(b) { self.i += 1; true } else { false } }
    fn ident(&mut self) -> Option<String> {
        let start = self.i;
        while let Some(c) = self.peek() { if c == b'@' { break; } self.i += 1; }
        let id = std::str::from_utf8(&self.s[start..self.i]).ok()?.to_string();
        if id.is_empty() || !self.eat(b'@') { return None; }
        Some(id)
    }
    /// One name fragment; `table` holds the names back-references point to.
    fn fragment(&mut self, table: &mut Vec<String>) -> Option<String> {
        match self.peek()? {
            c @ b'0'..=b'9' => { self.i += 1; table.get((c - b'0') as usize).cloned() }
            b'?' if self.s.get(self.i + 1) == Some(&b'$') => {
                self.i += 2;
                let name = self.ident()?;
                table.push(name.clone());
                let mut inner = vec![name.clone()];
                let mut args = Vec::new();
                while !self.eat(b'@') { args.push(self.ty(&mut inner)?); }
                Some(format!("{name}<{}>", args.join(",")))
            }
            _ => { let id = self.ident()?; table.push(id.clone()); Some(id) }
        }
    }
    /// Scopes innermost first, ended by `@`.
    fn qualified(&mut self, table: &mut Vec<String>) -> Option<String> {
        let mut parts = Vec::new();
        while !self.eat(b'@') {
            parts.push(self.fragment(table)?);
            if parts.len() > 32 { return None; }
        }
        parts.reverse();
        Some(parts.join("::"))
    }
    fn number(&mut self) -> Option<i64> {
        let neg = self.eat(b'?');
        let c = self.peek()?;
        let v = if c.is_ascii_digit() { self.i += 1; (c - b'0') as i64 + 1 } else {
            let mut v = 0i64;
            loop {
                let c = self.peek()?;
                self.i += 1;
                if c == b'@' { break; }
                if !(b'A'..=b'P').contains(&c) { return None; }
                v = v * 16 + (c - b'A') as i64;
            }
            v
        };
        Some(if neg { -v } else { v })
    }
    fn ty(&mut self, table: &mut Vec<String>) -> Option<String> {
        let c = self.peek()?;
        self.i += 1;
        Some(match c {
            b'C' => "signed char".into(), b'D' => "char".into(), b'E' => "unsigned char".into(),
            b'F' => "short".into(), b'G' => "unsigned short".into(), b'H' => "int".into(), b'I' => "unsigned int".into(),
            b'J' => "long".into(), b'K' => "unsigned long".into(), b'M' => "float".into(), b'N' => "double".into(),
            b'O' => "long double".into(), b'X' => "void".into(),
            b'_' => match { let d = self.peek()?; self.i += 1; d } {
                b'J' => "__int64".into(), b'K' => "unsigned __int64".into(), b'N' => "bool".into(),
                b'W' => "wchar_t".into(), b'S' => "char16_t".into(), b'U' => "char32_t".into(), _ => return None,
            },
            b'U' | b'V' | b'T' => self.qualified(table)?,
            b'W' => { if !self.eat(b'4') { return None; } self.qualified(table)? }
            b'P' | b'Q' => {
                self.eat(b'E');
                let cv = self.peek()?;
                self.i += 1;
                let inner = self.ty(table)?;
                if cv == b'B' { format!("const {inner} *") } else { format!("{inner} *") }
            }
            b'$' => match { let d = self.peek()?; self.i += 1; d } {
                b'0' => self.number()?.to_string(),
                _ => return None,
            },
            _ => return None,
        })
    }
}

/// `body` is a TypeDescriptor name without `.?AV` / `.?AU` and final `@@`
/// (so the outermost scope is not `@`-terminated).
pub fn class_name(body: &str) -> Option<String> {
    let full = format!("{body}@@");
    let mut p = P { s: full.as_bytes(), i: 0 };
    let mut table = Vec::new();
    let name = p.qualified(&mut table)?;
    (p.i == full.len()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::class_name;
    #[test]
    fn templates_scopes_and_back_references() {
        assert_eq!(class_name("TypeOp@ghidra").as_deref(), Some("ghidra::TypeOp"));
        assert_eq!(class_name("?$basic_ostringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std").as_deref(),
            Some("std::basic_ostringstream<char,std::char_traits<char>,std::allocator<char>>"));
        assert_eq!(class_name("?$vector@HV?$allocator@H@std@@@std").as_deref(), Some("std::vector<int,std::allocator<int>>"));
    }
}
