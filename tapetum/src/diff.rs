//! Binary diff and mnemonic similarity.
//!
//! Functions are paired by the FLIRT-style fingerprint
//! `(length, masked prefix)`. Same fingerprint means identical. Same length
//! with a different prefix is reported as changed. Similarity is a cosine
//! over an iced-x86 mnemonic histogram, for non-identical functions whose
//! sizes are within 20% of each other.

use crate::analysis::Analysis;

use crate::image::Image;
use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct DiffReport {
    pub identical: Vec<Pair>,
    pub changed: Vec<Pair>,
    pub only_a: Vec<Side>,
    pub only_b: Vec<Side>,
}

#[derive(Clone, Debug)]
pub struct Pair {
    pub va_a: u64,
    pub va_b: u64,
    pub len: u64,
    pub name_a: String,
    pub name_b: String,
}

#[derive(Clone, Debug)]
pub struct Side {
    pub va: u64,
    pub len: u64,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct SimHit {
    pub score: f64,
    pub va_a: u64,
    pub va_b: u64,
    pub len_a: u64,
    pub len_b: u64,
    pub name_a: String,
    pub name_b: String,
}

struct FnPrint {
    va: u64,
    len: u64,
    masked: Vec<u8>,
    name: String,
}

fn fingerprints(img: &Image) -> Vec<FnPrint> {
    let an = Analysis::run(img);
    // exports win over symbol-table names, as in Image::name_at
    let names: BTreeMap<u64, String> = img.symbols.iter().chain(img.exports.iter()).cloned().collect();
    let mut out = Vec::new();
    for f in &an.functions {
        let (len, masked) = crate::flirt::function_signature(img, f);
        if len == 0 {
            continue;
        }
        let name = names.get(&f.va).cloned().unwrap_or_else(|| format!("sub_{:x}", f.va));
        out.push(FnPrint {
            va: f.va,
            len,
            masked,
            name,
        });
    }
    out
}

pub fn diff_report(a: &Image, b: &Image) -> DiffReport {
    let fa = fingerprints(a);
    let fb = fingerprints(b);
    let mut buckets_b: BTreeMap<(u64, Vec<u8>), Vec<usize>> = BTreeMap::new();
    for (i, f) in fb.iter().enumerate() {
        buckets_b.entry((f.len, f.masked.clone())).or_default().push(i);
    }
    let mut used_a = vec![false; fa.len()];
    let mut used_b = vec![false; fb.len()];
    let mut identical = Vec::new();
    for (i, f) in fa.iter().enumerate() {
        let Some(cands) = buckets_b.get_mut(&(f.len, f.masked.clone())) else {
            continue;
        };
        let Some(j) = cands.pop() else { continue };
        used_a[i] = true;
        used_b[j] = true;
        identical.push(Pair {
            va_a: f.va,
            va_b: fb[j].va,
            len: f.len,
            name_a: f.name.clone(),
            name_b: fb[j].name.clone(),
        });
    }

    let mut left_a: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut left_b: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (i, f) in fa.iter().enumerate() {
        if !used_a[i] {
            left_a.entry(f.len).or_default().push(i);
        }
    }
    for (i, f) in fb.iter().enumerate() {
        if !used_b[i] {
            left_b.entry(f.len).or_default().push(i);
        }
    }
    let mut lens: Vec<u64> = left_a.keys().chain(left_b.keys()).copied().collect();
    lens.sort_unstable();
    lens.dedup();

    let mut changed = Vec::new();
    let mut only_a = Vec::new();
    let mut only_b = Vec::new();
    for len in lens {
        let aa = left_a.remove(&len).unwrap_or_default();
        let bb = left_b.remove(&len).unwrap_or_default();
        let n = aa.len().min(bb.len());
        for k in 0..n {
            let ia = aa[k];
            let ib = bb[k];
            changed.push(Pair {
                va_a: fa[ia].va,
                va_b: fb[ib].va,
                len,
                name_a: fa[ia].name.clone(),
                name_b: fb[ib].name.clone(),
            });
        }
        for ia in aa.into_iter().skip(n) {
            only_a.push(Side { va: fa[ia].va, len, name: fa[ia].name.clone() });
        }
        for ib in bb.into_iter().skip(n) {
            only_b.push(Side { va: fb[ib].va, len, name: fb[ib].name.clone() });
        }
    }
    identical.sort_by_key(|p| p.va_a);
    changed.sort_by_key(|p| p.va_a);
    DiffReport { identical, changed, only_a, only_b }
}

pub fn print_diff(a: &Image, b: &Image) {
    let r = diff_report(a, b);
    println!(
        "identical {:<6} changed {:<6} only A {:<6} only B {}",
        r.identical.len(),
        r.changed.len(),
        r.only_a.len(),
        r.only_b.len()
    );
    for p in &r.identical {
        println!(
            "IDENTICAL  {:#018x}  {:#018x}  {:<6}  {}  {}",
            p.va_a, p.va_b, p.len, p.name_a, p.name_b
        );
    }
    for p in &r.changed {
        println!(
            "CHANGED    {:#018x}  {:#018x}  {:<6}  {}  {}",
            p.va_a, p.va_b, p.len, p.name_a, p.name_b
        );
    }
    for s in &r.only_a {
        println!("ONLY_A     {:#018x}  {:<6}  {}", s.va, s.len, s.name);
    }
    for s in &r.only_b {
        println!("ONLY_B     {:#018x}  {:<6}  {}", s.va, s.len, s.name);
    }
}

fn close_size(a: u64, b: u64) -> bool {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    (hi - lo) as f64 <= hi as f64 * 0.10 + 1e-9
}

/// Ordered mnemonic bigrams (audit M3): sequence-aware, far harder to max
/// out than unigram histograms; single-instruction bodies keep a unigram.
fn histogram(img: &Image, va: u64, len: u64) -> BTreeMap<(Mnemonic, Mnemonic), u32> {
    let mut hist = BTreeMap::new();
    let take = len.min(0x4000) as usize;
    let rva = (va.saturating_sub(img.image_base)) as usize;
    let Some(bytes) = img.rva_slice(rva, take) else {
        return hist;
    };
    let mut dec = Decoder::with_ip(img.bitness(), bytes, va, DecoderOptions::NONE);
    let end = va.saturating_add(len);
    let mut prev: Option<Mnemonic> = None;
    for ins in dec.iter() {
        if ins.ip() >= end {
            break;
        }
        let m = ins.mnemonic();
        if let Some(p) = prev {
            *hist.entry((p, m)).or_insert(0) += 1;
        }
        prev = Some(m);
    }
    if hist.is_empty() {
        if let Some(m) = prev {
            hist.insert((m, m), 1);
        }
    }
    hist
}

fn cosine(a: &BTreeMap<(Mnemonic, Mnemonic), u32>, b: &BTreeMap<(Mnemonic, Mnemonic), u32>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0;
    let mut na = 0.0;
    let mut nb = 0.0;
    for (k, va) in a {
        let fa = *va as f64;
        na += fa * fa;
        if let Some(vb) = b.get(k) {
            dot += fa * (*vb as f64);
        }
    }
    for vb in b.values() {
        let fb = *vb as f64;
        nb += fb * fb;
    }
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        dot / (na.sqrt() * nb.sqrt())
    }
}

/// Top `top` non-identical pairs with bigram cosine ≥ 0.75 and sizes within 10%.
pub fn similar(a: &Image, b: &Image, top: usize) -> Vec<SimHit> {
    let fa = fingerprints(a);
    let fb = fingerprints(b);
    let ha: Vec<_> = fa.iter().map(|f| histogram(a, f.va, f.len)).collect();
    let hb: Vec<_> = fb.iter().map(|f| histogram(b, f.va, f.len)).collect();
    let mut hits = Vec::new();
    for (i, fa_i) in fa.iter().enumerate() {
        for (j, fb_j) in fb.iter().enumerate() {
            if fa_i.len == fb_j.len && fa_i.masked == fb_j.masked {
                continue;
            }
            if !close_size(fa_i.len, fb_j.len) {
                continue;
            }
            let score = cosine(&ha[i], &hb[j]);
            if score >= 0.75 {
                hits.push(SimHit {
                    score,
                    va_a: fa_i.va,
                    va_b: fb_j.va,
                    len_a: fa_i.len,
                    len_b: fb_j.len,
                    name_a: fa_i.name.clone(),
                    name_b: fb_j.name.clone(),
                });
            }
        }
    }
    hits.sort_by(|x, y| y.score.partial_cmp(&x.score).unwrap_or(std::cmp::Ordering::Equal));
    hits.truncate(top);
    hits
}

pub fn print_similar(a: &Image, b: &Image, top: usize) {
    let hits = similar(a, b, top);
    if hits.is_empty() {
        println!("no pair with similarity >= 0.75");
        return;
    }
    for h in &hits {
        println!(
            "{:.3}  {:#018x}  {:<6}  {:<24}  {:#018x}  {:<6}  {}",
            h.score, h.va_a, h.len_a, h.name_a, h.va_b, h.len_b, h.name_b
        );
    }
    println!("-- {} pair(s) >= 0.75 (top {top})", hits.len());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    fn image(code: &[u8]) -> Image {
        let base = 0x1000u64;
        Image {
            path: "t".into(),
            image_base: base,
            entry: base,
            sections: vec![Section {
                name: ".text".into(),
                va_start: base,
                va_end: base + code.len() as u64,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: code.to_vec(),
            mapped: code.to_vec(),
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        }
    }

    #[test]
    fn identical_and_changed() {
        let a = image(&[0x90; 16]);
        let mut raw = [0x90u8; 16];
        raw[0] = 0x91;
        let b = image(&raw);
        let same = diff_report(&a, &a);
        assert_eq!(same.identical.len(), 1, "{:?}", same.identical);
        assert!(same.changed.is_empty());
        let diff = diff_report(&a, &b);
        assert!(diff.identical.is_empty());
        assert_eq!(diff.changed.len(), 1);
    }

    #[test]
    fn similar_nops_score_high() {
        // audit M3: pairs 20% apart in size (20 vs 16) are now filtered by
        // the 10% gate; a 20 vs 21 pair keeps the hit at the 0.75 threshold.
        let a = image(&[0x90; 20]);
        let close = image(&[0x90; 21]);
        let hits = similar(&a, &close, 5);
        assert!(!hits.is_empty(), "close sizes must hit");
        assert!(hits[0].score >= 0.75, "{}", hits[0].score);
        let far = image(&[0x90; 16]);
        assert!(similar(&a, &far, 5).is_empty(), "size gate must filter");
    }
}
