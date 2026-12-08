//! Bounded, data-only reader for published MadCap search assets.
use crate::{Link, Site, SiteError};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
/// Maximum individual index asset.
pub const MAX_ASSET: usize = 256 * 1024;
/// Maximum bytes for one complete index search.
pub const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
struct Parser<'a> {
    rest: &'a str,
    tokens: usize,
}
impl<'a> Parser<'a> {
    fn ws(&mut self) {
        self.rest = self.rest.trim_start();
    }
    fn take(&mut self, c: char) -> bool {
        self.ws();
        if let Some(rest) = self.rest.strip_prefix(c) {
            self.rest = rest;
            true
        } else {
            false
        }
    }
    fn pop(&mut self) -> Result<char, SiteError> {
        let c = self.rest.chars().next().ok_or(SiteError::Content)?;
        self.rest = self.rest.get(c.len_utf8()..).ok_or(SiteError::Content)?;
        Ok(c)
    }
    fn quoted(&mut self) -> Result<String, SiteError> {
        self.ws();
        let quote = self.pop()?;
        if !matches!(quote, '"' | '\'') {
            return Err(SiteError::Content);
        }
        let mut out = String::new();
        loop {
            let c = self.pop()?;
            if c == quote {
                return Ok(out);
            }
            if c.is_control() {
                return Err(SiteError::Content);
            }
            if c != '\\' {
                out.push(c);
                continue;
            }
            let escape = self.pop()?;
            out.push(match escape {
                '"' | '\'' | '\\' | '/' => escape,
                'b' => '\u{0008}',
                'f' => '\u{000c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => '\u{000b}',
                'u' | 'x' => {
                    let mut code = 0;
                    for _ in 0..if escape == 'u' { 4 } else { 2 } {
                        code = code * 16 + self.pop()?.to_digit(16).ok_or(SiteError::Content)?;
                    }
                    char::from_u32(code).ok_or(SiteError::Content)?
                }
                _ => return Err(SiteError::Content),
            });
        }
    }
    fn word(&mut self) -> Result<&'a str, SiteError> {
        self.ws();
        let len = self
            .rest
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
            .count();
        if len == 0 {
            return Err(SiteError::Content);
        }
        let (word, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(word)
    }
    fn value(&mut self, depth: usize) -> Result<Value, SiteError> {
        self.ws();
        self.tokens += 1;
        if depth > 24 || self.tokens > 100_000 {
            return Err(SiteError::Size);
        }
        match self.rest.chars().next().ok_or(SiteError::Content)? {
            '"' | '\'' => Ok(Value::String(self.quoted()?)),
            '{' => {
                self.pop()?;
                let mut map = Map::new();
                while !self.take('}') {
                    self.ws();
                    let key = if self.rest.starts_with(['"', '\'']) {
                        self.quoted()?
                    } else {
                        self.word()?.to_owned()
                    };
                    if !self.take(':') {
                        return Err(SiteError::Content);
                    }
                    if map.insert(key, self.value(depth + 1)?).is_some() {
                        return Err(SiteError::Content);
                    }
                    if self.take('}') {
                        break;
                    }
                    if !self.take(',') {
                        return Err(SiteError::Content);
                    }
                }
                Ok(Value::Object(map))
            }
            '[' => {
                self.pop()?;
                let mut items = Vec::new();
                while !self.take(']') {
                    items.push(self.value(depth + 1)?);
                    if self.take(']') {
                        break;
                    }
                    if !self.take(',') {
                        return Err(SiteError::Content);
                    }
                }
                Ok(Value::Array(items))
            }
            '-' | '0'..='9' => {
                let len = self
                    .rest
                    .bytes()
                    .take_while(|c| {
                        c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')
                    })
                    .count();
                let (num, rest) = self.rest.split_at(len);
                self.rest = rest;
                let v: Value = serde_json::from_str(num).map_err(|_| SiteError::Content)?;
                if !v.is_number() {
                    return Err(SiteError::Content);
                }
                Ok(v)
            }
            _ => match self.word()? {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                "null" => Ok(Value::Null),
                _ => Err(SiteError::Content),
            },
        }
    }
}
/// Parse only a literal object inside define(...), never JavaScript expressions.
pub fn parse_amd(text: &str) -> Result<Map<String, Value>, SiteError> {
    if text.len() > MAX_ASSET {
        return Err(SiteError::Size);
    }
    let rest = text
        .trim_start_matches('\u{feff}')
        .trim_start()
        .strip_prefix("define")
        .ok_or(SiteError::Content)?;
    let mut p = Parser { rest, tokens: 0 };
    if !p.take('(') {
        return Err(SiteError::Content);
    }
    let Value::Object(map) = p.value(0)? else {
        return Err(SiteError::Content);
    };
    if !p.take(')') {
        return Err(SiteError::Content);
    }
    p.take(';');
    if !p.rest.trim().is_empty() {
        return Err(SiteError::Content);
    }
    Ok(map)
}
/// Validated index metadata, with bounded numbers of stem and topic chunks.
#[derive(Debug)]
pub struct Metadata {
    /// Number of stem assets.
    pub stem_chunks: usize,
    /// Sorted starting topic identifiers for topic assets.
    pub topic_boundaries: Vec<u64>,
}
impl Metadata {
    /// Parse Search.js.
    pub fn parse(text: &str) -> Result<Self, SiteError> {
        let m = parse_amd(text)?;
        let s = m
            .get("s")
            .and_then(Value::as_array)
            .ok_or(SiteError::Content)?;
        let t = m
            .get("t")
            .and_then(Value::as_array)
            .ok_or(SiteError::Content)?;
        if !(1..=96).contains(&s.len())
            || !s.iter().all(Value::is_string)
            || !(1..=32).contains(&t.len())
        {
            return Err(SiteError::Content);
        }
        let topic_boundaries: Vec<_> = t
            .iter()
            .map(|v| {
                v.as_u64()
                    .filter(|i| *i <= 100_000)
                    .ok_or(SiteError::Content)
            })
            .collect::<Result<_, _>>()?;
        if topic_boundaries.first() != Some(&0)
            || !topic_boundaries.windows(2).all(|w| w.first() < w.last())
        {
            return Err(SiteError::Content);
        }
        Ok(Self {
            stem_chunks: s.len(),
            topic_boundaries,
        })
    }
}
/// Search state holds matching postings only, never a persisted corpus.
pub struct Search {
    words: BTreeMap<String, BTreeSet<u64>>,
    ordered: Vec<String>,
    bytes: usize,
}
impl Search {
    /// Start an exact word AND query of at most 12 distinct words.
    pub fn new(query: &str) -> Result<Self, SiteError> {
        let words: BTreeMap<_, _> = query
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|s| !s.is_empty())
            .map(|s| (s.to_owned(), BTreeSet::new()))
            .collect();
        if words.is_empty() || words.len() > 12 || query.len() > 1024 {
            return Err(SiteError::Content);
        }
        Ok(Self {
            words,
            ordered: rank_words(query).into_iter().take(24).collect(),
            bytes: 0,
        })
    }
    pub(crate) fn budget(&mut self, text: &str) -> Result<(), SiteError> {
        self.bytes = self.bytes.checked_add(text.len()).ok_or(SiteError::Size)?;
        if self.bytes > MAX_INDEX_BYTES {
            return Err(SiteError::Size);
        }
        Ok(())
    }
    /// Accumulate matching postings from a stem asset.
    pub fn add_stem(&mut self, text: &str) -> Result<(), SiteError> {
        self.budget(text)?;
        for variants in parse_amd(text)?.into_values() {
            for (word, ids) in variants.as_object().ok_or(SiteError::Content)? {
                if let Some(out) = self.words.get_mut(&word.to_lowercase()) {
                    for id in ids.as_array().ok_or(SiteError::Content)? {
                        out.insert(
                            id.as_u64()
                                .filter(|i| *i <= 100_000)
                                .ok_or(SiteError::Content)?,
                        );
                    }
                }
            }
        }
        Ok(())
    }
    /// Group matched topic identifiers by chunk.
    pub fn matches(&self, meta: &Metadata) -> BTreeMap<usize, Vec<u64>> {
        let mut result = BTreeMap::<usize, Vec<u64>>::new();
        if let Some(first) = self.words.values().next() {
            for id in first
                .iter()
                .filter(|id| self.words.values().all(|set| set.contains(id)))
            {
                let chunk = meta
                    .topic_boundaries
                    .partition_point(|i| i <= id)
                    .saturating_sub(1);
                result.entry(chunk).or_default().push(*id);
            }
        }
        result
    }
    /// Extract matching topic records, rejecting external or non-document links.
    pub fn topics(
        &mut self,
        site: &Site,
        chunk: usize,
        ids: &[u64],
        text: &str,
    ) -> Result<Vec<(usize, u64, Link)>, SiteError> {
        let base = site.search_asset(&format!("SearchTopic_Chunk{chunk}.js"))?;
        self.topics_at(site, base.as_str(), ids, text)
    }
    /// Decode topics using the actual discovered index asset URL.
    pub fn topics_at(
        &mut self,
        site: &Site,
        base: &str,
        ids: &[u64],
        text: &str,
    ) -> Result<Vec<(usize, u64, Link)>, SiteError> {
        self.budget(text)?;
        let map = parse_amd(text)?;
        let base = site.document(base)?;
        let mut out = Vec::new();
        for id in ids {
            let row = map.get(&id.to_string()).ok_or(SiteError::Content)?;
            let href = row
                .get("u")
                .and_then(Value::as_str)
                .ok_or(SiteError::Content)?;
            let title = row
                .get("t")
                .and_then(Value::as_str)
                .ok_or(SiteError::Content)?;
            let Ok(url) = site.document_link(base.as_str(), href) else {
                continue;
            };
            let path = url.path().to_ascii_lowercase();
            if url.query().is_some() || !(path.ends_with(".htm") || path.ends_with(".html")) {
                continue;
            }
            let filename = url
                .path_segments()
                .and_then(Iterator::last)
                .unwrap_or_default();
            let score = self.metadata_score(title, filename);
            out.push((
                score,
                *id,
                Link {
                    url: url.to_string(),
                    title: title.chars().take(300).collect(),
                },
            ));
        }
        Ok(out)
    }
}
// Ranking normalization is intentionally independent of exact index matching.
fn rank_words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}
fn phrase(words: &[String], query: &[String]) -> bool {
    !query.is_empty() && words.windows(query.len()).any(|w| w == query)
}
impl Search {
    fn metadata_score(&self, title: &str, filename: &str) -> usize {
        let title_words = rank_words(title);
        let file_words = rank_words(&filename.replace("%20", " "));
        let distinct: BTreeSet<_> = self.ordered.iter().collect();
        let title_hits = distinct.iter().filter(|w| title_words.contains(w)).count();
        let file_hits = distinct.iter().filter(|w| file_words.contains(w)).count();
        let adjacent = self
            .ordered
            .windows(2)
            .filter(|w| phrase(&title_words, w))
            .count();
        usize::from(title_words == self.ordered) * 1000
            + usize::from(phrase(&title_words, &self.ordered)) * 180
            + title_hits * 35
            + file_hits * 12
            + adjacent * 20
    }
    // Bounded lexical evidence, not a claim of full-corpus semantic ranking.
    pub(crate) fn body_score(&self, text: &str) -> usize {
        let words: Vec<_> = text
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .take(80_000)
            .map(str::to_owned)
            .collect();
        let distinct: BTreeSet<_> = self.ordered.iter().collect();
        let mut score = 0;
        for term in distinct {
            let count = words.iter().filter(|w| *w == term).take(8).count();
            if count > 0 {
                score += 12 + count * 3;
            }
        }
        score
            + usize::from(phrase(&words, &self.ordered)) * 100
            + self
                .ordered
                .windows(2)
                .filter(|w| phrase(&words, w))
                .count()
                * 25
    }
}

/// Rank metadata, suppress only duplicate URLs and matching microcontent
/// when a full document of the same title is present.
pub(crate) fn ranked_candidates(mut topics: Vec<(usize, u64, Link)>) -> Vec<(usize, u64, Link)> {
    let full_titles: BTreeSet<_> = topics
        .iter()
        .filter(|(_, _, l)| !l.url.to_ascii_lowercase().contains("/microcontent/"))
        .map(|(_, _, l)| rank_words(&l.title).join(" "))
        .collect();
    topics.retain(|(_, _, l)| {
        !l.url.to_ascii_lowercase().contains("/microcontent/")
            || !full_titles.contains(&rank_words(&l.title).join(" "))
    });
    topics.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.2.url.cmp(&b.2.url))
            .then_with(|| a.1.cmp(&b.1))
    });
    let mut seen = BTreeSet::new();
    topics
        .into_iter()
        .filter(|(_, _, link)| seen.insert(link.url.clone()))
        .take(24)
        .collect()
}

/// Sort by lexical metadata relevance, returning up to 20 distinct references.
pub fn ranked(topics: Vec<(usize, u64, Link)>) -> Vec<Link> {
    ranked_candidates(topics)
        .into_iter()
        .take(20)
        .map(|(_, _, link)| link)
        .collect()
}
