//! Read-only HTML extraction. Keep technical content; never execute markup.
use crate::{SiteError, selector};
use ego_tree::iter::Edge;
use scraper::{ElementRef, Html, node::Element};

pub(crate) fn chrome(e: &Element) -> bool {
    matches!(
        e.name(),
        "script" | "style" | "template" | "noscript" | "head" | "nav"
    ) || matches!(
        e.attr("role"),
        Some("navigation" | "search" | "contentinfo")
    ) || e.classes().any(|c| {
        matches!(
            c,
            "MCBreadcrumbsBox"
                | "breadcrumbs"
                | "skip-to-content"
                | "skip-to-main-content"
                | "nav-search"
                | "search-bar"
                | "topic-toolbar"
                | "sidenav-wrapper"
                | "top-bar"
        )
    })
}

pub(crate) fn content_root(html: &Html) -> Result<ElementRef<'_>, SiteError> {
    // Prefer a unique explicit content landmark. Multiple articles/cards are
    // not evidence that the first is the complete document.
    for query in ["#mc-main-content", "[role=main]", "main", "article", "body"] {
        let s = selector(query)?;
        let mut matches = html.select(&s);
        if let Some(root) = matches.next()
            && matches.next().is_none()
        {
            return Ok(root);
        }
    }
    Ok(html.root_element())
}

#[derive(Default)]
struct Writer {
    out: String,
    pending_space: bool,
    pre: usize,
    cells: usize,
}
impl Writer {
    fn space(&mut self) {
        self.pending_space = true;
    }
    fn line(&mut self) {
        self.pending_space = false;
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }
    fn block(&mut self) {
        if self.cells == 0 {
            self.line();
        } else {
            self.space();
        }
    }
    fn text(&mut self, text: &str) {
        if self.pre > 0 {
            self.out.push_str(text);
            return;
        }
        for ch in text.chars() {
            if ch.is_whitespace() {
                self.space();
                continue;
            }
            if self.pending_space && !self.out.is_empty() && !self.out.ends_with(['\n', '\t', ' '])
            {
                self.out.push(' ');
            }
            self.pending_space = false;
            self.out.push(ch);
        }
    }
    fn open(&mut self, e: &Element) {
        match e.name() {
            "pre" => {
                self.line();
                self.pre += 1;
            }
            "br" => self.line(),
            "tr" => self.line(),
            "td" | "th" => {
                self.pending_space = false;
                self.cells += 1;
            }
            "li" => {
                self.block();
                self.text("- ");
            }
            "p" | "div" | "section" | "article" | "main" | "h1" | "h2" | "h3" | "h4" | "h5"
            | "h6" | "ul" | "ol" | "dl" | "dt" | "dd" | "table" | "blockquote" | "figure"
            | "figcaption" | "hr" => self.block(),
            _ => {}
        }
    }
    fn close(&mut self, e: &Element) {
        match e.name() {
            "pre" => {
                self.pre = self.pre.saturating_sub(1);
                self.line();
            }
            "td" | "th" => {
                self.cells = self.cells.saturating_sub(1);
                self.pending_space = false;
                self.out.push('\t');
            }
            "tr" => {
                if self.out.ends_with('\t') {
                    self.out.pop();
                }
                self.line();
            }
            "p" | "div" | "section" | "article" | "main" | "h1" | "h2" | "h3" | "h4" | "h5"
            | "h6" | "ul" | "ol" | "li" | "dl" | "dt" | "dd" | "table" | "blockquote"
            | "figure" | "figcaption" => self.block(),
            _ => {}
        }
    }
}

fn render(root: ElementRef<'_>, fallback: bool) -> String {
    let mut writer = Writer::default();
    let mut skipped = 0_usize;
    for edge in root.traverse() {
        match edge {
            Edge::Open(node) => {
                if skipped > 0 {
                    skipped += 1;
                    continue;
                }
                if let Some(e) = node.value().as_element() {
                    // In a fallback page remove global header chrome only;
                    // headers inside an actual article/main remain content.
                    if chrome(e)
                        || (fallback
                            && matches!(e.name(), "header" | "footer")
                            && !node.ancestors().any(|n| {
                                n.value().as_element().is_some_and(|a| {
                                    matches!(a.name(), "article" | "main" | "section")
                                })
                            }))
                    {
                        skipped = 1;
                    } else if writer.pre == 0 {
                        writer.open(e);
                    } else if e.name() == "br" {
                        writer.out.push('\n');
                    }
                } else if let Some(t) = node.value().as_text() {
                    writer.text(t.as_ref());
                }
            }
            Edge::Close(node) => {
                if skipped > 0 {
                    skipped -= 1;
                    continue;
                }
                if let Some(e) = node.value().as_element()
                    && (writer.pre == 0 || e.name() == "pre")
                {
                    writer.close(e);
                }
            }
        }
    }
    writer.out.trim_matches('\n').to_owned()
}

pub(crate) fn document_text(html: &Html) -> Result<String, SiteError> {
    let root = content_root(html)?;
    let fallback = matches!(root.value().name(), "body" | "html");
    let text = render(root, fallback);
    // Empty landmarks occur in shell pages; retain readable fallback text
    // rather than silently returning an empty document.
    if text.trim().is_empty() && !fallback {
        let s = selector("body")?;
        return Ok(html
            .select(&s)
            .next()
            .map_or(text, |body| render(body, true)));
    }
    Ok(text)
}
