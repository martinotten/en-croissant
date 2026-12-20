// Adapted from GPUI `examples/input.rs` (Apache-2.0, Copyright Zed Industries, Inc.).

use std::ops::Range;

use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, icon_button, tooltip};
use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, Div, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, FocusHandle, Focusable, FontStyle, FontWeight, GlobalElementId, Hsla,
    KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad,
    Pixels, Point, SharedString, Stateful, StrikethroughStyle, Style, StyledText, TextLayout,
    TextRun, TextStyle, UTF16Selection, UnderlineStyle, Window, actions, div, fill, point,
    prelude::*, px, relative, size,
};
use unicode_segmentation::UnicodeSegmentation;

actions!(
    comment,
    [
        Backspace,
        Delete,
        Left,
        Right,
        Up,
        Down,
        SelectLeft,
        SelectRight,
        SelectUp,
        SelectDown,
        SelectAll,
        Home,
        End,
        Enter,
        ToggleBold,
        ToggleItalic,
        ToggleUnderline,
        ToggleStrike,
        ClearFormatting,
        Heading1,
        Heading2,
        Heading3,
        Heading4,
        ToggleBlockquote,
        HorizontalRule,
        ToggleBulletList,
        ToggleOrderedList,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
        Undo,
        Redo,
        ToggleLink,
        Unlink,
        ToggleSourceMode,
    ]
);

const KEY_CONTEXT: &str = "Comment";

/// Registers scoped keybindings for the comment input.
pub fn init(cx: &mut App) {
    let scope = Some(KEY_CONTEXT);
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, scope),
        KeyBinding::new("delete", Delete, scope),
        KeyBinding::new("left", Left, scope),
        KeyBinding::new("right", Right, scope),
        KeyBinding::new("up", Up, scope),
        KeyBinding::new("down", Down, scope),
        KeyBinding::new("shift-left", SelectLeft, scope),
        KeyBinding::new("shift-right", SelectRight, scope),
        KeyBinding::new("shift-up", SelectUp, scope),
        KeyBinding::new("shift-down", SelectDown, scope),
        KeyBinding::new(shortcut!("a"), SelectAll, scope),
        KeyBinding::new(shortcut!("v"), Paste, scope),
        KeyBinding::new(shortcut!("c"), Copy, scope),
        KeyBinding::new(shortcut!("x"), Cut, scope),
        KeyBinding::new(shortcut!("z"), Undo, scope),
        KeyBinding::new(shortcut!("shift-z"), Redo, scope),
        KeyBinding::new("ctrl-y", Redo, scope),
        KeyBinding::new(shortcut!("b"), ToggleBold, scope),
        KeyBinding::new(shortcut!("i"), ToggleItalic, scope),
        KeyBinding::new(shortcut!("u"), ToggleUnderline, scope),
        KeyBinding::new(shortcut!("shift-s"), ToggleStrike, scope),
        KeyBinding::new(shortcut!("shift-x"), ToggleStrike, scope),
        KeyBinding::new(shortcut!("alt-1"), Heading1, scope),
        KeyBinding::new(shortcut!("alt-2"), Heading2, scope),
        KeyBinding::new(shortcut!("alt-3"), Heading3, scope),
        KeyBinding::new(shortcut!("alt-4"), Heading4, scope),
        KeyBinding::new(shortcut!("shift-7"), ToggleOrderedList, scope),
        KeyBinding::new(shortcut!("shift-8"), ToggleBulletList, scope),
        KeyBinding::new(shortcut!("shift-b"), ToggleBlockquote, scope),
        KeyBinding::new(shortcut!("k"), ToggleLink, scope),
        KeyBinding::new(shortcut!("shift-k"), Unlink, scope),
        KeyBinding::new("home", Home, scope),
        KeyBinding::new("end", End, scope),
        KeyBinding::new("enter", Enter, scope),
        KeyBinding::new("shift-enter", Enter, scope),
        KeyBinding::new("ctrl-cmd-space", ShowCharacterPalette, scope),
    ]);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SpanStyle {
    bold: bool,
    italic: bool,
    link: bool,
    underline: bool,
    strike: bool,
    marker: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StyledSpan {
    range: Range<usize>,
    style: SpanStyle,
}

fn push_span(spans: &mut Vec<StyledSpan>, range: Range<usize>, style: SpanStyle) {
    if range.is_empty() {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.range.end == range.start
        && last.style == style
    {
        last.range.end = range.end;
        return;
    }
    spans.push(StyledSpan { range, style });
}

fn find_marker_closer(text: &str, from: usize, end: usize, marker: &str) -> Option<usize> {
    if from >= end {
        return None;
    }
    text[from..end].find(marker).map(|offset| from + offset)
}

fn find_italic_closer(text: &str, from: usize, end: usize) -> Option<usize> {
    let mut i = from;
    while i < end {
        if text[i..end].starts_with("**") {
            i += 2;
            continue;
        }
        if text[i..end].starts_with('*') {
            return Some(i);
        }
        let ch = text[i..end].chars().next()?;
        i += ch.len_utf8();
    }
    None
}

/// Finds a Markdown link `[label](url)` starting at `start`. Returns
/// `(label_start, label_end, link_end)` byte offsets.
fn link_parts(text: &str, start: usize, end: usize) -> Option<(usize, usize, usize)> {
    if !text[start..end].starts_with('[') {
        return None;
    }
    let label_start = start + 1;
    let close_label = text[label_start..end].find("](")? + label_start;
    if close_label == label_start {
        return None;
    }
    let url_start = close_label + 2;
    let close_paren = text[url_start..end].find(')')? + url_start;
    if close_paren == url_start {
        return None;
    }
    Some((label_start, close_label, close_paren + 1))
}

fn parse_spans(
    text: &str,
    start: usize,
    end: usize,
    style: SpanStyle,
    spans: &mut Vec<StyledSpan>,
) {
    let mut i = start;
    let mut plain_start = start;
    while i < end {
        let rest = &text[i..end];
        if rest.starts_with('[')
            && let Some((label_start, close_label, link_end)) = link_parts(text, i, end)
        {
            push_span(spans, plain_start..i, style);
            let marker_style = SpanStyle {
                marker: true,
                ..SpanStyle::default()
            };
            push_span(spans, i..label_start, marker_style);
            parse_spans(
                text,
                label_start,
                close_label,
                SpanStyle {
                    bold: style.bold,
                    italic: style.italic,
                    link: true,
                    underline: true,
                    strike: style.strike,
                    marker: false,
                },
                spans,
            );
            push_span(spans, close_label..link_end, marker_style);
            i = link_end;
            plain_start = i;
            continue;
        }
        if rest.starts_with("++")
            && let Some(close) = find_marker_closer(text, i + 2, end, "++")
            && close > i + 2
        {
            push_span(spans, plain_start..i, style);
            let marker_style = SpanStyle {
                marker: true,
                ..SpanStyle::default()
            };
            push_span(spans, i..i + 2, marker_style);
            parse_spans(
                text,
                i + 2,
                close,
                SpanStyle {
                    bold: style.bold,
                    italic: style.italic,
                    link: style.link,
                    underline: true,
                    strike: style.strike,
                    marker: false,
                },
                spans,
            );
            push_span(spans, close..close + 2, marker_style);
            i = close + 2;
            plain_start = i;
            continue;
        }
        if rest.starts_with("~~")
            && let Some(close) = find_marker_closer(text, i + 2, end, "~~")
            && close > i + 2
        {
            push_span(spans, plain_start..i, style);
            let marker_style = SpanStyle {
                marker: true,
                ..SpanStyle::default()
            };
            push_span(spans, i..i + 2, marker_style);
            parse_spans(
                text,
                i + 2,
                close,
                SpanStyle {
                    strike: true,
                    ..style
                },
                spans,
            );
            push_span(spans, close..close + 2, marker_style);
            i = close + 2;
            plain_start = i;
            continue;
        }
        let opener = if rest.starts_with("***") {
            find_marker_closer(text, i + 3, end, "***").map(|close| {
                (
                    3,
                    close,
                    SpanStyle {
                        bold: true,
                        italic: true,
                        strike: style.strike,
                        ..SpanStyle::default()
                    },
                )
            })
        } else if rest.starts_with("**") {
            find_marker_closer(text, i + 2, end, "**").map(|close| {
                (
                    2,
                    close,
                    SpanStyle {
                        bold: true,
                        italic: false,
                        strike: style.strike,
                        ..SpanStyle::default()
                    },
                )
            })
        } else if rest.starts_with('*') {
            find_italic_closer(text, i + 1, end).map(|close| {
                (
                    1,
                    close,
                    SpanStyle {
                        bold: false,
                        italic: true,
                        strike: style.strike,
                        ..SpanStyle::default()
                    },
                )
            })
        } else {
            None
        };

        if let Some((open_len, close, inner_style)) = opener
            && close > i + open_len
        {
            push_span(spans, plain_start..i, style);
            let marker_style = SpanStyle {
                marker: true,
                ..SpanStyle::default()
            };
            push_span(spans, i..i + open_len, marker_style);
            parse_spans(
                text,
                i + open_len,
                close,
                SpanStyle {
                    bold: style.bold || inner_style.bold,
                    italic: style.italic || inner_style.italic,
                    link: style.link,
                    underline: style.underline,
                    strike: style.strike || inner_style.strike,
                    marker: false,
                },
                spans,
            );
            push_span(spans, close..close + open_len, marker_style);
            i = close + open_len;
            plain_start = i;
            continue;
        }

        let ch = text[i..end].chars().next().unwrap();
        i += ch.len_utf8();
    }

    push_span(spans, plain_start..end, style);
}

fn styled_spans(text: &str) -> Vec<StyledSpan> {
    let mut spans = Vec::new();
    parse_spans(text, 0, text.len(), SpanStyle::default(), &mut spans);
    spans
}

fn normalize_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    let mut normalized = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            normalized.push('\n');
        } else {
            normalized.push(ch);
        }
    }
    normalized
}

// ---------------------------------------------------------------------------
// Markdown model, Tiptap-compatible serializer and rich live rendering.
//
// React's AnnotationEditor uses `@tiptap/markdown` 3.32 with StarterKit +
// Underline. Its serializer writes atomic block documents separated by blank
// lines, prefixes headings (`# `), quotes (`> `), bullet items (`- `), ordered
// items (`1. `), rules (`---`), uses `**`, `*`, `++`, `~~` marks and escapes
// markdown punctuation (`\` ` * _ [ ] ~) plus HTML entity characters (`& < >`)
// in text. The functions below mirror those conventions for toolbar edits,
// fixtures and read-only/rich preview rendering.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum InlineNode {
    Text(String),
    HardBreak,
    Bold(Vec<InlineNode>),
    Italic(Vec<InlineNode>),
    Underline(Vec<InlineNode>),
    Strike(Vec<InlineNode>),
    Link {
        href: String,
        title: Option<String>,
        children: Vec<InlineNode>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MarkdownListItem {
    blocks: Vec<MarkdownBlock>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MarkdownBlock {
    Paragraph(Vec<InlineNode>),
    Heading {
        level: u8,
        content: Vec<InlineNode>,
    },
    BulletList(Vec<MarkdownListItem>),
    OrderedList {
        start: u32,
        items: Vec<MarkdownListItem>,
    },
    Blockquote(Vec<MarkdownBlock>),
    HorizontalRule,
}

fn push_inline_text(nodes: &mut Vec<InlineNode>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(InlineNode::Text(last)) = nodes.last_mut() {
        last.push_str(text);
    } else {
        nodes.push(InlineNode::Text(text.to_string()));
    }
}

fn decode_html_entity_at(src: &str, index: usize) -> Option<(char, usize)> {
    let rest = &src[index..];
    if !rest.starts_with('&') {
        return None;
    }
    let end = rest.find(';')?;
    if end > 12 {
        return None;
    }
    let entity = &rest[1..end];
    let ch = match entity {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            char::from_u32(u32::from_str_radix(&entity[2..], 16).ok()?)?
        }
        _ if entity.starts_with('#') => char::from_u32(entity[1..].parse::<u32>().ok()?)?,
        _ => return None,
    };
    Some((ch, end + 1))
}

fn parse_link_destination(destination: &str) -> (String, Option<String>) {
    let trimmed = destination.trim();
    if let Some(quote) = trimmed.rfind(" \"")
        && trimmed.ends_with('"')
        && quote + 2 < trimmed.len()
    {
        return (
            trimmed[..quote].trim().to_string(),
            Some(trimmed[quote + 2..trimmed.len() - 1].to_string()),
        );
    }
    (trimmed.to_string(), None)
}

fn parse_inlines(src: &str) -> Vec<InlineNode> {
    parse_inlines_range(src, 0, src.len())
}

fn parse_inlines_range(src: &str, start: usize, end: usize) -> Vec<InlineNode> {
    let mut nodes = Vec::new();
    let mut i = start;
    while i < end {
        let rest = &src[i..end];
        if rest.starts_with('\\')
            && let Some(ch) = rest[1..].chars().next()
            && ch.is_ascii_punctuation()
        {
            push_inline_text(&mut nodes, &ch.to_string());
            i += 1 + ch.len_utf8();
            continue;
        }
        if rest.starts_with('&')
            && let Some((ch, consumed)) = decode_html_entity_at(src, i)
            && i + consumed <= end
        {
            push_inline_text(&mut nodes, &ch.to_string());
            i += consumed;
            continue;
        }
        if rest.starts_with("++")
            && let Some(close) = find_marker_closer(src, i + 2, end, "++")
            && close > i + 2
        {
            nodes.push(InlineNode::Underline(parse_inlines_range(
                src,
                i + 2,
                close,
            )));
            i = close + 2;
            continue;
        }
        if rest.starts_with("~~")
            && let Some(close) = find_marker_closer(src, i + 2, end, "~~")
            && close > i + 2
        {
            nodes.push(InlineNode::Strike(parse_inlines_range(src, i + 2, close)));
            i = close + 2;
            continue;
        }
        if rest.starts_with("***")
            && let Some(close) = find_marker_closer(src, i + 3, end, "***")
            && close > i + 3
        {
            nodes.push(InlineNode::Bold(vec![InlineNode::Italic(
                parse_inlines_range(src, i + 3, close),
            )]));
            i = close + 3;
            continue;
        }
        if rest.starts_with("**")
            && let Some(close) = find_marker_closer(src, i + 2, end, "**")
            && close > i + 2
        {
            nodes.push(InlineNode::Bold(parse_inlines_range(src, i + 2, close)));
            i = close + 2;
            continue;
        }
        if rest.starts_with('*')
            && let Some(close) = find_italic_closer(src, i + 1, end)
            && close > i + 1
        {
            nodes.push(InlineNode::Italic(parse_inlines_range(src, i + 1, close)));
            i = close + 1;
            continue;
        }
        if rest.starts_with('[')
            && let Some((label_start, close_label, link_end)) = link_parts(src, i, end)
        {
            let (href, title) = parse_link_destination(&src[close_label + 2..link_end - 1]);
            nodes.push(InlineNode::Link {
                href,
                title,
                children: parse_inlines_range(src, label_start, close_label),
            });
            i = link_end;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        push_inline_text(&mut nodes, &ch.to_string());
        i += ch.len_utf8();
    }
    nodes
}

fn escape_markdown_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '~' => {
                output.push('\\');
                output.push(ch);
            }
            _ => output.push(ch),
        }
    }
    output
}

fn serialize_inlines(nodes: &[InlineNode]) -> String {
    let mut output = String::new();
    for node in nodes {
        match node {
            InlineNode::Text(text) => output.push_str(&escape_markdown_text(text)),
            InlineNode::HardBreak => output.push_str("  \n"),
            InlineNode::Bold(children) => {
                output.push_str("**");
                output.push_str(&serialize_inlines(children));
                output.push_str("**");
            }
            InlineNode::Italic(children) => {
                output.push('*');
                output.push_str(&serialize_inlines(children));
                output.push('*');
            }
            InlineNode::Underline(children) => {
                output.push_str("++");
                output.push_str(&serialize_inlines(children));
                output.push_str("++");
            }
            InlineNode::Strike(children) => {
                output.push_str("~~");
                output.push_str(&serialize_inlines(children));
                output.push_str("~~");
            }
            InlineNode::Link {
                href,
                title,
                children,
            } => {
                output.push('[');
                output.push_str(&serialize_inlines(children));
                output.push_str("](");
                output.push_str(href);
                if let Some(title) = title {
                    output.push_str(" \"");
                    output.push_str(title);
                    output.push('"');
                }
                output.push(')');
            }
        }
    }
    output
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|byte| *byte == b' ').count()
}

fn is_horizontal_rule(line: &str) -> bool {
    let trimmed = line.trim();
    let chars: Vec<char> = trimmed.chars().filter(|ch| !ch.is_whitespace()).collect();
    chars.len() >= 3
        && matches!(chars[0], '-' | '*' | '_')
        && chars.iter().all(|ch| *ch == chars[0])
}

fn heading_parts(line: &str) -> Option<(u8, usize, &str)> {
    let indent = leading_spaces(line);
    if indent > 3 {
        return None;
    }
    let rest = &line[indent..];
    let hashes = rest.bytes().take_while(|byte| *byte == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let after = &rest[hashes..];
    if !(after.is_empty() || after.starts_with(' ') || after.starts_with('\t')) {
        return None;
    }
    let spaces = after
        .bytes()
        .take_while(|byte| *byte == b' ' || *byte == b'\t')
        .count();
    let content_start = indent + hashes + spaces;
    Some((hashes as u8, content_start, &line[content_start..]))
}

fn quote_line_inner(line: &str) -> Option<&str> {
    let indent = leading_spaces(line);
    if indent > 3 || !line[indent..].starts_with('>') {
        return None;
    }
    let rest = &line[indent + 1..];
    Some(rest.strip_prefix(' ').unwrap_or(rest))
}

#[derive(Clone, Debug)]
struct ListMarkerInfo {
    indent: usize,
    ordered: bool,
    number: u32,
    text: String,
}

fn parse_list_marker(line: &str) -> Option<ListMarkerInfo> {
    let indent = leading_spaces(line);
    let rest = &line[indent..];
    if let Some(first) = rest.chars().next()
        && matches!(first, '-' | '+' | '*')
        && rest[1..].starts_with([' ', '\t'])
    {
        let text = rest[1..].strip_prefix([' ', '\t']).unwrap_or(&rest[1..]);
        return Some(ListMarkerInfo {
            indent,
            ordered: false,
            number: 0,
            text: text.trim().to_string(),
        });
    }
    let digits = rest
        .bytes()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits > 0 && digits + 1 < rest.len() {
        let delimiter = rest.as_bytes()[digits];
        if matches!(delimiter, b'.' | b')') && rest[digits + 1..].starts_with([' ', '\t']) {
            let number = rest[..digits].parse::<u32>().unwrap_or(1).max(1);
            let after = &rest[digits + 1..];
            let text = after.strip_prefix([' ', '\t']).unwrap_or(after);
            return Some(ListMarkerInfo {
                indent,
                ordered: true,
                number,
                text: text.trim().to_string(),
            });
        }
    }
    None
}

fn starts_block(line: &str) -> bool {
    heading_parts(line).is_some()
        || quote_line_inner(line).is_some()
        || is_horizontal_rule(line)
        || parse_list_marker(line).is_some()
}

fn parse_paragraph_lines(lines: &[&str]) -> MarkdownBlock {
    let mut content = Vec::new();
    let mut previous_hard_break = false;
    for (index, line) in lines.iter().enumerate() {
        if index > 0 && !previous_hard_break {
            push_inline_text(&mut content, "\n");
        }
        if let Some(stripped) = line.strip_suffix("  ") {
            content.extend(parse_inlines(stripped));
            content.push(InlineNode::HardBreak);
            previous_hard_break = true;
        } else {
            content.extend(parse_inlines(line));
            previous_hard_break = false;
        }
    }
    MarkdownBlock::Paragraph(content)
}

fn parse_list_block(
    lines: &[String],
    start: usize,
    base_indent: usize,
    ordered: bool,
) -> Option<(MarkdownBlock, usize)> {
    let mut items: Vec<MarkdownListItem> = Vec::new();
    let mut list_start = 1u32;
    let mut i = start;
    while i < lines.len() {
        if lines[i].trim().is_empty() {
            break;
        }
        let Some(marker) = parse_list_marker(&lines[i]) else {
            break;
        };
        if marker.indent != base_indent || marker.ordered != ordered {
            break;
        }
        if items.is_empty() {
            list_start = marker.number;
        }
        let mut blocks = vec![MarkdownBlock::Paragraph(parse_inlines(&marker.text))];
        i += 1;
        let child_start = i;
        while i < lines.len() {
            if lines[i].trim().is_empty() {
                if i + 1 < lines.len() && leading_spaces(&lines[i + 1]) > base_indent {
                    i += 1;
                    continue;
                }
                break;
            }
            if leading_spaces(&lines[i]) > base_indent {
                i += 1;
            } else {
                break;
            }
        }
        if i > child_start {
            let min_indent = lines[child_start..i]
                .iter()
                .filter(|line| !line.trim().is_empty())
                .map(|line| leading_spaces(line))
                .min()
                .unwrap_or(base_indent + 1);
            let dedented: Vec<String> = lines[child_start..i]
                .iter()
                .map(|line| {
                    if line.trim().is_empty() {
                        String::new()
                    } else {
                        line[min_indent.min(line.len())..].to_string()
                    }
                })
                .collect();
            blocks.extend(parse_blocks(&dedented));
        }
        items.push(MarkdownListItem { blocks });
    }
    if items.is_empty() {
        None
    } else if ordered {
        Some((
            MarkdownBlock::OrderedList {
                start: list_start,
                items,
            },
            i,
        ))
    } else {
        Some((MarkdownBlock::BulletList(items), i))
    }
}

fn parse_blocks(lines: &[String]) -> Vec<MarkdownBlock> {
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim().is_empty() {
            i += 1;
            continue;
        }
        if quote_line_inner(&lines[i]).is_some() {
            let mut inner = Vec::new();
            while i < lines.len() {
                let Some(content) = quote_line_inner(&lines[i]) else {
                    break;
                };
                inner.push(content.to_string());
                i += 1;
            }
            blocks.push(MarkdownBlock::Blockquote(parse_blocks(&inner)));
            continue;
        }
        if let Some((level, content_start, content)) = heading_parts(&lines[i]) {
            blocks.push(MarkdownBlock::Heading {
                level,
                content: parse_inlines(content),
            });
            let _ = content_start;
            i += 1;
            continue;
        }
        if is_horizontal_rule(&lines[i]) {
            blocks.push(MarkdownBlock::HorizontalRule);
            i += 1;
            continue;
        }
        if let Some(marker) = parse_list_marker(&lines[i])
            && let Some((block, next)) = parse_list_block(lines, i, marker.indent, marker.ordered)
        {
            blocks.push(block);
            i = next;
            continue;
        }
        let mut paragraph_lines = Vec::new();
        while i < lines.len() && !lines[i].trim().is_empty() && !starts_block(&lines[i]) {
            paragraph_lines.push(lines[i].as_str());
            i += 1;
        }
        if paragraph_lines.is_empty() {
            i += 1;
            continue;
        }
        blocks.push(parse_paragraph_lines(&paragraph_lines));
    }
    blocks
}

fn render_list_item(item: &MarkdownListItem, prefix: &str, indent_width: usize) -> String {
    let mut output = String::new();
    let mut rendered_any = false;
    for (index, block) in item.blocks.iter().enumerate() {
        if index == 0 {
            output.push_str(prefix);
            match block {
                MarkdownBlock::Paragraph(content) => output.push_str(&serialize_inlines(content)),
                other => output.push_str(&serialize_block(other)),
            }
            rendered_any = true;
        } else {
            let rendered = serialize_block(block);
            let indent = " ".repeat(indent_width);
            let indented = rendered
                .split('\n')
                .map(|line| format!("{indent}{line}"))
                .collect::<Vec<_>>()
                .join("\n");
            if matches!(block, MarkdownBlock::Paragraph(_)) {
                output.push_str("\n\n");
            } else {
                output.push('\n');
            }
            output.push_str(&indented);
            rendered_any = true;
        }
    }
    if !rendered_any {
        output.push_str(prefix.trim_end());
    }
    output
}

fn serialize_block(block: &MarkdownBlock) -> String {
    match block {
        MarkdownBlock::Paragraph(content) => serialize_inlines(content),
        MarkdownBlock::Heading { level, content } => {
            if content.is_empty() {
                String::new()
            } else {
                format!(
                    "{} {}",
                    "#".repeat((*level).clamp(1, 6) as usize),
                    serialize_inlines(content)
                )
            }
        }
        MarkdownBlock::BulletList(items) => items
            .iter()
            .map(|item| render_list_item(item, "- ", 2))
            .collect::<Vec<_>>()
            .join("\n"),
        MarkdownBlock::OrderedList { start, items } => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let prefix = format!("{}. ", start.saturating_add(index as u32));
                let width = prefix.chars().count();
                render_list_item(item, &prefix, width)
            })
            .collect::<Vec<_>>()
            .join("\n"),
        MarkdownBlock::Blockquote(blocks) => blocks
            .iter()
            .map(|block| {
                serialize_block(block)
                    .split('\n')
                    .map(|line| {
                        if line.trim().is_empty() {
                            ">".to_string()
                        } else {
                            format!("> {line}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .collect::<Vec<_>>()
            .join("\n>\n"),
        MarkdownBlock::HorizontalRule => "---".to_string(),
    }
}

/// Serializes Markdown with the same conventions as React's Tiptap
/// `@tiptap/markdown` 3.32 serializer configured by `AnnotationEditor`.
pub(crate) fn serialize_markdown(markdown: &str) -> String {
    let normalized = normalize_newlines(markdown);
    let lines: Vec<String> = normalized.split('\n').map(str::to_string).collect();
    let blocks = parse_blocks(&lines);
    let output = blocks
        .iter()
        .map(serialize_block)
        .collect::<Vec<_>>()
        .join("\n\n");
    if output
        .replace("&nbsp;", "")
        .replace('\u{a0}', "")
        .trim()
        .is_empty()
    {
        String::new()
    } else {
        output
    }
}

fn heading_scale(level: u8) -> f32 {
    match level {
        1 => 1.6,
        2 => 1.4,
        3 => 1.22,
        _ => 1.1,
    }
}

#[derive(Clone, Debug)]
struct RichLine {
    display: String,
    spans: Vec<StyledSpan>,
    font_size: f32,
    line_height: f32,
    quote_depth: u8,
    rule: bool,
}

fn append_inline_nodes(
    nodes: &[InlineNode],
    style: SpanStyle,
    display: &mut String,
    spans: &mut Vec<StyledSpan>,
) {
    for node in nodes {
        match node {
            InlineNode::Text(text) => {
                let start = display.len();
                display.push_str(text);
                push_span(spans, start..display.len(), style);
            }
            InlineNode::HardBreak => {
                let start = display.len();
                display.push(' ');
                push_span(spans, start..display.len(), style);
            }
            InlineNode::Bold(children) => append_inline_nodes(
                children,
                SpanStyle {
                    bold: true,
                    ..style
                },
                display,
                spans,
            ),
            InlineNode::Italic(children) => append_inline_nodes(
                children,
                SpanStyle {
                    italic: true,
                    ..style
                },
                display,
                spans,
            ),
            InlineNode::Underline(children) => append_inline_nodes(
                children,
                SpanStyle {
                    underline: true,
                    ..style
                },
                display,
                spans,
            ),
            InlineNode::Strike(children) => append_inline_nodes(
                children,
                SpanStyle {
                    strike: true,
                    ..style
                },
                display,
                spans,
            ),
            InlineNode::Link { children, .. } => append_inline_nodes(
                children,
                SpanStyle {
                    link: true,
                    underline: true,
                    ..style
                },
                display,
                spans,
            ),
        }
    }
}

fn append_plain_display(
    display: &mut String,
    spans: &mut Vec<StyledSpan>,
    text: &str,
    style: SpanStyle,
) {
    let start = display.len();
    display.push_str(text);
    push_span(spans, start..display.len(), style);
}

#[derive(Clone, Debug)]
enum LineBlock {
    None,
    Heading {
        level: u8,
        marker: Range<usize>,
    },
    Bullet {
        marker: Range<usize>,
        separator: Range<usize>,
    },
    Ordered {
        marker: Range<usize>,
        separator: Range<usize>,
    },
    HorizontalRule,
}

#[derive(Clone, Debug)]
struct LineMeta {
    quote_ranges: Vec<Range<usize>>,
    quote_depth: u8,
    leading: Range<usize>,
    block: LineBlock,
    content_start: usize,
}

fn parse_line_meta(line: &str) -> LineMeta {
    let mut quote_ranges = Vec::new();
    let mut pos = 0usize;
    loop {
        let mut p = pos;
        let spaces = line[p..].bytes().take_while(|byte| *byte == b' ').count();
        if spaces > 3 {
            break;
        }
        p += spaces;
        if line.as_bytes().get(p) != Some(&b'>') {
            break;
        }
        let mut end = p + 1;
        if line.as_bytes().get(end) == Some(&b' ') {
            end += 1;
        }
        quote_ranges.push(pos..end);
        pos = end;
    }
    let quote_depth = quote_ranges.len().min(u8::MAX as usize) as u8;
    let leading_len = line[pos..]
        .bytes()
        .take_while(|byte| *byte == b' ' || *byte == b'\t')
        .count();
    let leading = pos..pos + leading_len;
    let rest_start = leading.end;
    let rest = &line[rest_start..];

    let block = if is_horizontal_rule(rest) {
        LineBlock::HorizontalRule
    } else if let Some((level, content_start, _)) = heading_parts(&line[leading.start..]) {
        LineBlock::Heading {
            level,
            marker: leading.start..leading.start + content_start,
        }
    } else if let Some(first) = rest.chars().next()
        && matches!(first, '-' | '+' | '*')
        && rest[1..].starts_with([' ', '\t'])
    {
        let separator_len = rest[1..]
            .bytes()
            .take_while(|byte| *byte == b' ' || *byte == b'\t')
            .count()
            .max(1)
            .min(rest.len() - 1);
        LineBlock::Bullet {
            marker: rest_start..rest_start + 1,
            separator: rest_start + 1..rest_start + 1 + separator_len,
        }
    } else {
        let digits = rest
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits > 0 && digits + 1 < rest.len() {
            let delimiter = rest.as_bytes()[digits];
            if matches!(delimiter, b'.' | b')') && rest[digits + 1..].starts_with([' ', '\t']) {
                let marker_end = rest_start + digits + 1;
                let separator_len = line[marker_end..]
                    .bytes()
                    .take_while(|byte| *byte == b' ' || *byte == b'\t')
                    .count()
                    .max(1)
                    .min(line.len() - marker_end);
                LineBlock::Ordered {
                    marker: rest_start..marker_end,
                    separator: marker_end..marker_end + separator_len,
                }
            } else {
                LineBlock::None
            }
        } else {
            LineBlock::None
        }
    };
    let content_start = match &block {
        LineBlock::None => leading.end,
        LineBlock::Heading { marker, .. } => marker.end,
        LineBlock::Bullet { separator, .. } | LineBlock::Ordered { separator, .. } => separator.end,
        LineBlock::HorizontalRule => line.len(),
    };
    LineMeta {
        quote_ranges,
        quote_depth,
        leading,
        block,
        content_start,
    }
}

fn build_rich_lines(text: &str) -> Vec<RichLine> {
    let normalized = normalize_newlines(text);
    let source_lines: Vec<&str> = normalized.split('\n').collect();
    let mut rich_lines = Vec::with_capacity(source_lines.len());
    for line in source_lines {
        if line.is_empty() {
            continue;
        }
        let meta = parse_line_meta(line);
        let base_style = SpanStyle::default();
        if matches!(meta.block, LineBlock::HorizontalRule) {
            let base_height = theme::scaled_font(22.0);
            rich_lines.push(RichLine {
                display: String::new(),
                spans: Vec::new(),
                font_size: theme::scaled_font(14.0),
                line_height: base_height,
                quote_depth: meta.quote_depth,
                rule: true,
            });
            continue;
        }
        let mut display = String::new();
        let mut spans = Vec::new();
        if !meta.leading.is_empty() {
            append_plain_display(
                &mut display,
                &mut spans,
                &line[meta.leading.clone()],
                base_style,
            );
        }
        let mut scale = 1.0f32;
        let mut content_style = base_style;
        let mut content_start = meta.content_start;
        match &meta.block {
            LineBlock::Heading { level, .. } => {
                scale = heading_scale(*level);
                content_style.bold = true;
            }
            LineBlock::Bullet { marker, separator } => {
                append_plain_display(&mut display, &mut spans, "•", SpanStyle::default());
                append_plain_display(
                    &mut display,
                    &mut spans,
                    &line[separator.clone()],
                    SpanStyle::default(),
                );
                let _ = marker;
                content_start = separator.end;
            }
            LineBlock::Ordered { marker, separator } => {
                append_plain_display(
                    &mut display,
                    &mut spans,
                    &line[marker.clone()],
                    SpanStyle {
                        bold: true,
                        ..SpanStyle::default()
                    },
                );
                append_plain_display(
                    &mut display,
                    &mut spans,
                    &line[separator.clone()],
                    SpanStyle::default(),
                );
                content_start = separator.end;
            }
            LineBlock::None => {}
            LineBlock::HorizontalRule => {}
        }
        if content_start <= line.len() {
            let nodes = parse_inlines(&line[content_start..]);
            append_inline_nodes(&nodes, content_style, &mut display, &mut spans);
        }
        let base_size = theme::scaled_font(14.0);
        let base_height = theme::scaled_font(22.0);
        rich_lines.push(RichLine {
            display,
            spans,
            font_size: base_size * scale,
            line_height: base_height * scale.max(1.0),
            quote_depth: meta.quote_depth,
            rule: false,
        });
    }
    rich_lines
}

fn render_rich_lines(lines: &[RichLine], base_color: Hsla, family: &SharedString) -> Div {
    let mut column = div().flex().flex_col().w_full().min_w_0();
    for line in lines {
        if line.rule {
            column = column.child(
                div()
                    .w_full()
                    .min_w_0()
                    .h(px(line.line_height))
                    .flex()
                    .items_center()
                    .child(div().h(px(1.)).w_full().bg(theme::border())),
            );
            continue;
        }
        let mut row = div()
            .flex()
            .w_full()
            .min_w_0()
            .min_h(px(line.line_height))
            .items_start();
        if line.quote_depth > 0 {
            row = row
                .pl(px(theme::scaled_font(10.) * line.quote_depth as f32))
                .border_l_2()
                .border_color(theme::border());
        }
        let mut text_div = div()
            .w_full()
            .min_w_0()
            .text_size(px(line.font_size))
            .line_height(px(line.line_height))
            .text_color(base_color);
        if !line.display.is_empty() {
            let runs = build_runs_for_spans(
                &line.display,
                &line.spans,
                &TextStyle::default(),
                base_color,
                None,
                family,
            );
            text_div = text_div
                .child(StyledText::new(SharedString::from(line.display.clone())).with_runs(runs));
        }
        column = column.child(row.child(text_div));
    }
    column
}

pub(crate) fn markdown_text(text: impl Into<SharedString>, cx: &App) -> Div {
    let text = text.into();
    let family = crate::fonts::ui_font_family(cx);
    let base_color: Hsla = theme::text().into();
    render_rich_lines(&build_rich_lines(text.as_ref()), base_color, &family)
}

fn adjacent_stars_before(text: &str, pos: usize) -> usize {
    text.as_bytes()[..pos]
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'*')
        .count()
}

fn adjacent_stars_after(text: &str, pos: usize) -> usize {
    text.as_bytes()[pos..]
        .iter()
        .take_while(|&&byte| byte == b'*')
        .count()
}

fn toggle_markers(text: &str, selected: Range<usize>, bold: bool) -> (String, Range<usize>) {
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    let marker = if bold { "**" } else { "*" };
    let marker_len = marker.len();

    if start == end {
        let mut updated = String::with_capacity(text.len() + marker_len * 2);
        updated.push_str(&text[..start]);
        updated.push_str(marker);
        updated.push_str(marker);
        updated.push_str(&text[start..]);
        let cursor = start + marker_len;
        return (updated, cursor..cursor);
    }

    let before = &text[..start];
    let selected_text = &text[start..end];
    let after = &text[end..];

    let has_outside = if bold {
        adjacent_stars_before(text, start) >= 2 && adjacent_stars_after(text, end) >= 2
    } else {
        let before_count = adjacent_stars_before(text, start);
        let after_count = adjacent_stars_after(text, end);
        (before_count == 1 && after_count == 1) || (before_count == 3 && after_count == 3)
    };

    if has_outside {
        let mut updated = String::with_capacity(text.len().saturating_sub(marker_len * 2));
        updated.push_str(&text[..start - marker_len]);
        updated.push_str(selected_text);
        updated.push_str(&text[end + marker_len..]);
        return (updated, (start - marker_len)..(end - marker_len));
    }

    let selected_wrapped = selected_text.len() >= marker_len * 2
        && selected_text.starts_with(marker)
        && selected_text.ends_with(marker)
        && (bold || (!selected_text.starts_with("**") && !selected_text.ends_with("**")));
    if selected_wrapped {
        let mut updated = String::with_capacity(text.len().saturating_sub(marker_len * 2));
        updated.push_str(before);
        updated.push_str(&selected_text[marker_len..selected_text.len() - marker_len]);
        updated.push_str(after);
        return (updated, start..end - marker_len * 2);
    }

    let mut updated = String::with_capacity(text.len() + marker_len * 2);
    updated.push_str(before);
    updated.push_str(marker);
    updated.push_str(selected_text);
    updated.push_str(marker);
    updated.push_str(after);
    (updated, (start + marker_len)..(end + marker_len))
}

fn toggle_link_markdown(text: &str, selected: Range<usize>, url: &str) -> (String, Range<usize>) {
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    let before = &text[..start];
    let selected_text = &text[start..end];
    let after = &text[end..];
    let url = {
        let url = url.trim();
        if url.starts_with("http://") || url.starts_with("https://") {
            url
        } else {
            "https://example.com"
        }
    };

    if start == end {
        let insertion = format!("[text]({url})");
        let mut updated = String::with_capacity(text.len() + insertion.len());
        updated.push_str(before);
        updated.push_str(&insertion);
        updated.push_str(after);
        return (updated, start + 1..start + 5);
    }

    if let Some((label_start, label_end, link_end)) =
        link_parts(selected_text, 0, selected_text.len())
        && link_end == selected_text.len()
    {
        let label = &selected_text[label_start..label_end];
        let mut updated =
            String::with_capacity(text.len().saturating_sub(selected_text.len() - label.len()));
        updated.push_str(before);
        updated.push_str(label);
        updated.push_str(after);
        return (updated, start..start + label.len());
    }

    let insertion = format!("[{selected_text}]({url})");
    let mut updated = String::with_capacity(text.len() + insertion.len());
    updated.push_str(before);
    updated.push_str(&insertion);
    updated.push_str(after);
    let url_start = start + selected_text.len() + 3;
    (updated, url_start..url_start + url.len())
}

fn visible_markdown(text: &str) -> (String, Vec<StyledSpan>, Vec<usize>) {
    let spans = styled_spans(text);
    let mut visible = String::new();
    let mut visible_spans = Vec::new();
    let mut source_offsets = Vec::new();
    for span in spans {
        if span.style.marker {
            continue;
        }
        if source_offsets.is_empty() {
            source_offsets.push(span.range.start);
        } else if let Some(last) = source_offsets.last_mut() {
            *last = span.range.start;
        }
        let source = &text[span.range.clone()];
        let visible_start = visible.len();
        visible.push_str(source);
        let visible_end = visible.len();
        push_span(&mut visible_spans, visible_start..visible_end, span.style);
        for byte in 1..=source.len() {
            source_offsets.push(span.range.start + byte);
        }
    }
    if source_offsets.is_empty() {
        source_offsets.push(0);
    } else if let Some(last) = source_offsets.last_mut() {
        *last = text.len();
    }
    (visible, visible_spans, source_offsets)
}

fn build_runs_for_spans(
    display_text: &str,
    spans: &[StyledSpan],
    style: &TextStyle,
    base_color: Hsla,
    marked_range: Option<&Range<usize>>,
    font_family: &SharedString,
) -> Vec<TextRun> {
    let marked = marked_range.filter(|range| !range.is_empty());
    let mut runs = Vec::new();
    for span in spans {
        let mut cuts = vec![span.range.start, span.range.end];
        if let Some(marked) = marked {
            let start = marked.start.clamp(span.range.start, span.range.end);
            let end = marked.end.clamp(span.range.start, span.range.end);
            if start < end {
                cuts.push(start);
                cuts.push(end);
            }
        }
        cuts.sort_unstable();
        cuts.dedup();

        for cut in cuts.windows(2) {
            let range = cut[0]..cut[1];
            if range.is_empty() {
                continue;
            }
            let marked_piece =
                marked.is_some_and(|marked| marked.start <= range.start && range.end <= marked.end);
            let color = if span.style.marker {
                Hsla::from(theme::dimmed().opacity(0.45))
            } else if span.style.link {
                Hsla::from(theme::primary_light_text())
            } else {
                base_color
            };
            let mut font = style.font();
            font.family = font_family.clone();
            if span.style.bold {
                font.weight = FontWeight::BOLD;
            }
            if span.style.italic {
                font.style = FontStyle::Italic;
            }
            runs.push(TextRun {
                len: range.end - range.start,
                font,
                color,
                background_color: None,
                underline: (!span.style.marker
                    && (marked_piece || span.style.link || span.style.underline))
                    .then_some(UnderlineStyle {
                        color: Some(color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                strikethrough: (!span.style.marker && span.style.strike && !span.style.link)
                    .then_some(StrikethroughStyle {
                        color: Some(color),
                        thickness: px(1.0),
                    }),
            });
        }
    }
    let _ = display_text;
    runs
}

fn build_runs(
    source_text: &str,
    style: &TextStyle,
    base_color: Hsla,
    marked_range: Option<&Range<usize>>,
    is_placeholder: bool,
    show_markers: bool,
    font_family: &SharedString,
) -> (String, Vec<TextRun>, Option<Vec<usize>>) {
    if is_placeholder {
        let span = StyledSpan {
            range: 0..source_text.len(),
            style: SpanStyle::default(),
        };
        let runs = build_runs_for_spans(source_text, &[span], style, base_color, None, font_family);
        return (source_text.to_string(), runs, None);
    }
    if show_markers {
        let spans = styled_spans(source_text);
        let runs = build_runs_for_spans(
            source_text,
            &spans,
            style,
            base_color,
            marked_range,
            font_family,
        );
        (source_text.to_string(), runs, None)
    } else {
        let (visible, spans, offsets) = visible_markdown(source_text);
        let runs = build_runs_for_spans(&visible, &spans, style, base_color, None, font_family);
        (visible, runs, Some(offsets))
    }
}

#[derive(Clone)]
struct CommentSnapshot {
    content: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditGroup {
    Insert,
    Delete,
    Ime,
}

#[derive(Clone)]
struct CachedLayout {
    text: SharedString,
    placeholder: bool,
    bounds: Bounds<Pixels>,
    layout: TextLayout,
    /// When the editor is unfocused, display text omits markdown markers;
    /// these byte offsets map the visible preview back to the stored text.
    source_offsets: Option<Vec<usize>>,
}

fn toggle_marker_generic(
    text: &str,
    selected: Range<usize>,
    marker: &str,
) -> (String, Range<usize>) {
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    let marker_len = marker.len();
    if start == end {
        let mut updated = String::with_capacity(text.len() + marker_len * 2);
        updated.push_str(&text[..start]);
        updated.push_str(marker);
        updated.push_str(marker);
        updated.push_str(&text[start..]);
        let cursor = start + marker_len;
        return (updated, cursor..cursor);
    }
    let before = &text[..start];
    let selected_text = &text[start..end];
    let after = &text[end..];
    if before.ends_with(marker) && after.starts_with(marker) {
        let mut updated = String::with_capacity(text.len().saturating_sub(marker_len * 2));
        updated.push_str(&text[..start - marker_len]);
        updated.push_str(selected_text);
        updated.push_str(&text[end + marker_len..]);
        return (updated, (start - marker_len)..(end - marker_len));
    }
    if selected_text.starts_with(marker)
        && selected_text.ends_with(marker)
        && selected_text.len() >= marker_len * 2
    {
        let mut updated = String::with_capacity(text.len().saturating_sub(marker_len * 2));
        updated.push_str(before);
        updated.push_str(&selected_text[marker_len..selected_text.len() - marker_len]);
        updated.push_str(after);
        return (updated, start..end - marker_len * 2);
    }
    let mut updated = String::with_capacity(text.len() + marker_len * 2);
    updated.push_str(before);
    updated.push_str(marker);
    updated.push_str(selected_text);
    updated.push_str(marker);
    updated.push_str(after);
    (updated, (start + marker_len)..(end + marker_len))
}

fn line_ranges(text: &str) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    for part in text.split('\n') {
        let end = start + part.len();
        ranges.push(start..end);
        start = end + 1;
    }
    ranges
}

fn line_index_for_offset(lines: &[Range<usize>], offset: usize) -> usize {
    for (index, range) in lines.iter().enumerate() {
        if offset <= range.end {
            return index;
        }
    }
    lines.len().saturating_sub(1)
}

fn selected_line_span(text: &str, selected: &Range<usize>) -> (usize, usize) {
    let lines = line_ranges(text);
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    let first = line_index_for_offset(&lines, start);
    let last = if end > start {
        line_index_for_offset(&lines, end - 1)
    } else {
        first
    };
    (first, last.max(first))
}

fn common_suffix_bytes(a: &str, b: &str) -> usize {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let mut count = 0usize;
    while count < a_bytes.len()
        && count < b_bytes.len()
        && a_bytes[a_bytes.len() - 1 - count] == b_bytes[b_bytes.len() - 1 - count]
    {
        count += 1;
    }
    while count > 0
        && (!a.is_char_boundary(a.len() - count) || !b.is_char_boundary(b.len() - count))
    {
        count -= 1;
    }
    count
}

fn map_offset_after_line_transform(
    old_lines: &[&str],
    new_lines: &[String],
    old_ranges: &[Range<usize>],
    offset: usize,
) -> usize {
    if old_lines.is_empty() {
        return 0;
    }
    let new_total: usize =
        new_lines.iter().map(|line| line.len()).sum::<usize>() + new_lines.len().saturating_sub(1);
    let offset = offset.min(old_ranges.last().map(|range| range.end).unwrap_or(0));
    for (index, range) in old_ranges.iter().enumerate() {
        if offset <= range.end {
            let old = old_lines[index];
            let new = &new_lines[index];
            let local = offset.saturating_sub(range.start).min(old.len());
            let suffix = common_suffix_bytes(old, new);
            let old_prefix = old.len() - suffix;
            let new_prefix = new.len() - suffix;
            let mapped_local = if local <= old_prefix {
                local.min(new_prefix)
            } else {
                new_prefix + (local - old_prefix)
            }
            .min(new.len());
            let new_start: usize = new_lines
                .iter()
                .take(index)
                .map(|line| line.len() + 1)
                .sum();
            return (new_start + mapped_local).min(new_total);
        }
    }
    new_total
}

fn transform_selected_lines<F>(
    text: &str,
    selected: Range<usize>,
    mut transform: F,
) -> (String, Range<usize>)
where
    F: FnMut(usize, &str) -> Option<String>,
{
    let old_ranges = line_ranges(text);
    let old_lines: Vec<&str> = text.split('\n').collect();
    let (first, last) = selected_line_span(text, &selected);
    let new_lines: Vec<String> = old_lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            if index >= first && index <= last {
                transform(index, line).unwrap_or_else(|| (*line).to_string())
            } else {
                (*line).to_string()
            }
        })
        .collect();
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    let new_start = map_offset_after_line_transform(&old_lines, &new_lines, &old_ranges, start);
    let new_end = map_offset_after_line_transform(&old_lines, &new_lines, &old_ranges, end);
    (new_lines.join("\n"), new_start..new_end.max(new_start))
}

fn plain_inline_text(nodes: &[InlineNode]) -> String {
    let mut output = String::new();
    for node in nodes {
        match node {
            InlineNode::Text(text) => output.push_str(text),
            InlineNode::HardBreak => output.push(' '),
            InlineNode::Bold(children)
            | InlineNode::Italic(children)
            | InlineNode::Underline(children)
            | InlineNode::Strike(children)
            | InlineNode::Link { children, .. } => output.push_str(&plain_inline_text(children)),
        }
    }
    output
}

fn strip_heading_prefix(line: &str) -> String {
    let meta = parse_line_meta(line);
    match meta.block {
        LineBlock::Heading { marker, .. } => {
            format!("{}{}", &line[..marker.start], &line[marker.end..])
        }
        _ => line.to_string(),
    }
}

fn strip_one_quote_prefix(line: &str) -> Option<String> {
    let meta = parse_line_meta(line);
    let first = meta.quote_ranges.first()?;
    Some(format!("{}{}", &line[..first.start], &line[first.end..]))
}

fn without_list_prefix(line: &str) -> Option<String> {
    let meta = parse_line_meta(line);
    match meta.block {
        LineBlock::Bullet { marker, separator } | LineBlock::Ordered { marker, separator } => Some(
            format!("{}{}", &line[..marker.start], &line[separator.end..]),
        ),
        _ => None,
    }
}

fn list_prefix_insert_at(line: &str) -> usize {
    parse_line_meta(line).leading.end
}

fn make_heading_line(line: &str, level: u8) -> String {
    let hashes = "#".repeat(level.clamp(1, 6) as usize);
    let meta = parse_line_meta(line);
    match meta.block {
        LineBlock::Heading { marker, .. } => {
            format!(
                "{}{} {}",
                &line[..marker.start],
                hashes,
                &line[marker.end..]
            )
        }
        LineBlock::Bullet { marker, separator } | LineBlock::Ordered { marker, separator } => {
            let stripped = format!("{}{}", &line[..marker.start], &line[separator.end..]);
            let prefix = &stripped[..meta.leading.end.min(stripped.len())];
            let rest = &stripped[meta.leading.end.min(stripped.len())..];
            format!("{prefix}{hashes} {rest}")
        }
        _ => {
            let at = meta.leading.end.min(line.len());
            format!("{}{} {}", &line[..at], hashes, &line[at..])
        }
    }
}

fn find_enclosing_link(
    text: &str,
    selected: &Range<usize>,
) -> Option<(usize, usize, usize, usize)> {
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'['
            && index <= start
            && let Some((label_start, close_label, link_end)) = link_parts(text, index, text.len())
            && label_start <= start
            && end <= link_end
        {
            return Some((index, label_start, close_label, link_end));
        }
    }
    None
}

#[derive(Clone, Copy)]
enum ToolbarAction {
    Undo,
    Redo,
    Bold,
    Italic,
    Underline,
    Strike,
    Clear,
    Heading(u8),
    Quote,
    Rule,
    BulletList,
    OrderedList,
    Link,
    Unlink,
    Source,
}

pub struct Comment {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<CachedLayout>,
    is_selecting: bool,
    undo_stack: Vec<CommentSnapshot>,
    redo_stack: Vec<CommentSnapshot>,
    last_edit: Option<EditGroup>,
    source_mode: bool,
    brace_hint: bool,
}

impl Comment {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle().tab_stop(true),
            content: "".into(),
            placeholder: crate::i18n::text_owned("Add a comment...").into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            is_selecting: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            last_edit: None,
            source_mode: false,
            brace_hint: false,
        }
    }

    pub fn set_text(&mut self, text: String, cx: &mut Context<Self>) {
        self.content = text.into();
        self.selected_range = self.content.len()..self.content.len();
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        self.is_selecting = false;
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.last_edit = None;
        self.brace_hint = false;
        cx.notify();
    }

    fn snapshot(&self) -> CommentSnapshot {
        CommentSnapshot {
            content: self.content.clone(),
            selected_range: self.selected_range.clone(),
            selection_reversed: self.selection_reversed,
        }
    }

    fn restore_snapshot(
        &mut self,
        snapshot: CommentSnapshot,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.content = snapshot.content;
        self.selected_range = snapshot.selected_range;
        self.selection_reversed = snapshot.selection_reversed;
        self.marked_range = None;
        self.last_edit = None;
        self.brace_hint = false;
        window.notify_text_input_changed(&self.focus_handle);
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn record_undo(&mut self, group: Option<EditGroup>) {
        let coalesce = group.is_some() && group == self.last_edit && !self.undo_stack.is_empty();
        if !coalesce {
            if self.undo_stack.len() >= 128 {
                self.undo_stack.remove(0);
            }
            self.undo_stack.push(self.snapshot());
        }
        self.redo_stack.clear();
        self.last_edit = group;
    }

    pub fn text(&self) -> String {
        self.content.to_string()
    }

    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.focus_handle, cx);
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx);
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx);
        }
    }

    fn vertical_index(&self, direction: i32) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let fallback = if direction < 0 { 0 } else { self.content.len() };
        let Some(cache) = self.last_layout.as_ref() else {
            return fallback;
        };
        if cache.placeholder || cache.text != self.content {
            return fallback;
        }
        let cursor = self.cursor_offset().min(self.content.len());
        let Some(position) = cache.layout.position_for_index(cursor) else {
            return fallback;
        };
        let bounds = cache.bounds;
        let min_y = bounds.top();
        let max_y = (bounds.bottom() - px(1.)).max(min_y);
        let raw_y = position.y + cache.layout.line_height() * direction as f32;
        let target_y = if raw_y < min_y {
            min_y
        } else if raw_y > max_y {
            max_y
        } else {
            raw_y
        };
        let target = point(position.x, target_y);
        match cache.layout.index_for_position(target) {
            Ok(index) | Err(index) => index.min(self.content.len()),
        }
    }

    fn up(&mut self, _: &Up, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(-1);
        self.move_to(offset, window, cx);
    }

    fn down(&mut self, _: &Down, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(1);
        self.move_to(offset, window, cx);
    }

    fn select_up(&mut self, _: &SelectUp, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(-1);
        self.select_to(offset, window, cx);
    }

    fn select_down(&mut self, _: &SelectDown, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(1);
        self.select_to(offset, window, cx);
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.move_to(0, window, cx);
        self.select_to(self.content.len(), window, cx);
    }

    fn line_start(&self, offset: usize) -> usize {
        self.content[..offset.min(self.content.len())]
            .rfind('\n')
            .map(|index| index + 1)
            .unwrap_or(0)
    }

    fn line_end(&self, offset: usize) -> usize {
        let offset = offset.min(self.content.len());
        self.content[offset..]
            .find('\n')
            .map(|index| offset + index)
            .unwrap_or(self.content.len())
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.line_start(self.cursor_offset());
        self.move_to(offset, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.line_end(self.cursor_offset());
        self.move_to(offset, window, cx);
    }

    fn enter(&mut self, _: &Enter, window: &mut Window, cx: &mut Context<Self>) {
        self.replace_text_in_range(None, "\n", window, cx);
    }

    fn commit_action(
        &mut self,
        text: String,
        selection: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if text.contains('}') {
            self.brace_hint = true;
            cx.notify();
            return;
        }
        self.brace_hint = false;
        self.record_undo(None);
        self.content = text.into();
        self.selected_range = selection;
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        window.notify_text_input_changed(&self.focus_handle);
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn apply_toggle(&mut self, bold: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let (text, selection) = toggle_markers(&self.content, self.selected_range.clone(), bold);
        self.commit_action(text, selection, window, cx);
    }

    fn apply_mark(&mut self, marker: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let (text, selection) =
            toggle_marker_generic(&self.content, self.selected_range.clone(), marker);
        self.commit_action(text, selection, window, cx);
    }

    fn apply_clear_formatting(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let text = self.content.to_string();
        let (updated, selection) =
            transform_selected_lines(&text, self.selected_range.clone(), |_, line| {
                let meta = parse_line_meta(line);
                if matches!(meta.block, LineBlock::HorizontalRule) {
                    return Some(String::new());
                }
                let plain = plain_inline_text(&parse_inlines(&line[meta.content_start..]));
                if matches!(meta.block, LineBlock::None) && meta.quote_depth == 0 {
                    Some(format!("{}{}", &line[..meta.leading.end], plain))
                } else {
                    Some(plain)
                }
            });
        self.commit_action(updated, selection, window, cx);
    }

    fn apply_heading(&mut self, level: u8, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let text = self.content.to_string();
        let selected = self.selected_range.clone();
        let (first, _) = selected_line_span(&text, &selected);
        let (updated, selection) = transform_selected_lines(&text, selected, |index, line| {
            if line.trim().is_empty() {
                return if index == first && text.is_empty() {
                    Some(format!("{} ", "#".repeat(level.clamp(1, 6) as usize)))
                } else {
                    None
                };
            }
            let meta = parse_line_meta(line);
            if let LineBlock::Heading { level: old, .. } = meta.block
                && old == level
            {
                return Some(strip_heading_prefix(line));
            }
            Some(make_heading_line(line, level))
        });
        self.commit_action(updated, selection, window, cx);
    }

    fn apply_list(&mut self, ordered: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let text = self.content.to_string();
        let selected = self.selected_range.clone();
        let (first, last) = selected_line_span(&text, &selected);
        let lines: Vec<&str> = text.split('\n').collect();
        let non_empty: Vec<usize> = (first..=last)
            .filter(|index| !lines[*index].trim().is_empty())
            .collect();
        let single_empty = non_empty.is_empty();
        let remove = !non_empty.is_empty()
            && non_empty.iter().all(|index| {
                matches!(
                    (&parse_line_meta(lines[*index]).block, ordered),
                    (LineBlock::Ordered { .. }, true) | (LineBlock::Bullet { .. }, false)
                )
            });
        let mut counter = 0u32;
        let (updated, selection) = transform_selected_lines(&text, selected, |index, line| {
            if remove {
                if line.trim().is_empty() {
                    return None;
                }
                return without_list_prefix(line);
            }
            if line.trim().is_empty() && !(single_empty && index == first) {
                return None;
            }
            let meta = parse_line_meta(line);
            let base = without_list_prefix(line).unwrap_or_else(|| {
                if matches!(meta.block, LineBlock::Heading { .. }) {
                    strip_heading_prefix(line)
                } else {
                    line.to_string()
                }
            });
            let prefix = if ordered {
                counter += 1;
                format!("{counter}. ")
            } else {
                "- ".to_string()
            };
            let at = list_prefix_insert_at(&base).min(base.len());
            Some(format!("{}{}{}", &base[..at], prefix, &base[at..]))
        });
        self.commit_action(updated, selection, window, cx);
    }

    fn apply_blockquote(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let text = self.content.to_string();
        let selected = self.selected_range.clone();
        let (first, last) = selected_line_span(&text, &selected);
        let lines: Vec<&str> = text.split('\n').collect();
        let non_empty: Vec<usize> = (first..=last)
            .filter(|index| !lines[*index].trim().is_empty())
            .collect();
        let remove = !non_empty.is_empty()
            && non_empty
                .iter()
                .all(|index| parse_line_meta(lines[*index]).quote_depth > 0);
        let (updated, selection) = transform_selected_lines(&text, selected, |_, line| {
            if remove {
                if line.trim().is_empty() {
                    return None;
                }
                strip_one_quote_prefix(line)
            } else if line.trim().is_empty() {
                Some(">".to_string())
            } else {
                Some(format!("> {line}"))
            }
        });
        self.commit_action(updated, selection, window, cx);
    }

    fn apply_horizontal_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let text = self.content.to_string();
        let cursor = self.cursor_offset().min(text.len());
        let ranges = line_ranges(&text);
        let index = line_index_for_offset(&ranges, cursor);
        let range = ranges[index].clone();
        let line = &text[range.clone()];
        let local = cursor.saturating_sub(range.start).min(line.len());
        let left = line[..local].trim_end();
        let right = line[local..].trim_start();
        let mut replacement = String::new();
        if !left.is_empty() {
            replacement.push_str(left);
            replacement.push_str("\n\n");
        }
        replacement.push_str("---");
        if !right.is_empty() {
            replacement.push_str("\n\n");
            replacement.push_str(right);
        }
        let mut updated = String::with_capacity(text.len() + replacement.len());
        updated.push_str(&text[..range.start]);
        updated.push_str(&replacement);
        updated.push_str(&text[range.end..]);
        let cursor = range.start + replacement.find("---").unwrap_or(0) + 3;
        self.commit_action(updated, cursor..cursor, window, cx);
    }

    fn apply_unlink(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let text = self.content.to_string();
        let Some((link_start, label_start, close_label, link_end)) =
            find_enclosing_link(&text, &self.selected_range)
        else {
            return;
        };
        let label = text[label_start..close_label].to_string();
        let updated = format!("{}{}{}", &text[..link_start], label, &text[link_end..]);
        let new_start = link_start
            + self
                .selected_range
                .start
                .saturating_sub(label_start)
                .min(label.len());
        let new_end = link_start
            + self
                .selected_range
                .end
                .saturating_sub(label_start)
                .min(label.len());
        self.commit_action(updated, new_start..new_end.max(new_start), window, cx);
    }

    fn apply_link(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.source_mode {
            return;
        }
        let url = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default();
        let (text, selection) =
            toggle_link_markdown(&self.content, self.selected_range.clone(), &url);
        self.commit_action(text, selection, window, cx);
    }

    fn run_toolbar_action(
        &mut self,
        action: ToolbarAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus(window, cx);
        match action {
            ToolbarAction::Undo => self.undo(&Undo, window, cx),
            ToolbarAction::Redo => self.redo(&Redo, window, cx),
            ToolbarAction::Bold => self.apply_toggle(true, window, cx),
            ToolbarAction::Italic => self.apply_toggle(false, window, cx),
            ToolbarAction::Underline => self.apply_mark("++", window, cx),
            ToolbarAction::Strike => self.apply_mark("~~", window, cx),
            ToolbarAction::Clear => self.apply_clear_formatting(window, cx),
            ToolbarAction::Heading(level) => self.apply_heading(level, window, cx),
            ToolbarAction::Quote => self.apply_blockquote(window, cx),
            ToolbarAction::Rule => self.apply_horizontal_rule(window, cx),
            ToolbarAction::BulletList => self.apply_list(false, window, cx),
            ToolbarAction::OrderedList => self.apply_list(true, window, cx),
            ToolbarAction::Link => self.apply_link(window, cx),
            ToolbarAction::Unlink => self.apply_unlink(window, cx),
            ToolbarAction::Source => self.toggle_source_mode(&ToggleSourceMode, window, cx),
        }
    }

    fn toggle_link(&mut self, _: &ToggleLink, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_link(window, cx);
    }

    fn unlink(&mut self, _: &Unlink, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_unlink(window, cx);
    }

    fn undo(&mut self, _: &Undo, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(previous) = self.undo_stack.pop() {
            let current = self.snapshot();
            self.redo_stack.push(current);
            self.restore_snapshot(previous, window, cx);
        }
    }

    fn redo(&mut self, _: &Redo, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(next) = self.redo_stack.pop() {
            let current = self.snapshot();
            self.undo_stack.push(current);
            self.restore_snapshot(next, window, cx);
        }
    }

    fn toggle_bold(&mut self, _: &ToggleBold, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_toggle(true, window, cx);
    }

    fn toggle_italic(&mut self, _: &ToggleItalic, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_toggle(false, window, cx);
    }

    fn toggle_underline(
        &mut self,
        _: &ToggleUnderline,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.apply_mark("++", window, cx);
    }

    fn toggle_strike(&mut self, _: &ToggleStrike, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_mark("~~", window, cx);
    }

    fn clear_formatting(
        &mut self,
        _: &ClearFormatting,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.apply_clear_formatting(window, cx);
    }

    fn heading1(&mut self, _: &Heading1, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_heading(1, window, cx);
    }

    fn heading2(&mut self, _: &Heading2, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_heading(2, window, cx);
    }

    fn heading3(&mut self, _: &Heading3, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_heading(3, window, cx);
    }

    fn heading4(&mut self, _: &Heading4, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_heading(4, window, cx);
    }

    fn toggle_blockquote(
        &mut self,
        _: &ToggleBlockquote,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.apply_blockquote(window, cx);
    }

    fn horizontal_rule(&mut self, _: &HorizontalRule, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_horizontal_rule(window, cx);
    }

    fn toggle_bullet_list(
        &mut self,
        _: &ToggleBulletList,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.apply_list(false, window, cx);
    }

    fn toggle_ordered_list(
        &mut self,
        _: &ToggleOrderedList,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.apply_list(true, window, cx);
    }

    fn toggle_source_mode(
        &mut self,
        _: &ToggleSourceMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let leaving_source_mode = self.source_mode;
        self.source_mode = !self.source_mode;
        if leaving_source_mode {
            let normalized = serialize_markdown(&self.content);
            self.content = normalized.into();
        }
        self.last_layout = None;
        self.marked_range = None;
        self.selection_reversed = false;
        self.selected_range = self.content.len()..self.content.len();
        self.brace_hint = false;
        window.notify_text_input_changed(&self.focus_handle);
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                window.play_system_bell();
                return;
            }
            self.select_to(prev, window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                window.play_system_bell();
                return;
            }
            self.select_to(next, window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus(window, cx);
        self.last_edit = None;
        window.request_virtual_keyboard();
        if !self.source_mode {
            self.is_selecting = false;
            let end = self.content.len();
            self.move_to(end, window, cx);
            return;
        }
        self.is_selecting = true;
        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.source_mode && self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let Some(cache) = self.last_layout.as_ref() else {
            return 0;
        };
        if cache.placeholder {
            return 0;
        }
        if cache.text != self.content && cache.source_offsets.is_none() {
            return 0;
        }
        if position.y < cache.bounds.top() {
            return 0;
        }
        if position.y > cache.bounds.bottom() {
            return self.content.len();
        }
        let visible_index = match cache.layout.index_for_position(position) {
            Ok(index) | Err(index) => index.min(cache.text.len()),
        };
        if let Some(offsets) = &cache.source_offsets {
            offsets
                .get(visible_index)
                .copied()
                .unwrap_or(self.content.len())
                .min(self.content.len())
        } else {
            visible_index.min(self.content.len())
        }
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

#[allow(clippy::too_many_arguments)]
fn selection_rect_for_row(
    rects: &mut Vec<Bounds<Pixels>>,
    wrapped: &gpui::WrappedLineLayout,
    line_start: usize,
    row_start: usize,
    row_end: usize,
    y: Pixels,
    range: &Range<usize>,
    bounds: Bounds<Pixels>,
    line_height: Pixels,
) {
    let global_start = line_start + row_start;
    let global_end = line_start + row_end;
    let from = global_start.max(range.start);
    let to = global_end.min(range.end);
    if from >= to {
        return;
    }
    let local_from = from - line_start;
    let local_to = to - line_start;
    let row_start_x = wrapped.unwrapped_layout.x_for_index(row_start);
    let x1 = bounds.left() + wrapped.unwrapped_layout.x_for_index(local_from) - row_start_x;
    let x2 = bounds.left() + wrapped.unwrapped_layout.x_for_index(local_to) - row_start_x;
    rects.push(Bounds::new(
        point(x1, y),
        size((x2 - x1).max(px(2.)), line_height),
    ));
}

fn selection_rects(
    layout: &TextLayout,
    text: &str,
    range: Range<usize>,
    bounds: Bounds<Pixels>,
    line_height: Pixels,
) -> Vec<Bounds<Pixels>> {
    let mut rects = Vec::new();
    if range.is_empty() || text.is_empty() {
        return rects;
    }
    let mut line_start = 0usize;
    let mut y = bounds.top();
    let line_layouts = layout.line_layouts();
    let mut line_texts = text.split('\n');
    for wrapped in line_layouts.iter() {
        let line_text = line_texts.next().unwrap_or("");
        let line_len = line_text.len();
        let line_end = line_start + line_len;

        let mut row_start = 0usize;
        for boundary in wrapped.wrap_boundaries.iter() {
            let boundary_index = wrapped
                .unwrapped_layout
                .runs
                .get(boundary.run_ix)
                .and_then(|run| run.glyphs.get(boundary.glyph_ix))
                .map(|glyph| glyph.index.min(line_len))
                .unwrap_or(line_len);
            if boundary_index > row_start {
                selection_rect_for_row(
                    &mut rects,
                    wrapped,
                    line_start,
                    row_start,
                    boundary_index,
                    y,
                    &range,
                    bounds,
                    line_height,
                );
                row_start = boundary_index;
                y += line_height;
            }
        }
        selection_rect_for_row(
            &mut rects,
            wrapped,
            line_start,
            row_start,
            line_len,
            y,
            &range,
            bounds,
            line_height,
        );
        y += line_height;
        line_start = line_end + 1;
    }
    rects
}

impl EntityInputHandler for Comment {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        self.last_edit = None;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        self.last_edit = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let normalized = normalize_newlines(new_text);
        let blocked_brace = normalized.contains('}');
        let new_text = if blocked_brace {
            normalized.replace('}', "")
        } else {
            normalized
        };
        if blocked_brace && new_text.is_empty() {
            self.brace_hint = true;
            cx.notify();
            return;
        }
        self.brace_hint = blocked_brace;
        let group = if self.marked_range.is_some() {
            Some(EditGroup::Ime)
        } else if new_text.is_empty() {
            Some(EditGroup::Delete)
        } else if new_text.chars().count() == 1 && !new_text.contains('\n') {
            Some(EditGroup::Insert)
        } else {
            None
        };
        self.record_undo(group);

        self.content =
            (self.content[0..range.start].to_owned() + &new_text + &self.content[range.end..])
                .into();
        let cursor = range.start + new_text.len();
        self.selected_range = cursor..cursor;
        self.selection_reversed = false;
        self.marked_range.take();
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let normalized = normalize_newlines(new_text);
        let blocked_brace = normalized.contains('}');
        let new_text = if blocked_brace {
            normalized.replace('}', "")
        } else {
            normalized
        };
        if blocked_brace && new_text.is_empty() {
            self.brace_hint = true;
            cx.notify();
            return;
        }
        self.brace_hint = blocked_brace;
        self.record_undo(Some(EditGroup::Ime));

        self.content =
            (self.content[0..range.start].to_owned() + &new_text + &self.content[range.end..])
                .into();
        if !new_text.is_empty() {
            self.marked_range = Some(range.start..range.start + new_text.len());
        } else {
            self.marked_range = None;
        }
        let insertion_start_utf16 = self.offset_to_utf16(range.start);
        let inserted_length_utf16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|selected| {
                self.range_from_utf16(
                    &(insertion_start_utf16 + selected.start.min(inserted_length_utf16)
                        ..insertion_start_utf16 + selected.end.min(inserted_length_utf16)),
                )
            })
            .unwrap_or_else(|| {
                let cursor = range.start + new_text.len();
                cursor..cursor
            });
        self.selection_reversed = false;

        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        _bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let cache = self.last_layout.as_ref()?;
        if !cache.placeholder && cache.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        let start = cache
            .layout
            .position_for_index(range.start.min(self.content.len()))?;
        let end = cache
            .layout
            .position_for_index(range.end.min(self.content.len()))?;
        let line_height = cache.layout.line_height();
        let top = start.y.min(end.y);
        let bottom = start.y.max(end.y) + line_height;
        if start.y == end.y {
            Some(Bounds::from_corners(
                point(start.x, top),
                point(end.x, bottom),
            ))
        } else {
            Some(Bounds::new(
                point(cache.bounds.left(), top),
                size(cache.bounds.size.width, bottom - top),
            ))
        }
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        _bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        let Some(cache) = self.last_layout.as_ref() else {
            return Vec::new();
        };
        if !cache.placeholder && cache.text != self.content {
            return Vec::new();
        }
        let range = self.range_from_utf16(&range_utf16);
        selection_rects(
            &cache.layout,
            cache.text.as_ref(),
            range,
            cache.bounds,
            cache.layout.line_height(),
        )
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let cache = self.last_layout.as_ref()?;
        if !cache.placeholder && cache.text != self.content {
            return None;
        }
        if self.content.is_empty() {
            return Some(0);
        }
        let utf8_index = match cache.layout.index_for_position(point) {
            Ok(index) | Err(index) => index.min(self.content.len()),
        };
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct CommentElement {
    input: Entity<Comment>,
}

struct CommentInputElement {
    input: Entity<Comment>,
}

impl Element for CommentInputElement {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = px(1.).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
    }
}

struct CommentRequestLayout {
    styled: StyledText,
    display_text: SharedString,
    is_placeholder: bool,
    focused: bool,
    source_offsets: Option<Vec<usize>>,
}

struct PrepaintState {
    cursor: Option<PaintQuad>,
    selection: Vec<PaintQuad>,
}

impl Element for CommentElement {
    type RequestLayoutState = CommentRequestLayout;
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let input = self.input.read(cx);
        let style = window.text_style();
        let is_placeholder = input.content.is_empty();
        let focused = input.focus_handle.is_focused(window);
        let source = if is_placeholder {
            input.placeholder.as_ref()
        } else {
            input.content.as_ref()
        };
        let base_color = if is_placeholder {
            Hsla::from(theme::placeholder())
        } else {
            style.color
        };
        let font_family = crate::fonts::ui_font_family(cx);
        let (display_text, runs, source_offsets) = if input.source_mode {
            let display = source.to_string();
            let mut font = style.font();
            font.family = "monospace".into();
            let underline = input
                .marked_range
                .as_ref()
                .filter(|range| !range.is_empty())
                .map(|_| UnderlineStyle {
                    color: Some(style.color),
                    thickness: px(1.0),
                    wavy: false,
                });
            let runs = if display.is_empty() {
                Vec::new()
            } else {
                vec![TextRun {
                    len: display.len(),
                    font,
                    color: base_color,
                    background_color: None,
                    underline,
                    strikethrough: None,
                }]
            };
            (display, runs, None::<Vec<usize>>)
        } else {
            build_runs(
                source,
                &style,
                base_color,
                input.marked_range.as_ref(),
                is_placeholder,
                focused,
                &font_family,
            )
        };
        let display_text: SharedString = display_text.into();
        let mut styled = StyledText::new(display_text.clone()).with_runs(runs);
        let (styled_layout_id, _) =
            <StyledText as Element>::request_layout(&mut styled, None, None, window, cx);

        let mut container_style = Style::default();
        container_style.size.width = relative(1.).into();
        let layout_id = window.request_layout(container_style, [styled_layout_id], cx);
        (
            layout_id,
            CommentRequestLayout {
                styled,
                display_text,
                is_placeholder,
                focused,
                source_offsets,
            },
        )
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let mut styled_state = ();
        <StyledText as Element>::prepaint(
            &mut request_layout.styled,
            None,
            None,
            bounds,
            &mut styled_state,
            window,
            cx,
        );
        let input = self.input.read(cx);
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let is_placeholder = request_layout.is_placeholder;
        let display_text = request_layout.display_text.clone();
        let layout = request_layout.styled.layout().clone();
        let line_height = layout.line_height();

        let focused = request_layout.focused;
        let cursor = if !focused {
            None
        } else if is_placeholder {
            Some(fill(
                Bounds::new(
                    point(bounds.left(), bounds.top()),
                    size(px(2.), line_height),
                ),
                gpui::blue(),
            ))
        } else if selected_range.is_empty() {
            let position = layout
                .position_for_index(cursor.min(input.content.len()))
                .unwrap_or(bounds.origin);
            Some(fill(
                Bounds::new(position, size(px(2.), line_height)),
                gpui::blue(),
            ))
        } else {
            None
        };
        let selection = if !focused || selected_range.is_empty() || is_placeholder {
            Vec::new()
        } else {
            selection_rects(
                &layout,
                display_text.as_ref(),
                selected_range,
                bounds,
                line_height,
            )
            .into_iter()
            .map(|rect| fill(rect, theme::selection()))
            .collect()
        };

        PrepaintState { cursor, selection }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        for selection in prepaint.selection.drain(..) {
            window.paint_quad(selection);
        }
        let mut styled_state = ();
        let mut styled_prepaint = ();
        <StyledText as Element>::paint(
            &mut request_layout.styled,
            None,
            None,
            bounds,
            &mut styled_state,
            &mut styled_prepaint,
            window,
            cx,
        );

        if focus_handle.is_focused(window)
            && let Some(cursor) = prepaint.cursor.take()
        {
            window.paint_quad(cursor);
        }

        let layout = request_layout.styled.layout().clone();
        let display_text = request_layout.display_text.clone();
        let placeholder = request_layout.is_placeholder;
        let source_offsets = request_layout.source_offsets.clone();
        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(CachedLayout {
                text: display_text,
                placeholder,
                bounds,
                layout,
                source_offsets,
            });
        });
    }
}

fn comment_toolbar_button(
    id: &'static str,
    label: &'static str,
    spoken: &'static str,
    active: bool,
    disabled: bool,
    action: ToolbarAction,
    cx: &mut Context<Comment>,
) -> Stateful<gpui::Div> {
    let button = div()
        .id(id)
        .debug_selector(move || id.into())
        .role(gpui::Role::Button)
        .aria_label(t(spoken))
        .aria_selected(active)
        .tab_index(if disabled { -1 } else { 0 })
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .px_1()
        .rounded_md()
        .border_1()
        .border_color(if active {
            theme::primary().opacity(0.8)
        } else {
            theme::border().opacity(0.0)
        })
        .bg(if active {
            theme::primary_light()
        } else {
            theme::surface_hover()
        })
        .when(disabled, |d| d.opacity(0.42).cursor(CursorStyle::Arrow))
        .when(!disabled, |d| d.cursor(CursorStyle::PointingHand))
        .text_xs()
        .line_height(px(theme::scaled_font(18.)))
        .child(t(label))
        .tooltip(tooltip(spoken));
    if disabled {
        button
    } else {
        let click = button.on_click(cx.listener(move |view, _, window, cx| {
            view.run_toolbar_action(action, window, cx);
        }));
        activate_with_key(click, cx, move |view, window, cx| {
            view.run_toolbar_action(action, window, cx);
        })
    }
}

impl Render for Comment {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let disabled = self.source_mode;
        let mut toolbar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(4.))
            .w_full()
            .flex_none()
            .px(px(4.))
            .py(px(4.))
            .border_b_1()
            .border_color(theme::border())
            .child({
                let button = icon_button("comment-undo", "arrow-back-up", "Undo", false, 22.)
                    .debug_selector(|| "comment-undo".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.run_toolbar_action(ToolbarAction::Undo, window, cx);
                    }));
                activate_with_key(button, cx, |view, window, cx| {
                    view.run_toolbar_action(ToolbarAction::Undo, window, cx);
                })
            })
            .child({
                let button = icon_button("comment-redo", "arrow-forward-up", "Redo", false, 22.)
                    .debug_selector(|| "comment-redo".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.run_toolbar_action(ToolbarAction::Redo, window, cx);
                    }));
                activate_with_key(button, cx, |view, window, cx| {
                    view.run_toolbar_action(ToolbarAction::Redo, window, cx);
                })
            });
        toolbar = toolbar
            .child(
                comment_toolbar_button(
                    "comment-bold",
                    "B",
                    "Bold",
                    false,
                    disabled,
                    ToolbarAction::Bold,
                    cx,
                )
                .font_weight(FontWeight::BOLD),
            )
            .child(
                comment_toolbar_button(
                    "comment-italic",
                    "I",
                    "Italic",
                    false,
                    disabled,
                    ToolbarAction::Italic,
                    cx,
                )
                .italic(),
            )
            .child(
                comment_toolbar_button(
                    "comment-underline",
                    "U",
                    "Underline",
                    false,
                    disabled,
                    ToolbarAction::Underline,
                    cx,
                )
                .underline(),
            )
            .child(
                comment_toolbar_button(
                    "comment-strike",
                    "S",
                    "Strikethrough",
                    false,
                    disabled,
                    ToolbarAction::Strike,
                    cx,
                )
                .line_through(),
            )
            .child(comment_toolbar_button(
                "comment-clear",
                "Tx",
                "Clear formatting",
                false,
                disabled,
                ToolbarAction::Clear,
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-h1",
                "H1",
                "Heading 1",
                false,
                disabled,
                ToolbarAction::Heading(1),
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-h2",
                "H2",
                "Heading 2",
                false,
                disabled,
                ToolbarAction::Heading(2),
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-h3",
                "H3",
                "Heading 3",
                false,
                disabled,
                ToolbarAction::Heading(3),
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-h4",
                "H4",
                "Heading 4",
                false,
                disabled,
                ToolbarAction::Heading(4),
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-blockquote",
                "“",
                "Blockquote",
                false,
                disabled,
                ToolbarAction::Quote,
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-hr",
                "—",
                "Horizontal line",
                false,
                disabled,
                ToolbarAction::Rule,
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-bullet-list",
                "•",
                "Bullet list",
                false,
                disabled,
                ToolbarAction::BulletList,
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-ordered-list",
                "1.",
                "Ordered list",
                false,
                disabled,
                ToolbarAction::OrderedList,
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-link",
                "Link",
                "Link",
                false,
                disabled,
                ToolbarAction::Link,
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-unlink",
                "Unlink",
                "Remove link",
                false,
                disabled,
                ToolbarAction::Unlink,
                cx,
            ))
            .child(comment_toolbar_button(
                "comment-source",
                "MD",
                "Toggle Markdown source",
                self.source_mode,
                false,
                ToolbarAction::Source,
                cx,
            ));
        let body = if self.source_mode {
            div()
                .id("comment-body")
                .debug_selector(|| "comment".into())
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .cursor(CursorStyle::IBeam)
                .p(px(4.))
                .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                .on_mouse_move(cx.listener(Self::on_mouse_move))
                .child(CommentElement { input: cx.entity() })
        } else {
            let mut body = div()
                .id("comment-body")
                .debug_selector(|| "comment".into())
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .cursor(CursorStyle::IBeam)
                .p(px(4.))
                .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                .on_mouse_move(cx.listener(Self::on_mouse_move));
            if self.content.is_empty() {
                body = body.child(
                    div()
                        .min_h(px(theme::scaled_font(22.)))
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::placeholder())
                        .child(self.placeholder.clone()),
                );
            } else {
                body = body.child(markdown_text(self.content.clone(), cx));
            }
            body.child(CommentInputElement { input: cx.entity() })
        };
        div()
            .id("comment-field")
            .key_context(KEY_CONTEXT)
            .role(gpui::Role::MultilineTextInput)
            .aria_label(t("Comment"))
            .tab_index(0)
            .focus(|s| s.border_color(theme::focus_ring()))
            .flex()
            .flex_col()
            .w_full()
            .overflow_hidden()
            .bg(theme::surface())
            .border_1()
            .border_color(theme::border())
            .rounded(px(theme::RADIUS_SM))
            .track_focus(&self.focus_handle(cx))
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::up))
            .on_action(cx.listener(Self::down))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_up))
            .on_action(cx.listener(Self::select_down))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::enter))
            .on_action(cx.listener(Self::toggle_bold))
            .on_action(cx.listener(Self::toggle_italic))
            .on_action(cx.listener(Self::toggle_underline))
            .on_action(cx.listener(Self::toggle_strike))
            .on_action(cx.listener(Self::clear_formatting))
            .on_action(cx.listener(Self::heading1))
            .on_action(cx.listener(Self::heading2))
            .on_action(cx.listener(Self::heading3))
            .on_action(cx.listener(Self::heading4))
            .on_action(cx.listener(Self::toggle_blockquote))
            .on_action(cx.listener(Self::horizontal_rule))
            .on_action(cx.listener(Self::toggle_bullet_list))
            .on_action(cx.listener(Self::toggle_ordered_list))
            .on_action(cx.listener(Self::toggle_link))
            .on_action(cx.listener(Self::unlink))
            .on_action(cx.listener(Self::toggle_source_mode))
            .on_action(cx.listener(Self::undo))
            .on_action(cx.listener(Self::redo))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .text_size(px(theme::scaled_font(theme::FONT_SM)))
            .line_height(px(theme::scaled_font(22.)))
            .child(toolbar)
            .child(body)
            .when(self.brace_hint, |field| {
                field.child(
                    div()
                        .debug_selector(|| "comment-brace-hint".into())
                        .px(px(6.))
                        .pb(px(4.))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .line_height(px(theme::scaled_font(16.)))
                        .text_color(theme::danger())
                        .child(t("Comments can't contain }")),
                )
            })
    }
}

impl Focusable for Comment {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span_text<'a>(text: &'a str, span: &StyledSpan) -> &'a str {
        &text[span.range.clone()]
    }

    #[test]
    fn markdown_spans_parse_bold_italic_and_markers() {
        let text = "**bold** and *italic*";
        let spans = styled_spans(text);
        let combined: String = spans.iter().map(|span| span_text(text, span)).collect();
        assert_eq!(combined, text);
        let bold_marker = spans
            .iter()
            .find(|span| span_text(text, span) == "**")
            .unwrap();
        assert!(bold_marker.style.marker);
        let bold = spans
            .iter()
            .find(|span| span_text(text, span) == "bold")
            .unwrap();
        assert!(bold.style.bold && !bold.style.italic && !bold.style.marker);
        let italic = spans
            .iter()
            .find(|span| span_text(text, span) == "italic")
            .unwrap();
        assert!(italic.style.italic && !italic.style.bold && !italic.style.marker);
        let plain = spans
            .iter()
            .find(|span| span_text(text, span) == " and ")
            .unwrap();
        assert!(!plain.style.bold && !plain.style.italic && !plain.style.marker);
    }

    #[test]
    fn markdown_spans_handle_nested_and_unicode() {
        let text = "棋 ***both*** ♟ *斜体*";
        let spans = styled_spans(text);
        let combined: String = spans.iter().map(|span| span_text(text, span)).collect();
        assert_eq!(combined, text);
        let both = spans
            .iter()
            .find(|span| span_text(text, span) == "both")
            .unwrap();
        assert!(both.style.bold && both.style.italic && !both.style.marker);
        let italic = spans
            .iter()
            .find(|span| span_text(text, span) == "斜体")
            .unwrap();
        assert!(italic.style.italic && !italic.style.bold);
        let unbalanced = styled_spans("unclosed *star");
        assert_eq!(unbalanced.len(), 1);
        assert_eq!(
            span_text("unclosed *star", &unbalanced[0]),
            "unclosed *star"
        );
        assert!(!unbalanced[0].style.marker);
    }

    #[test]
    fn toggle_markers_round_trips_plain_unicode_selection() {
        let text = "棋 ♟";
        let len = text.len();
        let (bold, selected) = toggle_markers(text, 0..len, true);
        assert_eq!(bold, "**棋 ♟**");
        assert_eq!(&bold[selected.clone()], "棋 ♟");
        let (plain, selected) = toggle_markers(&bold, selected, true);
        assert_eq!(plain, text);
        assert_eq!(&plain[selected], text);

        let (italic, selected) = toggle_markers(text, 0..len, false);
        assert_eq!(italic, "*棋 ♟*");
        assert_eq!(&italic[selected.clone()], "棋 ♟");
        let (plain, _) = toggle_markers(&italic, selected, false);
        assert_eq!(plain, text);
    }

    #[test]
    fn toggle_markers_mixes_and_unwraps_existing_syntax() {
        let italic_inside_bold = toggle_markers("**bold**", 2..6, false).0;
        assert_eq!(italic_inside_bold, "***bold***");
        let (bold_removed, selection) = toggle_markers(&italic_inside_bold, 3..7, true);
        assert_eq!(bold_removed, "*bold*");
        assert_eq!(&bold_removed[selection], "bold");
        let (plain, selection) = toggle_markers(&bold_removed, 1..5, false);
        assert_eq!(plain, "bold");
        assert_eq!(&plain[selection], "bold");

        let (selected_with_markers, selection) = toggle_markers("**bold**", 0..8, true);
        assert_eq!(selected_with_markers, "bold");
        assert_eq!(&selected_with_markers[selection], "bold");

        let (empty_insert, selection) = toggle_markers("棋♟", 3..3, true);
        assert_eq!(empty_insert, "棋****♟");
        assert_eq!(selection, 5..5);
    }

    #[test]
    fn newlines_are_normalized_for_multiline_input() {
        assert_eq!(normalize_newlines("a\r\nb\rc\nd"), "a\nb\nc\nd");
        assert_eq!(normalize_newlines("plain\n棋♟"), "plain\n棋♟");
    }

    #[gpui::test]
    fn keyboard_formatting_multiline_and_unicode(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });

        cx.simulate_input("hello");
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("b"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "**hello**");
            assert_eq!(view.selected_range, 2..7);
        });
        cx.simulate_keystrokes(shortcut!("b"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello");
            assert_eq!(view.selected_range, 0..5);
        });
        cx.simulate_keystrokes(shortcut!("i"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "*hello*");
            assert_eq!(view.selected_range, 1..6);
        });
        cx.simulate_keystrokes("right right");
        cx.simulate_keystrokes("enter");
        cx.simulate_input("棋♟");
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "*hello*\n棋♟");
            assert_eq!(
                view.selected_range,
                "*hello*\n棋♟".len().."*hello*\n棋♟".len()
            );
        });

        cx.simulate_keystrokes("left backspace");
        view.update(cx, |view, _| assert_eq!(view.text(), "*hello*\n♟"));
        cx.simulate_keystrokes("home");
        view.update(cx, |view, _| {
            assert_eq!(view.selected_range, "*hello*\n".len().."*hello*\n".len());
        });
    }

    #[test]
    fn markdown_runs_style_text_and_hide_markers_when_unfocused() {
        let style = TextStyle::default();
        let base = gpui::hsla(0., 0., 1., 1.);
        let family: SharedString = "DejaVu Sans".into();
        let source = "**Bold** *Italic* ++Under++ [Link](https://ec.app)";

        let (focused, runs, offsets) = build_runs(source, &style, base, None, false, true, &family);
        assert_eq!(focused, source);
        assert!(offsets.is_none());
        let mut start = 0;
        let mut bold = false;
        let mut italic = false;
        let mut underline = false;
        let mut marker = false;
        for run in &runs {
            let piece = &focused[start..start + run.len];
            if piece == "Bold" {
                assert_eq!(run.font.weight, FontWeight::BOLD);
                bold = true;
            }
            if piece == "Italic" {
                assert_eq!(run.font.style, FontStyle::Italic);
                italic = true;
            }
            if piece == "Under" {
                assert!(run.underline.is_some());
                underline = true;
            }
            if piece == "Link" {
                assert!(run.underline.is_some());
                assert_eq!(run.color, Hsla::from(theme::primary_light_text()));
            }
            if piece.starts_with("**") || piece.starts_with("++") || piece.starts_with('[') {
                assert!(run.color.a < 1.0, "markers are dimmed: {piece:?}");
                marker = true;
            }
            start += run.len;
        }
        assert!(bold && italic && underline && marker);

        let (preview, runs, offsets) =
            build_runs(source, &style, base, None, false, false, &family);
        assert_eq!(preview, "Bold Italic Under Link");
        assert!(!preview.contains("**") && !preview.contains('[') && !preview.contains("++"));
        let offsets = offsets.expect("unfocused preview maps clicks to source bytes");
        assert_eq!(offsets.len(), preview.len() + 1);
        assert_eq!(offsets[0], 2);
        assert_eq!(offsets[preview.len()], source.len());
        let mut start = 0;
        let mut preview_bold = false;
        let mut preview_italic = false;
        for run in &runs {
            let piece = &preview[start..start + run.len];
            if piece == "Bold" {
                assert_eq!(run.font.weight, FontWeight::BOLD);
                preview_bold = true;
            }
            if piece == "Italic" {
                assert_eq!(run.font.style, FontStyle::Italic);
                preview_italic = true;
            }
            start += run.len;
        }
        assert!(preview_bold && preview_italic);
    }

    #[test]
    fn markdown_links_and_underlines_style_labels_without_showing_markers() {
        let text = "see [docs](https://example.test/a) and ++this++";
        let spans = styled_spans(text);
        let combined: String = spans.iter().map(|span| span_text(text, span)).collect();
        assert_eq!(combined, text);
        let link = spans
            .iter()
            .find(|span| span_text(text, span) == "docs")
            .unwrap();
        assert!(link.style.link && link.style.underline && !link.style.marker);
        for delimiter in ["[", "](https://example.test/a)"] {
            let marker = spans
                .iter()
                .find(|span| span_text(text, span) == delimiter)
                .unwrap();
            assert!(marker.style.marker, "delimiter {delimiter:?}");
        }
        let underlined = spans
            .iter()
            .find(|span| span_text(text, span) == "this")
            .unwrap();
        assert!(underlined.style.underline && !underlined.style.marker);
        assert_eq!(
            toggle_link_markdown("text", 0..4, "https://x.test").0,
            "[text](https://x.test)"
        );
        let (linked, selection) = toggle_link_markdown("text", 0..4, "https://x.test");
        assert_eq!(&linked[selection], "https://x.test");
        let (unlinked, selection) = toggle_link_markdown(&linked, 0..linked.len(), "");
        assert_eq!(unlinked, "text");
        assert_eq!(selection, 0..4);
        assert_eq!(
            toggle_link_markdown("note", 2..2, "not a url").0,
            "no[text](https://example.com)te"
        );
    }

    #[gpui::test]
    fn undo_redo_stays_inside_comment_field(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("hello");
        view.update(cx, |view, _| assert_eq!(view.text(), "hello"));
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| assert_eq!(view.text(), ""));
        cx.simulate_keystrokes(shortcut!("shift-z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "hello"));

        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("b"));
        view.update(cx, |view, _| assert_eq!(view.text(), "**hello**"));
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello");
            assert_eq!(view.selected_range, 0..5);
        });
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| assert_eq!(view.text(), ""));
        cx.simulate_keystrokes(shortcut!("shift-z"));
        cx.simulate_keystrokes(shortcut!("shift-z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "**hello**"));
        // A fresh edit clears redo.
        cx.simulate_keystrokes("right");
        cx.simulate_input("!");
        cx.simulate_keystrokes(shortcut!("shift-z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "**hello!**"));
    }

    #[gpui::test]
    fn copy_cut_paste_and_link_actions_work_with_unicode(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("棋♟");
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("c"));
        let copied = cx.read_from_clipboard().and_then(|item| item.text());
        assert_eq!(copied.as_deref(), Some("棋♟"));
        cx.simulate_keystrokes(shortcut!("x"));
        view.update(cx, |view, _| assert_eq!(view.text(), ""));
        cx.simulate_keystrokes(shortcut!("v"));
        view.update(cx, |view, _| assert_eq!(view.text(), "棋♟"));

        // Link action uses a URL from the clipboard and wraps the selection.
        cx.write_to_clipboard(ClipboardItem::new_string("https://example.test/棋".into()));
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("k"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "[棋♟](https://example.test/棋)");
            assert_eq!(
                &view.text()[view.selected_range.clone()],
                "https://example.test/棋"
            );
        });
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "棋♟"));
    }

    #[gpui::test]
    fn comment_edits_preserve_hidden_shape_markup_roundtrip(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let mut tree =
            ec_domain::Tree::parse("1. e4 {[%cal Ge2e4] [%eval 0.25] strong note} *").unwrap();
        tree.select(1);
        let note = ec_domain::comment_text(&tree.nodes()[1].comments.join(" "));
        assert_eq!(note, "strong note");
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut view = Comment::new(cx);
            view.set_text(note, cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("!");
        view.update(cx, |view, cx| {
            let mut edited = ec_domain::Tree::parse(&tree.to_pgn()).unwrap();
            edited.select(1);
            edited.set_comment(view.text()).unwrap();
            assert_eq!(
                edited.nodes()[1].comments,
                ["[%cal Ge2e4] [%eval 0.25] strong note!"]
            );
            // Bold/italic markdown round-trips in the PGN comment like React.
            view.set_text("**bold** *italic* [docs](https://example.test)".into(), cx);
            edited.set_comment(view.text()).unwrap();
            assert_eq!(
                edited.nodes()[1].comments,
                ["[%cal Ge2e4] [%eval 0.25] **bold** *italic* [docs](https://example.test)"]
            );
        });
    }

    #[test]
    fn tiptap_markdown_serializer_fixtures_round_trip() {
        let fixtures = [
            ("plain move note", "plain move note"),
            ("**bold** and *italic*", "**bold** and *italic*"),
            ("++underline++", "++underline++"),
            ("~~strike~~", "~~strike~~"),
            ("[link](https://lichess.org)", "[link](https://lichess.org)"),
            (
                "[link](https://lichess.org \"Title\")",
                "[link](https://lichess.org \"Title\")",
            ),
            ("# Heading 1", "# Heading 1"),
            ("## Heading 2", "## Heading 2"),
            ("### Heading 3", "### Heading 3"),
            ("#### Heading 4", "#### Heading 4"),
            ("- one\n- two", "- one\n- two"),
            ("+ one\n* two", "- one\n- two"),
            ("1. one\n2. two", "1. one\n2. two"),
            ("3. three\n4. four", "3. three\n4. four"),
            ("- outer\n  - inner", "- outer\n  - inner"),
            ("1. outer\n   1. inner", "1. outer\n   1. inner"),
            ("> blockquote", "> blockquote"),
            ("> first\n>\n> second", "> first\n>\n> second"),
            ("---", "---"),
            ("***", "---"),
            ("before\n\n---\n\nafter", "before\n\n---\n\nafter"),
            (
                "first paragraph\n\nsecond paragraph",
                "first paragraph\n\nsecond paragraph",
            ),
            ("a & b < c > d", "a &amp; b &lt; c &gt; d"),
            (
                r"literal \* \_ \[ \] \` \~ \\ star",
                r"literal \* \_ \[ \] \` \~ \\ star",
            ),
        ];
        for (input, expected) in fixtures {
            let output = serialize_markdown(input);
            assert_eq!(output, expected, "fixture input: {input:?}");
            assert!(
                !output.contains('}'),
                "serializer emitted brace: {output:?}"
            );
            assert_eq!(
                serialize_markdown(&output),
                expected,
                "fixture did not round-trip: {input:?}"
            );
        }
    }

    #[test]
    fn rich_markdown_lines_style_every_construct() {
        let source = "# Heading 1\nParagraph **bold** *italic* ++under++ ~~strike~~ [link](https://lichess.org) &amp; &lt; &gt;\n- bullet\n  1. nested\n> quote\n---";
        let lines = build_rich_lines(source);
        let h1 = lines
            .iter()
            .find(|line| line.display == "Heading 1")
            .unwrap();
        assert!(h1.font_size > theme::scaled_font(14.0));
        let paragraph = lines
            .iter()
            .find(|line| line.display.starts_with("Paragraph "))
            .unwrap();
        assert!(paragraph.display.contains('&'));
        assert!(paragraph.display.contains('<'));
        assert!(!paragraph.display.contains("**"));
        let bold = paragraph
            .spans
            .iter()
            .find(|span| span_text(&paragraph.display, span) == "bold")
            .unwrap();
        assert!(bold.style.bold);
        let italic = paragraph
            .spans
            .iter()
            .find(|span| span_text(&paragraph.display, span) == "italic")
            .unwrap();
        assert!(italic.style.italic);
        let underline = paragraph
            .spans
            .iter()
            .find(|span| span_text(&paragraph.display, span) == "under")
            .unwrap();
        assert!(underline.style.underline);
        let strike = paragraph
            .spans
            .iter()
            .find(|span| span_text(&paragraph.display, span) == "strike")
            .unwrap();
        assert!(strike.style.strike);
        let link = paragraph
            .spans
            .iter()
            .find(|span| span_text(&paragraph.display, span) == "link")
            .unwrap();
        assert!(link.style.link);
        let bullet = lines
            .iter()
            .find(|line| line.display.starts_with('•'))
            .unwrap();
        assert!(bullet.display.ends_with(" bullet"));
        let ordered = lines
            .iter()
            .find(|line| line.display.starts_with("  1."))
            .unwrap();
        assert!(ordered.display.ends_with(" nested"));
        let quote = lines.iter().find(|line| line.quote_depth == 1).unwrap();
        assert_eq!(quote.display, "quote");
        assert!(lines.iter().any(|line| line.rule));
    }

    #[gpui::test]
    fn toolbar_constructs_and_source_mode_emit_tiptap_markdown(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });
        let run = |view: &gpui::Entity<Comment>,
                   cx: &mut gpui::VisualTestContext,
                   action: ToolbarAction| {
            view.update_in(cx, |view, window, cx| {
                view.run_toolbar_action(action, window, cx);
            });
        };
        view.update(cx, |view, cx| view.set_text("hello".into(), cx));
        view.update_in(cx, |view, _, cx| {
            view.selected_range = 0..5;
            cx.notify();
        });
        run(&view, cx, ToolbarAction::Bold);
        view.update(cx, |view, _| assert_eq!(view.text(), "**hello**"));
        run(&view, cx, ToolbarAction::Bold);
        run(&view, cx, ToolbarAction::Italic);
        view.update(cx, |view, _| assert_eq!(view.text(), "*hello*"));
        run(&view, cx, ToolbarAction::Italic);
        run(&view, cx, ToolbarAction::Underline);
        view.update(cx, |view, _| assert_eq!(view.text(), "++hello++"));
        run(&view, cx, ToolbarAction::Underline);
        run(&view, cx, ToolbarAction::Strike);
        view.update(cx, |view, _| assert_eq!(view.text(), "~~hello~~"));
        run(&view, cx, ToolbarAction::Strike);
        run(&view, cx, ToolbarAction::Clear);
        view.update(cx, |view, _| assert_eq!(view.text(), "hello"));

        for level in 1..=4u8 {
            view.update(cx, |view, cx| view.set_text("Title".into(), cx));
            view.update_in(cx, |view, _, cx| {
                view.selected_range = 0..5;
                cx.notify();
            });
            run(&view, cx, ToolbarAction::Heading(level));
            let expected = format!("{} Title", "#".repeat(level as usize));
            view.update(cx, |view, _| assert_eq!(view.text(), expected));
            run(&view, cx, ToolbarAction::Heading(level));
            view.update(cx, |view, _| assert_eq!(view.text(), "Title"));
        }

        view.update(cx, |view, cx| view.set_text("one\ntwo".into(), cx));
        view.update_in(cx, |view, _, cx| {
            view.selected_range = 0..7;
            cx.notify();
        });
        run(&view, cx, ToolbarAction::BulletList);
        view.update(cx, |view, _| assert_eq!(view.text(), "- one\n- two"));
        run(&view, cx, ToolbarAction::BulletList);
        view.update(cx, |view, _| assert_eq!(view.text(), "one\ntwo"));
        run(&view, cx, ToolbarAction::OrderedList);
        view.update(cx, |view, _| assert_eq!(view.text(), "1. one\n2. two"));

        view.update(cx, |view, cx| view.set_text("quoted".into(), cx));
        run(&view, cx, ToolbarAction::Quote);
        view.update(cx, |view, _| assert_eq!(view.text(), "> quoted"));
        run(&view, cx, ToolbarAction::Quote);
        view.update(cx, |view, _| assert_eq!(view.text(), "quoted"));

        view.update(cx, |view, cx| view.set_text("before".into(), cx));
        view.update_in(cx, |view, _, cx| {
            view.selected_range = 6..6;
            cx.notify();
        });
        run(&view, cx, ToolbarAction::Rule);
        view.update(cx, |view, _| assert_eq!(view.text(), "before\n\n---"));

        view.update(cx, |view, cx| {
            view.set_text("[docs](https://lichess.org)".into(), cx)
        });
        view.update_in(cx, |view, _, cx| {
            view.selected_range = 1..5;
            cx.notify();
        });
        run(&view, cx, ToolbarAction::Unlink);
        view.update(cx, |view, _| assert_eq!(view.text(), "docs"));

        // Source mode is raw; formatting is disabled there. Switching back
        // canonicalizes through the Tiptap serializer.
        view.update(cx, |view, cx| {
            view.set_text("  1) one\n  2) two  ".into(), cx)
        });
        run(&view, cx, ToolbarAction::Source);
        view.update(cx, |view, _| assert!(view.source_mode));
        run(&view, cx, ToolbarAction::Bold);
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "  1) one\n  2) two  ")
        });
        run(&view, cx, ToolbarAction::Source);
        view.update(cx, |view, _| {
            assert!(!view.source_mode);
            assert_eq!(view.text(), "1. one\n2. two");
        });
    }

    #[gpui::test]
    fn tiptap_comment_shortcuts_and_toolbar_debug_selectors(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("hello");
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("u"));
        view.update(cx, |view, _| assert_eq!(view.text(), "++hello++"));
        cx.simulate_keystrokes(shortcut!("u"));
        cx.simulate_keystrokes(shortcut!("shift-s"));
        view.update(cx, |view, _| assert_eq!(view.text(), "~~hello~~"));
        cx.simulate_keystrokes(shortcut!("shift-s"));
        cx.simulate_keystrokes(shortcut!("shift-x"));
        view.update(cx, |view, _| assert_eq!(view.text(), "~~hello~~"));
        cx.simulate_keystrokes(shortcut!("shift-x"));
        cx.simulate_keystrokes(shortcut!("alt-1"));
        view.update(cx, |view, _| assert_eq!(view.text(), "# hello"));
        cx.simulate_keystrokes(shortcut!("alt-2"));
        view.update(cx, |view, _| assert_eq!(view.text(), "## hello"));
        cx.simulate_keystrokes(shortcut!("alt-1"));
        view.update(cx, |view, _| assert_eq!(view.text(), "# hello"));
        cx.simulate_keystrokes(shortcut!("alt-1"));
        view.update(cx, |view, _| assert_eq!(view.text(), "hello"));

        view.update(cx, |view, cx| view.set_text("one\ntwo".into(), cx));
        view.update_in(cx, |view, _, cx| {
            view.selected_range = 0..7;
            cx.notify();
        });
        cx.simulate_keystrokes(shortcut!("shift-8"));
        view.update(cx, |view, _| assert_eq!(view.text(), "- one\n- two"));
        cx.simulate_keystrokes(shortcut!("shift-8"));
        cx.simulate_keystrokes(shortcut!("shift-7"));
        view.update(cx, |view, _| assert_eq!(view.text(), "1. one\n2. two"));

        view.update(cx, |view, cx| view.set_text("quoted".into(), cx));
        cx.simulate_keystrokes(shortcut!("shift-b"));
        view.update(cx, |view, _| assert_eq!(view.text(), "> quoted"));

        for id in [
            "comment-bold",
            "comment-italic",
            "comment-underline",
            "comment-strike",
            "comment-clear",
            "comment-h1",
            "comment-h2",
            "comment-h3",
            "comment-h4",
            "comment-blockquote",
            "comment-hr",
            "comment-bullet-list",
            "comment-ordered-list",
            "comment-link",
            "comment-unlink",
            "comment-source",
        ] {
            assert!(
                cx.debug_bounds(id).is_some(),
                "missing toolbar control {id}"
            );
        }
    }

    #[gpui::test]
    fn closing_brace_is_blocked_with_inline_hint(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("hello}");
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello");
            assert!(view.brace_hint);
        });
        assert!(cx.debug_bounds("comment-brace-hint").is_some());
        cx.simulate_input("!");
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello!");
            assert!(!view.brace_hint);
        });
        assert!(cx.debug_bounds("comment-brace-hint").is_none());

        // Pasting mixed text drops closing braces and keeps the rest.
        cx.write_to_clipboard(ClipboardItem::new_string("a}b".into()));
        cx.simulate_keystrokes(shortcut!("v"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello!ab");
            assert!(view.brace_hint);
        });
        // Pasting only a closing brace leaves the content unchanged.
        cx.write_to_clipboard(ClipboardItem::new_string("}".into()));
        cx.simulate_keystrokes(shortcut!("v"));
        view.update(cx, |view, _| assert_eq!(view.text(), "hello!ab"));
        // Toolbar link insertion rejects a clipboard URL containing a brace.
        cx.write_to_clipboard(ClipboardItem::new_string("https://example.test/}".into()));
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("k"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello!ab");
            assert!(view.brace_hint);
        });
        // Source mode blocks braces too.
        view.update_in(cx, |view, window, cx| {
            view.toggle_source_mode(&ToggleSourceMode, window, cx);
            assert!(view.source_mode);
            assert!(!view.brace_hint);
        });
        cx.simulate_input("xy}");
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello!abxy");
            assert!(view.brace_hint);
        });
    }

    #[gpui::test]
    fn debug_selector_and_click_still_focus_input(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            window.focus(&view.focus_handle, cx);
            view
        });
        let bounds = cx
            .debug_bounds("comment")
            .expect("comment selector remains");
        cx.simulate_click(bounds.center(), Default::default());
        cx.simulate_input("ok");
        view.update(cx, |view, _| assert_eq!(view.text(), "ok"));
        assert!(cx.debug_bounds("comment-bold").is_some());
        assert!(cx.debug_bounds("comment-italic").is_some());
    }
}
