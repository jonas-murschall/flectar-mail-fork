//! Email HTML that browsers and Outlook disagree on, rewritten for a client
//! that is not Outlook. Conditional comments, Office namespaces and `mso-`
//! declarations are resolved before the sanitizer sees the markup, so a
//! newsletter keeps the fallback a non-Outlook reader is meant to show.

/// Rewrite `html` for a reader that is not Microsoft Outlook.
pub fn prepare_email_html(html: &str) -> String {
    let revealed = resolve_conditional_comments(html);
    let without_office = rewrite_office_markup(&revealed);
    let css = strip_mso_css(&without_office);
    presentational_attributes(&css)
}

fn resolve_conditional_comments(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    let mut hide_depth = 0usize;
    while let Some(start) = find_markup(rest) {
        if hide_depth == 0 {
            out.push_str(&rest[..start]);
        }
        let tail = &rest[start..];
        if let Some(raw_end) = raw_element_end(tail) {
            if hide_depth == 0 {
                out.push_str(&tail[..raw_end]);
            }
            rest = &tail[raw_end..];
            continue;
        }
        if tail.starts_with("<!--") {
            let (comment, after) = split_comment(tail);
            match conditional(comment) {
                Some(Conditional::Hidden { keep, body }) => {
                    if hide_depth == 0 && keep {
                        out.push_str(&resolve_conditional_comments(body));
                    }
                }
                Some(Conditional::RevealStart { keep }) => {
                    if !keep {
                        hide_depth += 1;
                    }
                }
                Some(Conditional::RevealEnd) => {
                    hide_depth = hide_depth.saturating_sub(1);
                }
                None => {
                    if hide_depth == 0 {
                        out.push_str(comment);
                    }
                }
            }
            rest = after;
            continue;
        }
        let next = tail[1..]
            .find(['<', '\0'])
            .map(|index| index + 1)
            .unwrap_or(tail.len());
        if hide_depth == 0 {
            out.push_str(&tail[..next]);
        }
        rest = &tail[next..];
    }
    if hide_depth == 0 {
        out.push_str(rest);
    }
    out
}

fn find_markup(html: &str) -> Option<usize> {
    html.find('<')
}

fn split_comment(html: &str) -> (&str, &str) {
    match html[4..].find("-->") {
        Some(end) => {
            let close = 4 + end + 3;
            (&html[..close], &html[close..])
        }
        None => (html, ""),
    }
}

enum Conditional<'a> {
    /// `<!--[if EXPR]>…<![endif]-->`. The body is kept only when `keep`.
    Hidden {
        keep: bool,
        body: &'a str,
    },
    /// `<!--[if EXPR]><!-->` … `<!--<![endif]-->`.
    RevealStart {
        keep: bool,
    },
    RevealEnd,
}

fn conditional(comment: &str) -> Option<Conditional<'_>> {
    let inner = comment.strip_prefix("<!--")?.strip_suffix("-->")?.trim();
    if inner.eq_ignore_ascii_case("<![endif]") || inner.eq_ignore_ascii_case("[endif]") {
        return Some(Conditional::RevealEnd);
    }
    let rest = inner.strip_prefix("[if ")?;
    let (expr, after) = rest.split_once(']')?;
    let keep = condition_holds(expr.trim());
    let after = after.trim();
    // Downlevel-revealed comments end the conditional and leave the markup
    // after them as real HTML, until `<!--<![endif]-->`.
    if after.is_empty() || after == "<!" || after.starts_with("><!--") || after.starts_with("><!") {
        return Some(Conditional::RevealStart { keep });
    }
    let body = after
        .strip_suffix("<![endif]")
        .or_else(|| after.strip_suffix("<![endif]>"))
        .unwrap_or(after)
        .trim();
    Some(Conditional::Hidden { keep, body })
}

/// Whether a conditional-comment expression is true for this reader.
/// Outlook (`mso`) and Internet Explorer (`IE`) are both false here.
fn condition_holds(expr: &str) -> bool {
    let expr = expr.trim();
    if expr.is_empty() {
        return false;
    }
    if let Some(inner) = strip_parens(expr) {
        return condition_holds(inner);
    }
    if let Some((left, right)) = split_top(expr, '|') {
        return condition_holds(left) || condition_holds(right);
    }
    if let Some((left, right)) = split_top(expr, '&') {
        return condition_holds(left) && condition_holds(right);
    }
    if let Some(rest) = expr.strip_prefix('!') {
        return !condition_holds(rest);
    }
    let mut parts = expr.split_whitespace();
    let first = parts.next().unwrap_or("");
    match first.to_ascii_lowercase().as_str() {
        "mso" | "ie" => false,
        "true" => true,
        "false" => false,
        "gte" | "gt" | "lte" | "lt" => {
            // Version tests name mso or IE. This reader is neither.
            false
        }
        _ => false,
    }
}

fn strip_parens(expr: &str) -> Option<&str> {
    let expr = expr.trim();
    if !(expr.starts_with('(') && expr.ends_with(')')) {
        return None;
    }
    let mut depth = 0i32;
    for (index, ch) in expr.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 && index + 1 != expr.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    (depth == 0).then_some(expr[1..expr.len() - 1].trim())
}

fn split_top(expr: &str, sep: char) -> Option<(&str, &str)> {
    let mut depth = 0i32;
    for (index, ch) in expr.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ if ch == sep && depth == 0 => {
                return Some((expr[..index].trim(), expr[index + ch.len_utf8()..].trim()));
            }
            _ => {}
        }
    }
    None
}

fn raw_element_end(html: &str) -> Option<usize> {
    let lower_start = html.get(..16).unwrap_or(html).to_ascii_lowercase();
    let name = ["script", "style", "textarea", "title"]
        .into_iter()
        .find(|name| {
            lower_start.starts_with(&format!("<{name}"))
                && lower_start
                    .as_bytes()
                    .get(1 + name.len())
                    .is_none_or(|byte| !byte.is_ascii_alphanumeric())
        })?;
    let open_end = html.find('>')? + 1;
    let close = format!("</{name}");
    let lower = html.to_ascii_lowercase();
    let close_at = lower[open_end..].find(&close)?;
    let end = open_end + close_at;
    let tag_end = html[end..].find('>')? + 1;
    Some(end + tag_end)
}

fn rewrite_office_markup(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        if let Some(raw_end) = raw_element_end(tail) {
            out.push_str(&tail[..raw_end]);
            rest = &tail[raw_end..];
            continue;
        }
        if tail.starts_with("<!--") {
            let (comment, after) = split_comment(tail);
            out.push_str(comment);
            rest = after;
            continue;
        }
        let Some(tag_end) = tag_end(tail) else {
            out.push_str(tail);
            return out;
        };
        let tag = &tail[..=tag_end];
        if let Some(rewritten) = rewrite_office_tag(tag, &tail[tag_end + 1..]) {
            out.push_str(&rewritten.markup);
            rest = &tail[rewritten.consumed..];
            continue;
        }
        out.push_str(tag);
        rest = &tail[tag_end + 1..];
    }
    out.push_str(rest);
    out
}

struct Rewritten {
    markup: String,
    consumed: usize,
}

fn rewrite_office_tag(tag: &str, after: &str) -> Option<Rewritten> {
    let name = tag_name(tag)?;
    if name.eq_ignore_ascii_case("o:p") {
        return Some(unwrap_or_drop(tag, after, "o:p", true));
    }
    if name.eq_ignore_ascii_case("v:roundrect")
        || name.eq_ignore_ascii_case("v:rect")
        || name.eq_ignore_ascii_case("v:oval")
        || name.eq_ignore_ascii_case("v:shape")
    {
        return Some(vml_button(tag, after, name));
    }
    if name.eq_ignore_ascii_case("v:background") || name.eq_ignore_ascii_case("v:group") {
        return Some(vml_surface(tag, after, name));
    }
    if is_office_name(name) {
        let drop_children = name.eq_ignore_ascii_case("xml")
            || name.to_ascii_lowercase().starts_with("w:")
            || name.eq_ignore_ascii_case("o:officedocumentsettings");
        return Some(unwrap_or_drop(tag, after, name, !drop_children));
    }
    None
}

fn unwrap_or_drop(tag: &str, after: &str, name: &str, keep_children: bool) -> Rewritten {
    if tag.ends_with("/>") || is_void_office(name) {
        return Rewritten {
            markup: String::new(),
            consumed: tag.len(),
        };
    }
    let close = format!("</{name}");
    let lower_after = after.to_ascii_lowercase();
    let Some(close_at) = lower_after.find(&close) else {
        return Rewritten {
            markup: String::new(),
            consumed: tag.len(),
        };
    };
    let inner = &after[..close_at];
    let close_end = after[close_at..]
        .find('>')
        .map(|end| close_at + end + 1)
        .unwrap_or(after.len());
    Rewritten {
        markup: if keep_children {
            inner.to_string()
        } else {
            String::new()
        },
        consumed: tag.len() + close_end,
    }
}

fn vml_button(tag: &str, after: &str, name: &str) -> Rewritten {
    let unwrapped = unwrap_or_drop(tag, after, name, true);
    let href = attr(tag, "href").filter(|value| safe_href(value));
    let fill = attr(tag, "fillcolor").unwrap_or("#2f6fed");
    let color = attr(tag, "strokecolor").unwrap_or("#ffffff");
    let label = text_content(&unwrapped.markup);
    let label = if label.trim().is_empty() {
        " "
    } else {
        label.trim()
    };
    let mut style = format!(
        "display:inline-block;padding:10px 18px;background:{fill};color:{color};text-decoration:none;border-radius:4px"
    );
    if let Some(image) = vml_image(&unwrapped.markup) {
        style.push_str(&format!(
            ";background-image:url('{}');background-repeat:no-repeat;background-size:cover",
            escape_attr(image)
        ));
    }
    if let Some(width) = css_length(tag, "width") {
        style.push_str(&format!(";width:{width}"));
    }
    let markup = if let Some(href) = href {
        format!(
            "<a href=\"{}\" style=\"{style}\">{}</a>",
            escape_attr(href),
            escape_text(label)
        )
    } else if label.trim().is_empty() && vml_image(&unwrapped.markup).is_none() {
        String::new()
    } else {
        format!("<span style=\"{style}\">{}</span>", escape_text(label))
    };
    Rewritten {
        markup,
        consumed: unwrapped.consumed,
    }
}

/// A VML background or group becomes a block that keeps its fill and children.
fn vml_surface(tag: &str, after: &str, name: &str) -> Rewritten {
    let unwrapped = unwrap_or_drop(tag, after, name, true);
    let fill = attr(tag, "fillcolor").unwrap_or("transparent");
    let mut style = format!("display:block;background:{fill}");
    if let Some(image) = vml_image(&unwrapped.markup).or_else(|| {
        attr(tag, "src").filter(|value| safe_image(value))
    }) {
        style.push_str(&format!(
            ";background-image:url('{}');background-repeat:no-repeat",
            escape_attr(image)
        ));
    }
    let inner = rewrite_office_markup(&unwrapped.markup);
    Rewritten {
        markup: format!("<div style=\"{style}\">{inner}</div>"),
        consumed: unwrapped.consumed,
    }
}

/// The picture a `v:fill` or `v:imagedata` names, when the address is safe.
fn vml_image(html: &str) -> Option<&str> {
    let lower = html.to_ascii_lowercase();
    for name in ["v:fill", "v:imagedata"] {
        let mut search = 0;
        while let Some(rel) = lower[search..].find(name) {
            let at = search + rel;
            let tail = &html[at.saturating_sub(1)..];
            if tail.starts_with('<')
                && let Some(end) = tag_end(tail)
                && let Some(src) = attr(&tail[..=end], "src").filter(|value| safe_image(value))
            {
                return Some(src);
            }
            search = at + name.len();
        }
    }
    None
}

fn safe_image(value: &str) -> bool {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("cid:")
        || lower.starts_with("data:image/")
        || (!lower.contains(':') && !value.is_empty())
}

fn is_office_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("o:")
        || lower.starts_with("v:")
        || lower.starts_with("w:")
        || lower.starts_with("m:")
        || lower == "xml"
}

fn is_void_office(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "v:fill" | "v:stroke" | "v:imagedata" | "v:path" | "o:lock"
    )
}

fn strip_mso_css(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let lower = tail.get(..8).unwrap_or(tail).to_ascii_lowercase();
        if lower.starts_with("<style") {
            let Some(open_end) = tail.find('>') else {
                out.push_str(tail);
                return out;
            };
            out.push_str(&tail[..=open_end]);
            let body = &tail[open_end + 1..];
            let lower_body = body.to_ascii_lowercase();
            let Some(close_at) = lower_body.find("</style") else {
                out.push_str(&strip_mso_declarations(body));
                return out;
            };
            out.push_str(&strip_mso_declarations(&body[..close_at]));
            rest = &body[close_at..];
            continue;
        }
        let Some(end) = tag_end(tail) else {
            out.push_str(tail);
            return out;
        };
        out.push_str(&strip_mso_style_attr(&tail[..=end]));
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn strip_mso_style_attr(tag: &str) -> String {
    let Some(style_at) = find_attr(tag, "style") else {
        return tag.to_string();
    };
    let (before, value, after) = style_at;
    format!("{before}style=\"{}\"{after}", strip_mso_declarations(value))
}

fn strip_mso_declarations(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while !rest.is_empty() {
        let trimmed = rest.trim_start();
        let lead = rest.len() - trimmed.len();
        out.push_str(&rest[..lead]);
        rest = trimmed;
        if rest.starts_with("/*")
            && let Some(end) = rest.find("*/")
        {
            out.push_str(&rest[..end + 2]);
            rest = &rest[end + 2..];
            continue;
        }
        let lower = rest.to_ascii_lowercase();
        if (lower.starts_with("@-ms-viewport") || lower.starts_with("@viewport"))
            && let Some(block) = balanced_block(rest)
        {
            rest = &rest[block..];
            continue;
        }
        if let Some(open) = rest.find('{') {
            let semi = rest.find(';').unwrap_or(rest.len());
            if open < semi
                && let Some(block) = balanced_block(rest)
            {
                // `* html` and `* + html` are Outlook and old Internet Explorer
                // only. The fallback rule beside them stays.
                if !is_outlook_selector(&rest[..open]) {
                    out.push_str(&rest[..=open]);
                    out.push_str(&strip_mso_declarations(&rest[open + 1..block - 1]));
                    out.push('}');
                }
                rest = &rest[block..];
                continue;
            }
        }
        let decl_end = declaration_end(rest);
        let decl = &rest[..decl_end];
        if is_mso_hide(decl) {
            // Outlook hides this with mso-hide. Keep it hidden for this reader
            // too, so the fallback beside it stays the visible one.
            out.push_str("display:none");
            if decl.trim_end().ends_with(';') {
                out.push(';');
            }
        } else if !is_mso_declaration(decl) {
            out.push_str(decl);
        }
        rest = &rest[decl_end..];
    }
    out
}

fn is_mso_hide(decl: &str) -> bool {
    let Some((name, value)) = decl.split_once(':') else {
        return false;
    };
    name.trim().eq_ignore_ascii_case("mso-hide")
        && value
            .trim()
            .trim_end_matches(';')
            .trim()
            .eq_ignore_ascii_case("all")
}

fn is_outlook_selector(selector: &str) -> bool {
    let compact: String = selector
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    compact.starts_with("*html") || compact.starts_with("*+html")
}

fn is_mso_declaration(decl: &str) -> bool {
    let name = decl.split(':').next().unwrap_or("").trim();
    // `*width` and `_width` are property hacks for Outlook and old Internet
    // Explorer. A real property never starts that way.
    if name.starts_with(['*', '_']) {
        return true;
    }
    let name = name
        .trim_start_matches('#')
        .to_ascii_lowercase();
    name.starts_with("mso-") || name.starts_with("-ms-")
}

/// Newsletter tables often set width, color and alignment as attributes.
/// Blitz reads CSS, so those attributes become inline declarations. A table's
/// `cellpadding` becomes padding on its cells.
fn presentational_attributes(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    let mut cell_padding: Vec<Option<String>> = Vec::new();
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        if tail.starts_with("<!--") {
            let (comment, after) = split_comment(tail);
            out.push_str(comment);
            rest = after;
            continue;
        }
        let Some(end) = tag_end(tail) else {
            out.push_str(tail);
            return out;
        };
        let tag = &tail[..=end];
        if let Some(name) = closing_name(tag) {
            if name.eq_ignore_ascii_case("table") {
                cell_padding.pop();
            }
            out.push_str(tag);
        } else if let Some(name) = tag_name(tag) {
            let lower = name.to_ascii_lowercase();
            if lower == "table" {
                cell_padding.push(length_attr(tag, "cellpadding"));
            }
            let padding = if lower == "td" || lower == "th" {
                cell_padding.last().and_then(|padding| padding.as_deref())
            } else {
                None
            };
            out.push_str(&apply_presentational(tag, &lower, padding));
        } else {
            out.push_str(tag);
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn closing_name(tag: &str) -> Option<&str> {
    let tag = tag.strip_prefix("</")?;
    let end = tag
        .find(|ch: char| ch.is_ascii_whitespace() || ch == '>')
        .unwrap_or(tag.len());
    Some(&tag[..end])
}

fn apply_presentational(tag: &str, name: &str, cell_padding: Option<&str>) -> String {
    if !matches!(name, "table" | "tr" | "td" | "th") {
        return tag.to_string();
    }
    let mut extra = String::new();
    if let Some(width) = length_attr(tag, "width") {
        extra.push_str(&format!("width:{width};"));
    }
    if let Some(height) = length_attr(tag, "height") {
        extra.push_str(&format!("height:{height};"));
    }
    if let Some(color) = color_attr(tag, "bgcolor") {
        extra.push_str(&format!("background-color:{color};"));
    }
    if name == "table" {
        if let Some(spacing) = length_attr(tag, "cellspacing") {
            extra.push_str(&format!("border-spacing:{spacing};"));
        }
        if attr(tag, "border").is_some_and(|border| border == "0") {
            extra.push_str("border-width:0;");
        }
        if attr(tag, "align").is_some_and(|align| align.eq_ignore_ascii_case("center")) {
            extra.push_str("margin-left:auto;margin-right:auto;");
        }
    }
    if matches!(name, "td" | "th" | "tr") {
        if let Some(align) = keyword_attr(tag, "align", &["left", "center", "right", "justify"]) {
            extra.push_str(&format!("text-align:{align};"));
        }
        if let Some(valign) = keyword_attr(tag, "valign", &["top", "middle", "bottom", "baseline"])
        {
            extra.push_str(&format!("vertical-align:{valign};"));
        }
    }
    if matches!(name, "td" | "th")
        && let Some(padding) = cell_padding
        && attr(tag, "style").is_none_or(|style| !style.to_ascii_lowercase().contains("padding"))
    {
        extra.push_str(&format!("padding:{padding};"));
    }
    if extra.is_empty() {
        tag.to_string()
    } else {
        merge_style(tag, &extra)
    }
}

fn length_attr(tag: &str, name: &str) -> Option<String> {
    let value = attr(tag, name)?.trim();
    if value.is_empty()
        || !value
            .chars()
            .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | '%' | 'p' | 'x'))
    {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    if lower.ends_with('%') || lower.ends_with("px") {
        Some(lower)
    } else if lower.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
        Some(format!("{lower}px"))
    } else {
        None
    }
}

fn color_attr(tag: &str, name: &str) -> Option<String> {
    let value = attr(tag, name)?.trim();
    let lower = value.to_ascii_lowercase();
    let hex = lower.strip_prefix('#').unwrap_or(&lower);
    let plain = hex.chars().all(|ch| ch.is_ascii_hexdigit())
        && matches!(hex.len(), 3 | 4 | 6 | 8)
        && lower.starts_with('#');
    let named = lower.chars().all(|ch| ch.is_ascii_alphabetic()) && (1..=20).contains(&lower.len());
    if plain || named { Some(lower) } else { None }
}

fn keyword_attr<'a>(tag: &'a str, name: &str, allowed: &[&str]) -> Option<String> {
    let value = attr(tag, name)?.trim().to_ascii_lowercase();
    allowed
        .iter()
        .any(|word| *word == value)
        .then_some(value)
}

fn merge_style(tag: &str, extra: &str) -> String {
    if let Some((before, value, after)) = find_attr(tag, "style") {
        let sep = if value.trim().is_empty() || value.trim_end().ends_with(';') {
            ""
        } else {
            ";"
        };
        format!("{before}style=\"{value}{sep}{extra}\"{after}")
    } else if let Some(end) = tag.rfind('>') {
        let slash = tag[..end].trim_end().ends_with('/');
        let head = tag[..end].trim_end().trim_end_matches('/').trim_end();
        if slash {
            format!("{head} style=\"{extra}\" />")
        } else {
            format!("{head} style=\"{extra}\">")
        }
    } else {
        tag.to_string()
    }
}

fn declaration_end(css: &str) -> usize {
    let mut depth = 0i32;
    let mut quote = None;
    for (index, ch) in css.char_indices() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '{' => depth += 1,
            ')' | '}' => depth -= 1,
            ';' if depth <= 0 => return index + 1,
            _ => {}
        }
    }
    css.len()
}

fn balanced_block(css: &str) -> Option<usize> {
    let open = css.find('{')?;
    let mut depth = 0i32;
    for (index, ch) in css[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + index + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn tag_end(tag: &str) -> Option<usize> {
    let mut quote = None;
    for (index, ch) in tag.char_indices().skip(1) {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '>' => return Some(index),
            _ => {}
        }
    }
    None
}

fn tag_name(tag: &str) -> Option<&str> {
    let tag = tag.strip_prefix('<')?;
    if tag.starts_with('/') || tag.starts_with('!') {
        return None;
    }
    let end = tag
        .find(|ch: char| ch.is_ascii_whitespace() || ch == '>' || ch == '/')
        .unwrap_or(tag.len());
    Some(&tag[..end])
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    find_attr(tag, name).map(|(_, value, _)| value)
}

fn find_attr<'a>(tag: &'a str, name: &str) -> Option<(&'a str, &'a str, &'a str)> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{name}=");
    let mut search = 0;
    while let Some(rel) = lower[search..].find(&needle) {
        let at = search + rel;
        let before = tag[..at].chars().last();
        if before.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == ':') {
            search = at + needle.len();
            continue;
        }
        let value_at = at + needle.len();
        let rest = &tag[value_at..];
        let (value, end) =
            if let Some(quote) = rest.chars().next().filter(|ch| *ch == '"' || *ch == '\'') {
                let inner = &rest[quote.len_utf8()..];
                let close = inner.find(quote)?;
                (
                    &inner[..close],
                    value_at + quote.len_utf8() + close + quote.len_utf8(),
                )
            } else {
                let close = rest
                    .find(|ch: char| ch.is_ascii_whitespace() || ch == '>')
                    .unwrap_or(rest.len());
                (&rest[..close], value_at + close)
            };
        return Some((&tag[..at], value, &tag[end..]));
    }
    None
}

fn css_length(tag: &str, property: &str) -> Option<String> {
    let style = attr(tag, "style")?;
    for decl in style.split(';') {
        let (name, value) = decl.split_once(':')?;
        if name.trim().eq_ignore_ascii_case(property) {
            let value = value.trim();
            if !value.is_empty()
                && value
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '%' | '-'))
            {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn safe_href(value: &str) -> bool {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
        || (!lower.contains(':') && !value.is_empty())
}

fn text_content(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let Some(end) = tag_end(tail) else {
            break;
        };
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    decode_basic_entities(&out)
}

fn decode_basic_entities(text: &str) -> String {
    text.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
}

fn escape_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
}

fn escape_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outlook_only_conditional_comments_are_dropped() {
        let html = r#"<p>Before</p><!--[if mso]><table><tr><td>Outlook only</td></tr></table><![endif]--><p>After</p>"#;
        let prepared = prepare_email_html(html);
        assert!(!prepared.contains("Outlook only"), "{prepared}");
        assert!(prepared.contains("Before"), "{prepared}");
        assert!(prepared.contains("After"), "{prepared}");
    }

    #[test]
    fn downlevel_revealed_fallback_stays() {
        let html = "<!--[if mso]><v:roundrect href=\"https://evil.example\"><center>VML</center></v:roundrect><![endif]--><!--[if !mso]><!--><a href=\"https://news.example/offer\">Read</a><!--<![endif]-->";
        let prepared = prepare_email_html(html);
        assert!(
            prepared.contains("https://news.example/offer"),
            "{prepared}"
        );
        assert!(prepared.contains(">Read</a>"), "{prepared}");
        assert!(!prepared.contains("VML"), "{prepared}");
        assert!(!prepared.contains("evil.example"), "{prepared}");
    }

    #[test]
    fn office_paragraphs_keep_their_spacing_text() {
        let html = r#"<p class="MsoNormal">Hi Maya,<o:p></o:p></p><p class="MsoNormal"><o:p>&nbsp;</o:p></p>"#;
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("Hi Maya,"), "{prepared}");
        assert!(prepared.contains("&nbsp;"), "{prepared}");
        assert!(!prepared.contains("o:p"), "{prepared}");
    }

    #[test]
    fn a_bare_vml_button_becomes_a_link() {
        let html = r##"<v:roundrect href="https://news.example/buy" fillcolor="#0b6" style="width:160px"><center>Buy now</center></v:roundrect>"##;
        let prepared = prepare_email_html(html);
        assert!(
            prepared.contains(r#"href="https://news.example/buy""#),
            "{prepared}"
        );
        assert!(prepared.contains("Buy now"), "{prepared}");
        assert!(!prepared.contains("v:roundrect"), "{prepared}");
    }

    #[test]
    fn mso_declarations_leave_and_media_queries_stay() {
        let html = r#"<style>td { mso-table-lspace:0pt; color:#111; } @media screen and (max-width:480px) { .hide-in-desktop { display:block; } } @-ms-viewport { width:320px; }</style><p style="mso-line-height-rule:exactly; margin:0">Hi</p>"#;
        let prepared = prepare_email_html(html);
        assert!(!prepared.contains("mso-table-lspace"), "{prepared}");
        assert!(!prepared.contains("mso-line-height-rule"), "{prepared}");
        assert!(!prepared.contains("@-ms-viewport"), "{prepared}");
        assert!(prepared.contains("color:#111"), "{prepared}");
        assert!(
            prepared.contains("@media screen and (max-width:480px)"),
            "{prepared}"
        );
        assert!(prepared.contains("margin:0"), "{prepared}");
    }

    #[test]
    fn nested_conditionals_keep_the_inner_fallback() {
        let html = "<!--[if !mso]><!--><!--[if mso]>Outlook<![endif]--><p>Shown</p><!--<![endif]-->";
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("Shown"), "{prepared}");
        assert!(!prepared.contains("Outlook"), "{prepared}");
    }

    #[test]
    fn a_version_test_for_outlook_keeps_the_fallback() {
        let html = "<!--[if gte mso 9]><p>Outlook only</p><![endif]--><!--[if !mso]><!--><p>Fallback</p><!--<![endif]-->";
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("Fallback"), "{prepared}");
        assert!(!prepared.contains("Outlook only"), "{prepared}");
    }

    #[test]
    fn a_vml_fill_keeps_its_background_picture() {
        let html = r##"<v:roundrect href="https://news.example/buy" fillcolor="#0b6" style="width:160px"><v:fill src="https://news.example/button.png"/><center>Buy now</center></v:roundrect>"##;
        let prepared = prepare_email_html(html);
        assert!(
            prepared.contains("https://news.example/button.png"),
            "{prepared}"
        );
        assert!(prepared.contains("Buy now"), "{prepared}");
    }

    #[test]
    fn mso_hide_stays_hidden() {
        let html = r#"<p style="mso-hide:all">Hidden spacer</p><p>Visible</p>"#;
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("display:none"), "{prepared}");
        assert!(!prepared.contains("mso-hide"), "{prepared}");
        assert!(prepared.contains("Visible"), "{prepared}");
    }

    #[test]
    fn a_ghost_table_keeps_the_fallback_button() {
        let html = include_str!("../../../../resources/test-emails/ghost-table-newsletter.html");
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("Open the offer"), "{prepared}");
        assert!(
            prepared.contains("https://news.example/offer"),
            "{prepared}"
        );
        assert!(prepared.contains("Right column stays"), "{prepared}");
        assert!(!prepared.contains("role=\"presentation\""), "{prepared}");
    }

    #[test]
    fn table_attributes_become_css() {
        let html = include_str!("../../../../resources/test-emails/nested-attribute-tables.html");
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("width:600px"), "{prepared}");
        assert!(prepared.contains("background-color:#123456"), "{prepared}");
        assert!(prepared.contains("text-align:center"), "{prepared}");
        assert!(prepared.contains("padding:12px"), "{prepared}");
        assert!(prepared.contains("Pay invoice"), "{prepared}");
        assert!(prepared.contains("<table"), "{prepared}");
    }

    #[test]
    fn outlook_list_text_stays_and_property_hacks_go() {
        let html = include_str!("../../../../resources/test-emails/outlook-list.html");
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("Agenda for Monday"), "{prepared}");
        assert!(prepared.contains("Bring the signed copy"), "{prepared}");
        assert!(!prepared.contains("* html"), "{prepared}");
        assert!(!prepared.contains("* + html"), "{prepared}");
        assert!(!prepared.contains("*margin-left"), "{prepared}");
        assert!(!prepared.contains("_margin-left"), "{prepared}");
        assert!(prepared.contains("margin-left: 0") || prepared.contains("margin-left:0"), "{prepared}");
    }

    #[test]
    fn a_vml_textbox_keeps_its_label_and_picture() {
        let html = include_str!("../../../../resources/test-emails/vml-textbox.html");
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("View the receipt"), "{prepared}");
        assert!(
            prepared.contains("https://billing.example/receipt"),
            "{prepared}"
        );
        assert!(
            prepared.contains("https://billing.example/button.png"),
            "{prepared}"
        );
        assert!(!prepared.contains("v:textbox"), "{prepared}");
        assert!(!prepared.contains("v:roundrect"), "{prepared}");
    }

    #[test]
    fn style_comments_are_not_conditional_comments() {
        let html =
            "<style><!--\np.MsoNormal { margin:0 }\n--></style><p class=\"MsoNormal\">Hi</p>";
        let prepared = prepare_email_html(html);
        assert!(prepared.contains("p.MsoNormal { margin:0 }"), "{prepared}");
        assert!(prepared.contains("Hi"), "{prepared}");
    }
}
