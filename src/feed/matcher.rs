use std::collections::{HashMap, HashSet};

use fancy_regex::{Regex as FancyRegex, RegexBuilder as FancyRegexBuilder};
use regex::{RegexBuilder, RegexSet, RegexSetBuilder};
use tracing::warn;

const MAX_RULE_BYTES: usize = 1024;
const REGEX_SIZE_LIMIT: usize = 256 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 32 * 1024;
const REGEX_SET_SIZE_LIMIT: usize = 1 << 20;
const MAX_SET_BUDGET_BYTES: usize = 2 << 20;
const REGEX_BACKTRACK_LIMIT: usize = 100_000;

type SetSlot = (usize, usize);

#[derive(Debug, Clone)]
enum RuleKind {
    Linear(SetSlot),
    Lookahead { positive: Vec<SetSlot>, negative: Vec<SetSlot> },
    Fancy(FancyRegex),
}

#[derive(Debug, Clone, Default)]
enum CompiledInner {
    #[default]
    Empty,
    MatchAll { require_non_empty: bool },
    Rules {
        linear_sets: Vec<RegexSet>,
        has_lookahead: bool,
        rules: Vec<RuleKind>,
        approx_bytes: usize,
    },
}

#[derive(Debug, Clone, Default)]
pub struct CompiledRuleSet(CompiledInner);

fn trim_rule_input(raw: &str) -> &str {
    let s = raw.trim_start();
    let trimmed = s.trim_end();
    if trimmed.len() < s.len() {
        let backslashes = trimmed.bytes().rev().take_while(|&b| b == b'\\').count();
        if backslashes % 2 == 1
            && let Some(ch) = s[trimmed.len()..].chars().next()
        {
            return &s[..trimmed.len() + ch.len_utf8()];
        }
    }
    trimmed
}

pub fn parse_rules_input(input: &str, max_rules: usize) -> Result<Vec<String>, String> {
    let (mut seen_raw, mut seen_norm, mut rules) = (HashSet::new(), HashSet::new(), Vec::new());
    for (idx, line) in input.lines().map(trim_rule_input).enumerate() {
        if line.is_empty() || !seen_raw.insert(line) {
            continue;
        }
        let norm = validate_rule(line).map_err(|e| format!("第 {} 行「{line}」{e}", idx + 1))?;
        if seen_norm.insert(norm.clone()) {
            rules.push(norm);
            if rules.len() > max_rules {
                return Err(format!("单次最多添加 {max_rules} 条规则"));
            }
        }
    }
    if rules.is_empty() {
        return Err("未检测到有效规则".to_string());
    }
    Ok(rules)
}

pub fn validate_rule(raw: &str) -> Result<String, String> {
    let pattern = trim_rule_input(raw);
    if pattern.is_empty() {
        return Err("规则不能为空".to_string());
    }
    if pattern.len() > MAX_RULE_BYTES {
        return Err(format!("规则超过 {MAX_RULE_BYTES} 字节上限"));
    }
    if is_wildcard_pattern(pattern).is_some() {
        return Ok(pattern.to_string());
    }
    if is_shorthand_rule(pattern) {
        let (normalized, clauses) = parse_shorthand_rule(pattern)?;
        let exprs: Vec<String> = clauses.iter().map(|(_, a)| shorthand_alts_to_expr(a)).collect();
        RegexSetBuilder::new(&exprs)
            .size_limit(REGEX_SET_SIZE_LIMIT)
            .dfa_size_limit(0)
            .build()
            .map_err(|_| "规则过长或复杂度超限".to_string())?;
        return Ok(normalized);
    }
    match RegexBuilder::new(&format!("(?is){pattern}"))
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(0)
        .build()
    {
        Ok(_) => Ok(pattern.to_string()),
        Err(regex::Error::CompiledTooBig(_)) => Err("正则复杂度超限".to_string()),
        Err(_) => {
            compile_fancy_pattern(pattern)?;
            Ok(pattern.to_string())
        }
    }
}

fn is_shorthand_rule(pattern: &str) -> bool {
    matches!(pattern.chars().next(), Some('+' | '＋' | '-' | '－'))
}

type ShorthandClause = (bool, Vec<String>);

fn parse_shorthand_rule(pattern: &str) -> Result<(String, Vec<ShorthandClause>), String> {
    let (mut clauses, mut alts, mut term) = (Vec::new(), Vec::new(), String::new());
    let (mut current_pos, mut started, mut trimmed_end, mut escaped) = (None, false, 0usize, false);

    let flush = |term: &mut String, started: &mut bool, end: &mut usize, alts: &mut Vec<String>| {
        term.truncate(*end);
        if term.is_empty() {
            return Err("规则条件不能为空".to_string());
        }
        alts.push(std::mem::take(term));
        *started = false;
        *end = 0;
        Ok(())
    };

    for ch in pattern.chars() {
        if escaped {
            term.push(ch);
            started = true;
            trimmed_end = term.len();
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if matches!(ch, '+' | '＋' | '-' | '－') {
            if let Some(pos) = current_pos {
                flush(&mut term, &mut started, &mut trimmed_end, &mut alts)?;
                clauses.push((pos, std::mem::take(&mut alts)));
            }
            current_pos = Some(matches!(ch, '+' | '＋'));
        } else if matches!(ch, '|' | '｜') {
            if current_pos.is_none() {
                return Err("规则条件不能为空".to_string());
            }
            flush(&mut term, &mut started, &mut trimmed_end, &mut alts)?;
        } else if started || !ch.is_whitespace() {
            term.push(ch);
            started = true;
            if !ch.is_whitespace() {
                trimmed_end = term.len();
            }
        }
    }

    if escaped {
        return Err("转义符末尾缺少字符".to_string());
    }
    let pos = current_pos.ok_or_else(|| "规则不能为空".to_string())?;
    flush(&mut term, &mut started, &mut trimmed_end, &mut alts)?;
    clauses.push((pos, alts));

    let mut normalized = String::with_capacity(pattern.len());
    for (is_pos, group) in &clauses {
        normalized.push(if *is_pos { '+' } else { '-' });
        for (i, alt) in group.iter().enumerate() {
            if i > 0 {
                normalized.push('|');
            }
            for (idx, c) in alt.char_indices() {
                let edge_ws = c.is_whitespace() && (idx == 0 || idx + c.len_utf8() == alt.len());
                if edge_ws || matches!(c, '+' | '-' | '|' | '\\' | '＋' | '－' | '｜') {
                    normalized.push('\\');
                }
                normalized.push(c);
            }
        }
    }
    Ok((normalized, clauses))
}

fn shorthand_alts_to_expr(alts: &[String]) -> String {
    let mut out = String::from("(?is)(?:");
    for (i, a) in alts.iter().enumerate() {
        if i > 0 {
            out.push('|');
        }
        out.push_str(&regex::escape(a));
    }
    out.push(')');
    out
}

fn is_unanchored_lookahead_conjunction(pattern: &str) -> bool {
    let b = pattern.as_bytes();
    let mut i = 0;
    while b[i..].starts_with(b"(?") {
        let mut j = i + 2;
        while j < b.len() && matches!(b[j], b'i' | b'm' | b's' | b'u' | b'x' | b'U' | b'-') {
            j += 1;
        }
        if j > i + 2 && b.get(j) == Some(&b')') {
            i = j + 1;
        } else {
            break;
        }
    }

    let mut groups = 0usize;
    while b[i..].starts_with(b"(?=") || b[i..].starts_with(b"(?!") {
        i += 3;
        let (mut depth, mut cls, mut cls_first, mut esc) = (1usize, 0usize, false, false);
        while i < b.len() && depth > 0 {
            let c = b[i];
            if esc {
                esc = false;
                if cls > 0 {
                    cls_first = false;
                }
            } else if c == b'\\' {
                esc = true;
            } else if cls > 0 {
                if c == b'[' && b[i..].starts_with(b"[:") {
                    cls += 1;
                } else if c == b']' && !cls_first {
                    cls -= 1;
                } else if c == b'^' && cls_first {
                    i += 1;
                    continue;
                }
                cls_first = false;
            } else {
                match c {
                    b'[' => {
                        cls = 1;
                        cls_first = true;
                    }
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
            }
            i += 1;
        }
        if depth != 0 || esc || cls != 0 {
            return false;
        }
        groups += 1;
    }
    groups > 0 && matches!(&pattern[i..], "" | ".*" | ".*?" | ".*$" | ".*\\z")
}

fn compile_fancy_pattern(pattern: &str) -> Result<FancyRegex, String> {
    let expr = if is_unanchored_lookahead_conjunction(pattern) {
        format!(r"(?is)\A(?:{pattern})")
    } else {
        format!("(?is){pattern}")
    };
    FancyRegexBuilder::new(&expr)
        .delegate_size_limit(REGEX_SIZE_LIMIT)
        .delegate_dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .backtrack_limit(REGEX_BACKTRACK_LIMIT)
        .build()
        .map_err(|e| format!("正则语法错误：{e}"))
}

fn is_wildcard_pattern(pattern: &str) -> Option<bool> {
    match pattern {
        ".*" | "^.*$" => Some(false),
        ".+" | "^.+$" => Some(true),
        _ => None,
    }
}

type ChunkedSets = (Vec<RegexSet>, Vec<Option<SetSlot>>, usize);

fn build_chunked_regex_sets(exprs: &[String], strict: bool) -> Result<ChunkedSets, String> {
    if exprs.is_empty() {
        return Ok((Vec::new(), Vec::new(), 0));
    }
    let build = |slice: &[String]| {
        RegexSetBuilder::new(slice)
            .size_limit(REGEX_SET_SIZE_LIMIT)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
            .build()
    };
    let est = |slice: &[String]| -> usize {
        slice.iter().map(|e| e.len().saturating_mul(64)).sum::<usize>().max(4096)
    };
    if let Ok(set) = build(exprs) {
        return Ok((vec![set], (0..exprs.len()).map(|i| Some((0, i))).collect(), est(exprs)));
    }

    let (mut sets, mut slots, mut start, mut total) = (Vec::new(), vec![None; exprs.len()], 0, 0);
    while start < exprs.len() {
        let (mut lo, mut hi, mut best) = (1usize, exprs.len() - start, None);
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            match build(&exprs[start..start + mid]) {
                Ok(set) => {
                    best = Some((mid, set));
                    lo = mid + 1;
                }
                Err(_) if mid == 1 => break,
                Err(_) => hi = mid - 1,
            }
        }
        let Some((taken, set)) = best else {
            if strict {
                return Err("规则集复杂度超限".to_string());
            }
            warn!("skipping oversized linear rule during lenient compile");
            start += 1;
            continue;
        };
        let chunk_bytes = est(&exprs[start..start + taken]).max(64 * 1024);
        if total + chunk_bytes > MAX_SET_BUDGET_BYTES {
            if strict {
                return Err("规则集内存超限".to_string());
            }
            warn!("rule set memory budget reached, keeping compiled prefix");
            break;
        }
        let chunk = sets.len();
        for local in 0..taken {
            slots[start + local] = Some((chunk, local));
        }
        total += chunk_bytes;
        sets.push(set);
        start += taken;
    }
    Ok((sets, slots, total))
}

impl CompiledRuleSet {
    pub fn compile_lenient(patterns: &[String]) -> (Self, usize) {
        Self::compile_internal(patterns, false).unwrap_or((Self::default(), patterns.len()))
    }

    #[cfg(test)]
    pub fn compile(patterns: &[String]) -> Result<Self, String> {
        Self::compile_internal(patterns, true).map(|(s, _)| s)
    }

    #[cfg(test)]
    pub fn match_all(require_non_empty: bool) -> Self {
        Self(CompiledInner::MatchAll { require_non_empty })
    }

    fn compile_internal(patterns: &[String], strict: bool) -> Result<(Self, usize), String> {
        if patterns.is_empty() {
            return Ok((Self::default(), 0));
        }
        let mut wildcard: Option<bool> = None;
        for p in patterns {
            if let Some(req) = is_wildcard_pattern(p) {
                wildcard = Some(wildcard.map_or(req, |prev| prev && req));
            }
        }
        if let Some(require_non_empty) = wildcard {
            if strict {
                for p in patterns.iter().filter(|p| is_wildcard_pattern(p).is_none()) {
                    validate_rule(p)?;
                }
            }
            return Ok((Self(CompiledInner::MatchAll { require_non_empty }), 0));
        }

        enum Raw { Linear(usize), Lookahead(Vec<usize>, Vec<usize>), Fancy(FancyRegex) }
        let (mut linear_exprs, mut index, mut raw_rules) = (Vec::new(), HashMap::new(), Vec::new());
        let (mut fancy_bytes, mut skipped) = (0usize, 0usize);
        let intern = |expr: String, list: &mut Vec<String>, map: &mut HashMap<String, usize>| {
            if let Some(&i) = map.get(&expr) {
                return i;
            }
            let i = list.len();
            list.push(expr.clone());
            map.insert(expr, i);
            i
        };

        for p in patterns {
            if p.len() > MAX_RULE_BYTES {
                if strict {
                    return Err(format!("规则超过 {MAX_RULE_BYTES} 字节上限"));
                }
                skipped += 1;
                continue;
            }
            if is_shorthand_rule(p) {
                match parse_shorthand_rule(p) {
                    Ok((_, clauses)) => {
                        let (mut pos, mut neg) = (Vec::new(), Vec::new());
                        for (is_pos, alts) in &clauses {
                            let idx = intern(shorthand_alts_to_expr(alts), &mut linear_exprs, &mut index);
                            if *is_pos { pos.push(idx); } else { neg.push(idx); }
                        }
                        raw_rules.push(Raw::Lookahead(pos, neg));
                    }
                    Err(e) if strict => return Err(e),
                    Err(e) => {
                        warn!(error = %e, "skipping invalid stored shorthand rule");
                        skipped += 1;
                    }
                }
                continue;
            }

            let linear_expr = format!("(?is){p}");
            match RegexBuilder::new(&linear_expr).size_limit(REGEX_SIZE_LIMIT).dfa_size_limit(0).build() {
                Ok(_) => raw_rules.push(Raw::Linear(intern(linear_expr, &mut linear_exprs, &mut index))),
                Err(regex::Error::CompiledTooBig(_)) => {
                    if strict { return Err("正则复杂度超限".to_string()); }
                    skipped += 1;
                }
                Err(_) => match compile_fancy_pattern(p) {
                    Ok(re) => {
                        fancy_bytes += p.len().saturating_mul(128).max(8192);
                        raw_rules.push(Raw::Fancy(re));
                    }
                    Err(e) if strict => return Err(e),
                    Err(e) => {
                        warn!(error = %e, "skipping invalid stored fancy rule");
                        skipped += 1;
                    }
                },
            }
        }

        if raw_rules.is_empty() {
            return Ok((Self::default(), skipped));
        }
        let (linear_sets, slots, set_bytes) = build_chunked_regex_sets(&linear_exprs, strict)?;
        let mut has_lookahead = false;
        let mut rules = Vec::with_capacity(raw_rules.len());
        for r in raw_rules {
            match r {
                Raw::Linear(i) => match slots[i] {
                    Some(slot) => rules.push(RuleKind::Linear(slot)),
                    None => skipped += 1,
                },
                Raw::Lookahead(p, n) => {
                    let pos: Option<Vec<_>> = p.into_iter().map(|i| slots[i]).collect();
                    let neg: Option<Vec<_>> = n.into_iter().map(|i| slots[i]).collect();
                    if let (Some(positive), Some(negative)) = (pos, neg) {
                        has_lookahead = true;
                        rules.push(RuleKind::Lookahead { positive, negative });
                    } else {
                        has_lookahead = true;
                        skipped += 1;
                    }
                }
                Raw::Fancy(re) => rules.push(RuleKind::Fancy(re)),
            }
        }
        if rules.is_empty() {
            return Ok((Self::default(), skipped));
        }

        Ok((
            Self(CompiledInner::Rules {
                linear_sets,
                has_lookahead,
                rules,
                approx_bytes: set_bytes.saturating_add(fancy_bytes),
            }),
            skipped,
        ))
    }

    pub fn is_empty(&self) -> bool {
        matches!(self.0, CompiledInner::Empty)
    }

    pub fn match_all_requirement(&self) -> Option<bool> {
        match self.0 {
            CompiledInner::MatchAll { require_non_empty } => Some(require_non_empty),
            _ => None,
        }
    }

    pub fn approx_bytes(&self) -> usize {
        match &self.0 {
            CompiledInner::Empty | CompiledInner::MatchAll { .. } => 64,
            CompiledInner::Rules { approx_bytes, .. } => *approx_bytes,
        }
    }

    #[cfg(test)]
    pub fn matches(&self, title: &str, summary: Option<&str>) -> bool {
        use std::borrow::Cow;
        if let Some(req) = self.match_all_requirement() {
            return !req || !title.is_empty() || summary.is_some_and(|s| !s.is_empty());
        }
        let combined: Cow<'_, str> = match summary {
            Some(s) if !s.is_empty() => Cow::Owned(format!("{title}\n{s}")),
            _ => Cow::Borrowed(title),
        };
        self.matches_haystack(&combined)
    }

    pub fn matches_haystack(&self, haystack: &str) -> bool {
        let eval_fancy = |re: &FancyRegex| match re.is_match(haystack) {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "fancy regex match failed");
                false
            }
        };
        match &self.0 {
            CompiledInner::Empty => false,
            CompiledInner::MatchAll { require_non_empty } => !require_non_empty || !haystack.is_empty(),
            CompiledInner::Rules { linear_sets, has_lookahead, rules, .. } => {
                if !has_lookahead {
                    return linear_sets.iter().any(|s| s.is_match(haystack))
                        || rules.iter().any(|r| matches!(r, RuleKind::Fancy(re) if eval_fancy(re)));
                }
                let set_hits: Vec<_> = linear_sets.iter().map(|s| s.matches(haystack)).collect();
                rules.iter().any(|r| match r {
                    RuleKind::Linear((c, i)) => set_hits[*c].matched(*i),
                    RuleKind::Lookahead { positive, negative } => {
                        positive.iter().all(|(c, i)| set_hits[*c].matched(*i))
                            && negative.iter().all(|(c, i)| !set_hits[*c].matched(*i))
                    }
                    RuleKind::Fancy(re) => eval_fancy(re),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_rules_with_lookahead_and_alternation_behave_correctly() {
        let compiled = CompiledRuleSet::compile(&[
            "(?=.*dmit)(?=.*年付)(?!.*(出|收))".into(),
            "(?=.*瓦工)(?=.*出)".into(),
        ])
        .unwrap();
        assert!(compiled.matches("DMIT 美西年付特惠补货", None));
        assert!(!compiled.matches("出 DMIT 美西年付鸡", None));
        assert!(!compiled.matches("DMIT 美西年付 收", None));
        assert!(compiled.matches("出 瓦工 年付传家宝", None));

        let alt = CompiledRuleSet::compile(&["(?=.*foo)|bar".into()]).unwrap();
        assert!(alt.matches("prefix bar suffix", None) && alt.matches("xx foo yy", None));
        assert!(!alt.matches("unrelated", None));

        let prefix_neg = CompiledRuleSet::compile(&["(?!.*广告)优惠".into()]).unwrap();
        assert!(prefix_neg.matches("今日优惠大促", None));

        let inline_neg = CompiledRuleSet::compile(&["(?i)(?!.*广告)".into()]).unwrap();
        assert!(!inline_neg.matches("这是广告内容", None) && inline_neg.matches("正常内容", None));

        let plus_neg = CompiledRuleSet::compile(&["(?!.+广告)".into()]).unwrap();
        assert!(!plus_neg.matches("这是广告内容", None) && plus_neg.matches("正常内容", None));

        let escaped_class_neg = CompiledRuleSet::compile(&[r"(?!.*[\d])".into()]).unwrap();
        assert!(!escaped_class_neg.matches("abc123", None));
        assert!(escaped_class_neg.matches("abcdef", None));
    }

    #[test]
    fn supports_plain_keywords_multiline_summary_and_case_override() {
        let compiled = CompiledRuleSet::compile(&[
            "x86-64".into(),
            "(?=.*rust)(?=.*aarch64)(?!.*广告)".into(),
        ])
        .unwrap();
        assert!(compiled.matches("支持 X86-64 与 ARM", None));
        assert!(compiled.matches("Rust 1.100 发布", Some("显著缩小 aarch64 镜像体积")));
        assert!(!compiled.matches("Rust 1.100 发布", Some("aarch64 广告推广")));

        let cs = CompiledRuleSet::compile(&["(?-i)DMIT".into()]).unwrap();
        assert!(cs.matches("DMIT 补货", None) && !cs.matches("dmit 补货", None));
    }

    #[test]
    fn rejects_invalid_oversized_and_caps_real_fancy_backtracking() {
        assert!(validate_rule("[unclosed").is_err());
        assert!(validate_rule("a{1000000}").is_err());
        assert!(validate_rule(&"a".repeat(MAX_RULE_BYTES + 1)).is_err());

        let evil = CompiledRuleSet::compile(&["^(?=((a+)+)$)".into()]).unwrap();
        assert!(!evil.matches(&format!("{}!", "a".repeat(35)), None));
    }

    #[test]
    fn wildcard_short_circuits_immediately() {
        let all = CompiledRuleSet::compile(&["dmit".into(), ".*".into()]).unwrap();
        assert_eq!(all.match_all_requirement(), Some(false));
        assert!(all.matches("", None));

        let ne = CompiledRuleSet::compile(&[".+".into()]).unwrap();
        assert!(!ne.matches("", None) && ne.matches("a", None));
    }

    #[test]
    fn shorthand_round_trip_preserves_fullwidth_and_escaped_spaces() {
        for input in ["+C\\＋\\＋", "+A\\＋B", "+foo\\－bar", "+a\\｜b", "+\\ go\\ ", "+\\ "] {
            let n1 = validate_rule(input).unwrap();
            assert_eq!(n1, validate_rule(&n1).unwrap(), "round-trip failed for {input}");
        }
        let sp = CompiledRuleSet::compile(&[validate_rule("+\\ go\\ ").unwrap()]).unwrap();
        assert!(sp.matches("learn go now", None) && !sp.matches("google search", None));

        let fw = CompiledRuleSet::compile(&[validate_rule("+A\\＋B").unwrap()]).unwrap();
        assert!(fw.matches("型号 A＋B 发售", None) && !fw.matches("A 与 B 分开", None));
    }

    #[test]
    fn shorthand_rules_support_fullwidth_and_deduplicate_before_compile() {
        let rules = parse_rules_input("＋dmit｜瓦工＋年付－出｜收\n-广告|推广\n+c\\+\\++rust\n-广告|推广\n", 30).unwrap();
        assert_eq!(rules, vec!["+dmit|瓦工+年付-出|收", "-广告|推广", "+c\\+\\++rust"]);

        let c0 = CompiledRuleSet::compile(&rules[0..1]).unwrap();
        assert!(c0.matches("瓦工 年付 特惠", None) && !c0.matches("出 瓦工 年付", None));

        let c1 = CompiledRuleSet::compile(&rules[1..2]).unwrap();
        assert!(c1.matches("普通技术文章", None) && !c1.matches("这是一条推广信息", None));

        let c2 = CompiledRuleSet::compile(&rules[2..3]).unwrap();
        assert!(c2.matches("C++ 与 Rust 对比", None));
    }

    #[test]
    fn lenient_compile_isolates_single_corrupt_rule() {
        let (compiled, skipped) = CompiledRuleSet::compile_lenient(&["[unclosed".into(), "rust".into()]);
        assert_eq!(skipped, 1);
        assert!(compiled.matches("Rust 2024", None));
    }
}
