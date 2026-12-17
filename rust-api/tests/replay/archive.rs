//! The recording: text files below `recording/`, each small enough to read and to compare with `git diff`.
//!
//! - `tables.txt`: the columns of every table, the value that a column usually has, and the SQL of the schema.
//! - `files/`: the files that the steps read.
//! - `shared/`: values that several of the files below use, each under a name.
//! - `steps/`: the traces, one file or more per test file.
//!
//! The README explains the notation. In memory a step is one line of JSON with the whole tables (`Step` in main.rs), so the replay
//! compares every row that a step leaves behind, not only those that its text names.
use crate::SchemaObject;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use shrincs_api::js;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet}, fmt::Write as _, path::{Path, PathBuf},
};

type Object = Map<String, Value>;
type Rows = Vec<Vec<Value>>;
type Result<T> = std::result::Result<T, String>;

pub fn path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/replay/recording")
}

/// Where a file is split. The repository allows 262,144 bytes.
const FULL: usize = 200_000;
const TOO_LONG: usize = 250_000;
/// Equal values from this size are written once, under a name.
const SHARED: usize = 160;
const WIDTH: usize = 150;
/// Objects from this size are written as a change to one that is like them.
const LIKE: usize = 300;
/// A list from this size is written in parts.
const LONG_LIST: usize = 60_000;

/// The database that the rows of the recording belong to.
#[derive(Clone, Default)]
pub struct Header {
    /// The columns of every table, in the order of the recorded values.
    pub columns: BTreeMap<String, Vec<String>>,
    pub schema: Vec<SchemaObject>,
    /// The value that a column has in a row which does not name it. Without an entry: null.
    pub usual: BTreeMap<String, Object>,
    /// Databases that many traces begin with.
    pub starts: BTreeMap<String, State>,
}

#[derive(Clone)]
pub struct Trace {
    pub id: String,
    pub test: String,
    pub steps: Vec<Item>,
}

/// A step as the files have it: what it does in order, a keyword and its values.
#[derive(Clone)]
pub struct Item {
    pub n: usize,
    /// The file it was read from, or the first of those that its values began in.
    file: String,
    at: i64,
    parts: Vec<Part>,
}

/// The words of a line, and the value after them.
type Part = (Vec<String>, Option<Value>);

#[derive(Default)]
pub struct Archive {
    pub header: Header,
    files: Vec<(String, Value)>,
    names: HashMap<String, Value>,
    /// The files that the shared values were read from.
    name_files: HashMap<String, String>,
    before: String,
    pub traces: Vec<Trace>,
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Values. `{now}` stands for the time of the step, `{request}` for the request ID that its first random bytes give, `{hexN}` for
// 16 random bytes of draw N.

struct Marks(Vec<(&'static str, String)>);

impl Marks {
    fn of(step: &str, at: i64, drawn: u64) -> Marks {
        let draw = |i: u64| Sha256::digest(format!("{step}:{i}:0")).to_vec();
        let mut out = vec![("{now}", js::iso(at))];
        if drawn > 0 {
            out.push(("{request}", format!("req_{}", base64url(&draw(0)[..9]))));
        }
        for (i, name) in ["{hex0}", "{hex1}", "{hex2}", "{hex3}"].into_iter().enumerate().take(drawn as usize) {
            out.push((name, draw(i as u64)[..16].iter().map(|b| format!("{b:02x}")).collect()));
        }
        Marks(out)
    }
    const NONE: Marks = Marks(vec![]);
    fn hide(&self, s: &str) -> String {
        self.0.iter().fold(s.to_owned(), |s, (name, text)| if s.contains(text.as_str()) { s.replace(text.as_str(), name) } else { s })
    }
    fn show(&self, s: &str) -> String {
        self.0.iter().fold(s.to_owned(), |s, (name, text)| if s.contains(name) { s.replace(name, text) } else { s })
    }
}

fn base64url(b: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    b.chunks(3).flat_map(|c| {
        let n = c.iter().fold(0u32, |n, b| n << 8 | *b as u32) << (8 * (3 - c.len()));
        (0..=c.len()).map(move |i| ABC[(n >> (18 - 6 * i) & 63) as usize] as char)
    }).collect()
}

/// A value as the files have it, without names for shared parts.
fn encode(v: &Value, m: &Marks) -> Value {
    match v {
        Value::Object(o) => {
            assert!(!o.keys().any(|k| k.starts_with('@')), "a key that begins with @: {o:?}");
            Value::Object(o.iter().map(|(k, v)| (k.clone(), encode(v, m))).collect())
        }
        Value::Array(a) => {
            let all: Vec<Value> = a.iter().map(|v| encode(v, m)).collect();
            let size: usize = all.iter().map(size).sum();
            if size <= LONG_LIST { Value::Array(all) } else { json!({ "@parts": parts(all) }) }
        }
        Value::String(s) => encode_text(s, m),
        _ => v.clone(),
    }
}

/// About the length of a value in a file.
fn size(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len() + 2,
        Value::Array(a) => 2 + a.iter().map(|x| 1 + size(x)).sum::<usize>(),
        Value::Object(o) => 2 + o.iter().map(|(k, x)| 4 + k.len() + size(x)).sum::<usize>(),
        _ => 5,
    }
}

/// A long list in several, each of which gets a name.
fn parts(list: Vec<Value>) -> Vec<Vec<Value>> {
    let (mut out, mut n) = (vec![vec![]], 0);
    for v in list {
        n += size(&v);
        if n > LONG_LIST / 2 {
            out.push(vec![]);
            n = size(&v);
        }
        out.last_mut().unwrap().push(v);
    }
    out.retain(|p| !p.is_empty());
    out
}

fn encode_text(s: &str, m: &Marks) -> Value {
    if m.show(s) != s {
        return json!({ "@raw": s });
    }
    // serde_json reads 128 levels.
    let levels = s.bytes().fold((0i32, 0i32), |(now, most), b| { let now = now + matches!(b, b'{' | b'[') as i32 - matches!(b, b'}' | b']') as i32; (now, most.max(now)) }).1;
    if s.len() > 60 && s.starts_with(['{', '[']) && levels < 60 && let Some(v) = js::parse(s) {
        if js::stringify(&v) == s {
            return json!({ "@json": encode(&v, m) });
        }
        if js::stringify_indented(&v, 2) == s {
            return json!({ "@json2": encode(&v, m) });
        }
    }
    let s = m.hide(s);
    if let Some(parts) = long_runs(&s) {
        return json!({ "@text": parts });
    }
    if s.len() > 200 && s.contains('\n') {
        return json!({ "@lines": s.split('\n').map(|l| if l.starts_with('@') { format!("@{l}") } else { l.to_owned() }).collect::<Vec<_>>() });
    }
    if s.starts_with('@') { format!("@{s}").into() } else { s.into() }
}

/// The text in parts if one character is repeated many times: `["text", ["x", 500], "text"]`.
fn long_runs(s: &str) -> Option<Vec<Value>> {
    let (mut parts, mut from, mut at) = (vec![], 0, 0);
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    while at < chars.len() {
        let (start, c) = chars[at];
        let n = chars[at..].iter().take_while(|x| x.1 == c).count();
        if n >= 64 {
            if from < start {
                parts.push(s[from..start].into());
            }
            parts.push(json!([c.to_string(), n]));
            from = start + n * c.len_utf8();
        }
        at += n;
    }
    if parts.is_empty() {
        return None;
    }
    if from < s.len() {
        parts.push(s[from..].into());
    }
    Some(parts)
}

impl Archive {
    fn named(&self, name: &str) -> &Value {
        self.names.get(name).unwrap_or_else(|| panic!("the recording has no value @{name}"))
    }

    fn decode(&self, v: &Value, m: &Marks) -> Value {
        match v {
            Value::String(s) => match s.strip_prefix('@') {
                Some(rest) if rest.starts_with('@') => m.show(rest).into(),
                Some(name) => self.decode(self.named(name), m),
                None => m.show(s).into(),
            },
            Value::Array(a) => Value::Array(a.iter().map(|v| self.decode(v, m)).collect()),
            Value::Object(o) => {
                let Some((k, x)) = o.iter().next().filter(|(k, _)| k.starts_with('@')) else {
                    return Value::Object(o.iter().map(|(k, v)| (k.clone(), self.decode(v, m))).collect());
                };
                match k.as_str() {
                    "@raw" => x.clone(),
                    "@json" => js::stringify(&self.decode(x, m)).into(),
                    "@json2" => js::stringify_indented(&self.decode(x, m), 2).into(),
                    "@lines" => {
                        x.as_array().unwrap().iter().map(|l| l.as_str().unwrap()).map(|l| m.show(l.strip_prefix('@').unwrap_or(l))).collect::<Vec<_>>().join("\n").into()
                    }
                    "@text" => x.as_array().unwrap().iter().map(|p| match p {
                        Value::Array(a) => a[0].as_str().unwrap().repeat(a[1].as_u64().unwrap() as usize),
                        p => m.show(p.as_str().unwrap()),
                    }).collect::<String>().into(),
                    "@parts" => Value::Array(x.as_array().unwrap().iter().flat_map(|p| match self.decode(p, m) { Value::Array(a) => a, _ => panic!("@parts in the recording") }).collect()),
                    "@like" => self.decode(&self.like(o), m),
                    k => panic!("{k} in the recording"),
                }
            }
            _ => v.clone(),
        }
    }

    /// The value behind a name, with the names of its parts as they are written.
    fn resolved(&self, v: &Value) -> Value {
        match v {
            Value::String(s) if s.starts_with('@') && !s.starts_with("@@") => self.resolved(self.named(&s[1..])),
            Value::Object(o) if o.contains_key("@like") => self.like(o),
            v => v.clone(),
        }
    }

    /// `{"@like": "@NAME", "a.b": 1}`: the value of that name, but with 1 for `b` in its `a`.
    fn like(&self, o: &Object) -> Value {
        let mut out = self.resolved(&o["@like"]);
        for (at, v) in o.iter().filter(|(k, _)| *k != "@like") {
            let mut x = &mut out;
            for k in at.split('.') {
                if x.is_string() || x.get("@like").is_some() {
                    *x = self.resolved(x);
                }
                x = match x { Value::Array(a) => &mut a[k.parse::<usize>().unwrap()], x => x.get_mut(k).unwrap_or_else(|| panic!("{at} is not in {}", o["@like"])) };
            }
            *x = v.clone();
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Rows.

const AUDIT: &str = "audit";

/// `hash` of an audit row, worked out here, so that it need not be in the files: the chain of REQ-611.
fn audit_hash(row: &Object) -> String {
    let mut sorted: Vec<(&str, Value)> = row.iter().filter(|(k, _)| *k != "hash").map(|(k, v)| (k.as_str(), match (k.as_str(), v) {
        ("data", Value::String(s)) => js::parse(s).unwrap_or_default(),
        _ => v.clone(),
    })).collect();
    sorted.sort_by(|a, b| js::cmp(a.0, b.0));
    fn canonical(v: &Value) -> Value {
        match v {
            Value::Object(o) => {
                let mut e: Vec<_> = o.iter().collect();
                e.sort_by(|a, b| js::cmp(a.0, b.0));
                Value::Object(e.into_iter().map(|(k, v)| (k.clone(), canonical(v))).collect())
            }
            Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
            _ => v.clone(),
        }
    }
    let text = js::stringify(&Value::Object(sorted.into_iter().map(|(k, v)| (k.to_owned(), canonical(&v))).collect()));
    Sha256::digest(js::to_utf8(&text).as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// What a row of `audit` has when its text does not say otherwise: the next number and the hashes of the chain.
fn chained(row: &mut Object, before: Option<&Vec<Value>>, columns: &[String]) {
    let last = |c: &str| before.map(|r| r[columns.iter().position(|x| x == c).unwrap()].clone());
    let missing = |row: &Object, c: &str| !row.contains_key(c);
    if missing(row, "seq") {
        row.insert("seq".into(), (last("seq").and_then(|v| v.as_i64()).unwrap_or(0) + 1).into());
    }
    if missing(row, "prev_hash") {
        row.insert("prev_hash".into(), last("hash").unwrap_or_else(|| "0".repeat(64).into()));
    }
    if missing(row, "hash") {
        let mut all = Object::new();
        for c in columns.iter().filter(|c| *c != "hash") {
            all.insert(c.clone(), row.get(c).cloned().unwrap_or_default());
        }
        let hash = audit_hash(&all);
        row.insert("hash".into(), hash.into());
    }
}

impl Header {
    fn row_object(&self, table: &str, row: &[Value], before: Option<&Vec<Value>>) -> Object {
        let (columns, usual) = (&self.columns[table], self.usual.get(table));
        assert_eq!(columns.len(), row.len(), "a row of {table}");
        let mut all: Object = columns.iter().cloned().zip(row.iter().cloned()).collect();
        if table == AUDIT {
            let mut without = all.clone();
            ["seq", "prev_hash", "hash"].iter().for_each(|c| { without.shift_remove(*c); });
            let mut worked_out = without.clone();
            chained(&mut worked_out, before, columns);
            for c in ["seq", "prev_hash", "hash"] {
                if worked_out[c] == all[c] { all.shift_remove(c); } else { break; }
            }
        }
        all.retain(|c, v| table == AUDIT && ["seq", "prev_hash", "hash"].contains(&c.as_str()) || *v != *usual.and_then(|u| u.get(c)).unwrap_or(&Value::Null));
        all
    }
    fn row(&self, table: &str, mut o: Object, before: Option<&Vec<Value>>) -> Vec<Value> {
        let (columns, usual) = (self.columns.get(table).unwrap_or_else(|| panic!("no table {table}")), self.usual.get(table));
        if let Some(u) = usual {
            for (c, v) in u {
                o.entry(c.clone()).or_insert_with(|| v.clone());
            }
        }
        if table == AUDIT {
            chained(&mut o, before, columns);
        }
        let row = columns.iter().map(|c| o.shift_remove(c).unwrap_or_default()).collect();
        assert!(o.is_empty(), "{table} has no column {:?}", o.keys().collect::<Vec<_>>());
        row
    }
}

/// How many leading columns tell the rows of both lists apart.
fn key_width(a: &Rows, b: &Rows) -> Option<usize> {
    let width = a.first().or(b.first())?.len();
    (1..=width).find(|k| [a, b].iter().all(|rows| { let mut seen = HashSet::new(); rows.iter().all(|r| seen.insert(js::stringify(&json!(r[..*k])))) }))
}

enum Change {
    Add(Option<usize>, Vec<Value>),
    Set(Vec<Value>, Vec<(usize, Value)>),
    Remove(Vec<Value>),
    /// The rows in another order, or rows that are the same twice.
    All,
}

fn changes(a: &Rows, b: &Rows) -> Vec<Change> {
    if a == b {
        return vec![];
    }
    let Some(k) = key_width(a, b) else { return vec![Change::All] };
    let key = |r: &Vec<Value>| js::stringify(&json!(r[..k]));
    let (was, is): (HashMap<String, &Vec<Value>>, HashSet<String>) = (a.iter().map(|r| (key(r), r)).collect(), b.iter().map(key).collect());
    let mut out: Vec<Change> = a.iter().filter(|r| !is.contains(&key(r))).map(|r| Change::Remove(r[..k].to_vec())).collect();
    let stay: Vec<String> = a.iter().map(key).filter(|x| is.contains(x)).collect();
    if !stay.iter().eq(b.iter().map(key).filter(|x| was.contains_key(x)).collect::<Vec<_>>().iter()) {
        return vec![Change::All];
    }
    let mut left = stay.len();
    for (i, r) in b.iter().enumerate() {
        match was.get(&key(r)) {
            Some(old) => {
                left -= 1;
                if *old != r {
                    out.push(Change::Set(r[..k].to_vec(), r.iter().enumerate().filter(|(i, v)| old[*i] != **v).map(|(i, v)| (i, v.clone())).collect()));
                }
            }
            None => out.push(Change::Add((left > 0).then_some(i), r.clone())),
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------------------
// From a step in JSON to its text, and back.

pub type State = BTreeMap<String, Rows>;

pub fn tables(v: &Value) -> Vec<(String, Rows)> {
    v.as_object().map(|o| o.iter().map(|(t, rows)| (t.clone(), rows.as_array().unwrap().iter().map(|r| r.as_array().unwrap().clone()).collect())).collect()).unwrap_or_default()
}

fn word(s: &str) -> String {
    s.to_owned()
}

impl Header {
    fn write_changes(&self, at: &str, table: &str, a: &Rows, b: &Rows, m: &Marks, out: &mut Vec<Part>) {
        let columns = &self.columns[table];
        let found = changes(a, b);
        if found.is_empty() && at == "row" {
            return out.push((vec![word("row"), word("="), table.into()], None));
        }
        if matches!(found[..], [Change::All]) {
            return out.push((vec![word(at), word("all"), table.into()], Some(encode(&json!(b), m))));
        }
        let object = |pairs: Vec<(usize, Value)>| encode(&Value::Object(pairs.into_iter().map(|(i, v)| (columns[i].clone(), v)).collect()), m);
        // The row before each, for the chain of `audit`.
        let place: HashMap<String, usize> = b.iter().enumerate().map(|(i, r)| (js::stringify(&json!(r)), i)).collect();
        for c in found {
            out.push(match c {
                Change::Remove(key) => (vec![word(at), word("-"), table.into()], Some(encode(&json!(key), m))),
                Change::Set(key, set) => (vec![word(at), word("~"), table.into(), js::stringify(&encode(&json!(key), m))], Some(object(set))),
                Change::Add(i, r) => {
                    let before = place[&js::stringify(&json!(r))].checked_sub(1).map(|i| &b[i]);
                    let mut head = vec![word(at), word("+"), table.into()];
                    head.extend(i.map(|i| i.to_string()));
                    (head, Some(encode(&Value::Object(self.row_object(table, &r, before)), m)))
                }
                Change::All => unreachable!(),
            });
        }
    }
}

/// The parts of a step that only have one value.
const PLAIN: [&str; 4] = ["randoms", "drawn", "loaded", "call"];

impl Archive {
    /// A trace from its steps in JSON.
    fn trace(header: &Header, lines: &[String], files: &HashMap<usize, String>) -> Option<Trace> {
        let (mut state, mut written, mut carried) = (State::new(), State::new(), Object::new());
        let (mut steps, mut id, mut test) = (vec![], String::new(), String::new());
        for line in lines {
            let Value::Object(mut s) = serde_json::from_str(&js::unescape_halves(line)).unwrap() else { panic!("a step") };
            let name = s["step"].as_str().unwrap().to_owned();
            let n = name.split_once('/').unwrap().1.parse().unwrap();
            (id, test) = (name.split_once('/').unwrap().0.into(), s["test"].as_str().unwrap().into());
            let mut pre = match s.shift_remove("pre") { Some(Value::Object(o)) => o, _ => Object::new() };
            for (t, rows) in tables(&pre.shift_remove("db").unwrap_or_default()) {
                state.insert(t, rows);
            }
            carried.append(&mut pre);
            let post = tables(&s.shift_remove("post").unwrap_or_default());
            let at = s["at"].as_i64().unwrap();
            let drawn = s.get("drawn").and_then(Value::as_u64).unwrap_or(0);
            let m = Marks::of(&name, at, drawn);
            let mut parts: Vec<Part> = vec![];
            for (k, v) in std::mem::take(&mut carried) {
                parts.push((vec![word("set"), k], Some(encode(&v, &m))));
            }
            let none = Rows::new();
            let given = |from: &State| {
                let mut parts = vec![];
                for t in header.columns.keys() {
                    let (was, is) = (from.get(t).unwrap_or(&none), state.get(t).unwrap_or(&none));
                    if was != is {
                        header.write_changes("given", t, was, is, &m, &mut parts);
                    }
                }
                parts
            };
            let length = |p: &[Part]| p.iter().map(|(_, v)| 20 + v.as_ref().map_or(0, size)).sum::<usize>();
            let mut changed = given(&written);
            if steps.is_empty() && let Some((name, p)) = header.starts.iter().map(|(name, s)| (name, given(s))).min_by_key(|(_, p)| length(p)) && length(&p) < length(&changed) {
                parts.push((vec![word("start"), name.clone()], None));
                changed = p;
            }
            parts.append(&mut changed);
            for (k, v) in &s {
                let body = |v: &Value, parts: &mut Vec<Part>| {
                    let text = v.as_object().filter(|o| o.len() == 1).and_then(|o| o.get("text")).and_then(Value::as_str);
                    match text.map(|t| (t, js::parse(t))) {
                        Some((t, Some(j))) if js::stringify(&j) == t && !j.is_string() => parts.push((vec![word("body")], Some(encode(&j, &m)))),
                        Some((t, _)) => parts.push((vec![word("text")], Some(encode_text(t, &m)))),
                        None => parts.push((vec![word("bytes")], Some(encode(v, &m)))),
                    }
                };
                match k.as_str() {
                    "test" | "step" | "at" => {}
                    "calls" => parts.extend(v.as_array().unwrap().iter().map(|c| (vec![word("calls")], Some(encode(c, &m))))),
                    "randoms" if v == &json!([]) => {}
                    "req" | "res" => {
                        let o = v.as_object().unwrap();
                        let line = if k == "req" { vec![word("request"), o["method"].as_str().unwrap().into(), js::stringify(&m.hide(o["path"].as_str().unwrap()).into())] }
                            else { vec![word("answer"), o["status"].to_string()] };
                        parts.push((line, None));
                        for (k, v) in o {
                            match k.as_str() {
                                "method" | "path" | "status" => {}
                                "body" if v.is_null() => parts.push((vec![word("field"), word("body")], Some(Value::Null))),
                                "body" => body(v, &mut parts),
                                k => parts.push((vec![word("field"), k.into()], Some(encode(v, &m)))),
                            }
                        }
                    }
                    "out" => parts.push((vec![word("returns")], Some(encode(v, &m)))),
                    k if PLAIN.contains(&k) => parts.push((vec![k.into()], Some(encode(v, &m)))),
                    k => panic!("a step with {k}"),
                }
            }
            for (t, rows) in post {
                let was = state.get(&t).unwrap_or(&none).clone();
                header.write_changes("row", &t, &was, &rows, &m, &mut parts);
                state.insert(t, rows);
            }
            written = state.clone();
            steps.push(Item { n, file: files.get(&n).cloned().unwrap_or_default(), at, parts });
        }
        (!steps.is_empty()).then_some(Trace { id, test, steps })
    }

    /// The steps of a trace in JSON, a line each.
    pub fn lines(&self, t: &Trace) -> Vec<String> {
        let mut state: State = self.header.columns.keys().map(|t| (t.clone(), vec![])).collect();
        t.steps.iter().enumerate().map(|(i, s)| self.line(t, s, i == 0, &mut state)).collect()
    }

    fn line(&self, t: &Trace, s: &Item, first: bool, state: &mut State) -> String {
        let name = format!("{}/{}", t.id, s.n);
        let drawn = s.parts.iter().find(|p| p.0[0] == "drawn").and_then(|p| p.1.as_ref()?.as_u64()).unwrap_or(0);
        let m = Marks::of(&name, s.at, drawn);
        let (mut pre, mut given, mut posted) = (Object::new(), BTreeSet::<String>::new(), Vec::<String>::new());
        let mut out = json!({ "test": t.test, "step": name, "at": s.at, "pre": null, "calls": [], "randoms": [] });
        let mut open = "";
        for (head, v) in &s.parts {
            let value = || self.decode(v.as_ref().unwrap_or_else(|| panic!("{name}: {head:?} without a value")), &m);
            match head[0].as_str() {
                "start" => state.extend(self.header.starts.get(&head[1]).unwrap_or_else(|| panic!("no start {}", head[1])).clone()),
                "set" => { pre.insert(head[1].clone(), value()); }
                "given" => { given.insert(head[2].clone()); self.change(head, v.as_ref().map(|_| value()), &m, state); }
                "row" => {
                    if posted.last() != Some(&head[2]) && !posted.contains(&head[2]) {
                        posted.push(head[2].clone());
                    }
                    given_first(&given, &mut pre, state, first);
                    self.change(head, v.as_ref().map(|_| value()), &m, state);
                }
                "calls" => out["calls"].as_array_mut().unwrap().push(value()),
                "request" => { open = "req"; out[open] = json!({ "method": head[1], "path": m.show(&serde_json::from_str::<String>(&js::unescape_halves(&head[2])).unwrap()) }); }
                "answer" => { open = "res"; out[open] = json!({ "status": head[1].parse::<u64>().unwrap() }); }
                "field" => out[open][&head[1]] = value(),
                "body" => out[open]["body"] = json!({ "text": js::stringify(&value()) }),
                "text" => out[open]["body"] = json!({ "text": value() }),
                "bytes" => out[open]["body"] = value(),
                "returns" => out["out"] = value(),
                k if PLAIN.contains(&k) => out[k] = value(),
                k => panic!("{name}: {k} in the recording"),
            }
        }
        given_first(&given, &mut pre, state, first);
        out["pre"] = Value::Object(pre);
        out["post"] = Value::Object(posted.into_iter().map(|t| { let rows = json!(state[&t]); (t, rows) }).collect());
        js::stringify(&out)
    }

    fn change(&self, head: &[String], v: Option<Value>, m: &Marks, state: &mut State) {
        let table = &head[2];
        let columns = self.header.columns.get(table).unwrap_or_else(|| panic!("no table {table}"));
        let rows = state.get_mut(table).unwrap();
        let find = |rows: &Rows, key: &[Value]| rows.iter().position(|r| r[..key.len()] == *key).unwrap_or_else(|| panic!("{table} has no row {key:?}"));
        match head[1].as_str() {
            "=" => {}
            "all" => *rows = serde_json::from_value(v.unwrap()).unwrap(),
            "-" => { let i = find(rows, v.unwrap().as_array().unwrap()); rows.remove(i); }
            "+" => {
                let i = head.get(3).map_or(rows.len(), |i| i.parse().unwrap());
                let Some(Value::Object(o)) = v else { panic!("a row of {table}") };
                let row = self.header.row(table, o, i.checked_sub(1).map(|i| &rows[i]));
                rows.insert(i, row);
            }
            "~" => {
                let key = self.decode(&serde_json::from_str(&js::unescape_halves(&head[3])).unwrap(), m);
                let i = find(rows, key.as_array().unwrap());
                for (c, v) in v.unwrap().as_object().unwrap() {
                    rows[i][columns.iter().position(|x| x == c).unwrap_or_else(|| panic!("{table} has no column {c}"))] = v.clone();
                }
            }
            x => panic!("{x} in the recording"),
        }
    }

    /// Writes the files that the steps read below `dir`.
    pub fn unpack(&self, dir: &Path) {
        for (file, text) in &self.files {
            let to = dir.join(file);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(to, self.decode(text, &Marks::NONE).as_str().unwrap()).unwrap();
        }
    }
}

/// Before the first row that a step writes: the tables as they are given to it. The first step of a trace gets all.
fn given_first(given: &BTreeSet<String>, pre: &mut Object, state: &State, first: bool) {
    if pre.contains_key("db") || given.is_empty() && !first {
        return;
    }
    let db: Object = state.iter().filter(|(t, _)| first || given.contains(*t)).map(|(t, rows)| (t.clone(), json!(rows))).collect();
    pre.insert("db".into(), Value::Object(db));
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Reading.

struct Text<'a> {
    all: &'a str,
    at: usize,
}

impl<'a> Text<'a> {
    fn blank(&mut self) {
        while self.all[self.at..].starts_with([' ', '\n']) {
            self.at += 1;
        }
    }
    /// The next word of this line.
    fn word(&mut self) -> Option<&'a str> {
        let rest = self.all[self.at..].trim_start_matches(' ');
        let from = self.all.len() - rest.len();
        let end = from + rest.find([' ', '\n']).unwrap_or(rest.len());
        (end > from).then(|| { self.at = end; &self.all[from..end] })
    }
    fn value(&mut self) -> Result<Value> {
        let mut s = serde_json::Deserializer::from_str(&self.all[self.at..]).into_iter::<Value>();
        let v = s.next().ok_or("a value is missing")?.map_err(|e| e.to_string())?;
        self.at += s.byte_offset();
        Ok(v)
    }
    /// A value as it is written.
    fn literal(&mut self) -> Result<String> {
        self.value().map(|v| js::stringify(&v))
    }
}

impl Archive {
    pub fn read(dir: &Path) -> Result<Archive> {
        let mut a = Archive::default();
        let mut paths: Vec<PathBuf> = vec![];
        for d in ["", "databases", "files", "shared", "steps"] {
            let list = std::fs::read_dir(dir.join(d)).map_err(|e| format!("{}: {e}", dir.join(d).display()))?;
            let mut of: Vec<PathBuf> = list.map(|f| f.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "txt")).collect();
            of.sort_by_key(|p| part_of(p));
            paths.append(&mut of);
        }
        for p in paths {
            let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            let text = js::unescape_halves(&text);
            let name = p.strip_prefix(dir).unwrap().to_str().unwrap().to_owned();
            let mut t = Text { all: &text, at: 0 };
            a.read_file(&name, &mut t).map_err(|e| format!("{}:{}: {e}", p.display(), text[..t.at].matches('\n').count() + 1))?;
        }
        Ok(a)
    }

    fn read_file(&mut self, name: &str, t: &mut Text) -> Result<()> {
        // Values for the next step.
        let before = &mut std::mem::take(&mut self.before);
        loop {
            t.blank();
            let Some(w) = t.word() else {
                self.before = std::mem::take(before);
                return Ok(());
            };
            let mut next = || t.word().map(str::to_owned).ok_or(format!("{w}: a word is missing"));
            match w {
                "#" => { t.at += t.all[t.at..].find('\n').unwrap_or(t.all.len() - t.at); }
                "columns" => { let table = next()?; self.header.columns.insert(table, serde_json::from_value(t.value()?).map_err(|e| e.to_string())?); }
                "usual" => { let table = next()?; self.header.usual.insert(table, serde_json::from_value(t.value()?).map_err(|e| e.to_string())?); }
                "schema" => { let v = self.decode(&t.value()?, &Marks::NONE); self.header.schema.push(serde_json::from_value(v).map_err(|e| e.to_string())?); }
                "file" => { let file = next()?; let v = t.value()?; self.files.push((file, v)); }
                "database" => {
                    let k = next()?;
                    let mut state: State = self.header.columns.keys().map(|t| (t.clone(), vec![])).collect();
                    loop {
                        t.blank();
                        let was = t.at;
                        if t.word() != Some("row") {
                            t.at = was;
                            break;
                        }
                        let head = vec![word("row"), t.word().ok_or("a word is missing")?.into(), t.word().ok_or("a table is missing")?.into()];
                        let v = self.decode(&t.value()?, &Marks::NONE);
                        self.change(&head, Some(v), &Marks::NONE, &mut state);
                    }
                    self.header.starts.insert(k, state);
                }
                "let" => {
                    let k = next()?;
                    let v = t.value()?;
                    if self.names.insert(k.clone(), v).is_some() {
                        return Err(format!("{k} is there twice"));
                    }
                    if before.is_empty() && name.starts_with("steps/") {
                        *before = name.to_owned();
                    }
                    self.name_files.insert(k, name.to_owned());
                }
                "trace" => {
                    let id = next()?;
                    let Value::String(test) = t.value()? else { return Err("the name of a test is missing".into()) };
                    // A long trace goes on in the next file.
                    if self.traces.last().is_none_or(|t| t.id != id) {
                        self.traces.push(Trace { id, test, steps: vec![] });
                    }
                }
                "step" => {
                    let n = next()?.parse().map_err(|_| "a step has a number")?;
                    let at = next()?;
                    let at = js::parse_date(&at).ok_or("a step has a time")?;
                    self.traces.last_mut().ok_or("a step before its trace")?.steps.push(Item { n, file: Some(std::mem::take(before)).filter(|b| !b.is_empty()).unwrap_or_else(|| name.to_owned()), at, parts: vec![] });
                }
                _ => {
                    let mut head = vec![w.to_owned()];
                    let valued = match w {
                        "given" | "row" => {
                            let op = next()?;
                            head.extend([op.clone(), next()?]);
                            match op.as_str() {
                                "~" => head.push(t.literal()?),
                                "+" if t.all[t.at..].starts_with(" ") && t.all[t.at + 1..].starts_with(|c: char| c.is_ascii_digit()) => head.push(t.word().unwrap().into()),
                                _ => {}
                            }
                            op != "="
                        }
                        "request" => { head.push(next()?); head.push(t.literal()?); false }
                        "answer" => { head.push(next()?); false }
                        "start" => { head.push(next()?); false }
                        "set" | "field" => { head.push(next()?); true }
                        _ => true,
                    };
                    let v = if valued { Some(t.value()?) } else { None };
                    self.traces.last_mut().and_then(|t| t.steps.last_mut()).ok_or(format!("{w} before a step"))?.parts.push((head, v));
                }
            }
        }
    }
}

/// `steps/leases-2.txt` comes after `steps/leases.txt` and before `steps/leases-10.txt`.
fn part_of(p: &Path) -> (String, usize) {
    let stem = p.file_stem().unwrap().to_str().unwrap();
    match stem.rsplit_once('.') { Some((name, n)) if n.parse::<usize>().is_ok() => (name.into(), n.parse().unwrap()), _ => (stem.into(), 1) }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Writing.

/// A value over several lines where one is too long.
fn show(v: &Value, indent: usize, before: usize, out: &mut String) {
    fn size(v: &Value, left: usize) -> usize {
        let mut n = 0;
        match v {
            Value::String(s) => n = s.len() + 2,
            Value::Array(a) => for x in a { n += 1 + size(x, left.saturating_sub(n)); if n > left { break } },
            Value::Object(o) => for (k, x) in o { n += 4 + k.len() + size(x, left.saturating_sub(n)); if n > left { break } },
            _ => n = 5,
        }
        n
    }
    let one_line = |v: &Value, out: &mut String| out.push_str(&visible(&js::stringify(v)));
    let room = WIDTH.saturating_sub(before);
    if size(v, room) <= room {
        return one_line(v, out);
    }
    let pad = " ".repeat(indent + 1);
    match v {
        Value::Array(a) if !a.is_empty() => {
            out.push('[');
            // Short values share a line.
            let mut at = usize::MAX;
            for (i, x) in a.iter().enumerate() {
                let n = size(x, WIDTH) + 1;
                if at.saturating_add(n) > WIDTH || x.is_object() || a.iter().all(|x| x.is_string()) && x.as_str().unwrap().len() > 20 {
                    let _ = write!(out, "\n{pad}");
                    at = indent + 1;
                }
                show(x, indent + 1, indent + 1, out);
                at += n;
                if i + 1 < a.len() { out.push(','); }
            }
            out.push(']');
        }
        Value::Object(o) if !o.is_empty() => {
            out.push('{');
            let only = o.len() == 1 && o.keys().next().unwrap().starts_with('@');
            let mut at = usize::MAX;
            for (i, (k, x)) in o.iter().enumerate() {
                let n = size(x, WIDTH) + k.len() + 4;
                if !only && at.saturating_add(n) > WIDTH {
                    let _ = write!(out, "\n{pad}");
                    at = indent + 1;
                }
                let mut key = String::new();
                js::quote(k, &mut key);
                let _ = write!(out, "{key}:");
                show(x, if only { indent } else { indent + 1 }, (if only { indent } else { at }) + key.len() + 1, out);
                at = if n > WIDTH { usize::MAX } else { at.saturating_add(n) };
                if i + 1 < o.len() { out.push(','); }
            }
            out.push('}');
        }
        v => one_line(v, out),
    }
}

/// Characters that an editor does not show, or that change the order of others, as escapes.
fn visible(s: &str) -> String {
    if s.is_ascii() && !s.contains('\x7f') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c as u32 {
            0x7f..=0xa0 | 0xad | 0x61c | 0x180e | 0x200b..=0x200f | 0x2028..=0x202f | 0x2060..=0x206f | 0xe000..=0xf8ff | 0xfe00..=0xfe0f | 0xfeff | 0xfff0..=0xffff | 0xe0000.. =>
                c.encode_utf16(&mut [0; 2]).iter().for_each(|u| { let _ = write!(out, "\\u{u:04x}"); }),
            _ => out.push(c),
        }
    }
    out
}

type Hash = [u8; 16];

/// Finds the values that are there more than once.
#[derive(Default)]
struct Sharing {
    seen: HashMap<Hash, Seen>,
    /// The objects of the same keys, for `LIKE`.
    kin: HashMap<String, Vec<Hash>>,
}

struct Seen {
    value: Value,
    size: usize,
    count: usize,
    hint: String,
    planned: bool,
    /// The value that this one is written as a change of, and the changes.
    like: Option<(Hash, Vec<(String, Value)>)>,
}

type Sizes = HashMap<*const Value, (Hash, usize)>;

/// The hash of a value, and in `sizes` those of its parts that are large enough for a name.
fn hash_of(v: &Value, sizes: &mut Sizes) -> (Hash, usize) {
    let mut h = Sha256::new();
    let mut size = 0;
    match v {
        Value::Array(a) => {
            h.update(b"[");
            for x in a { let (c, n) = hash_of(x, sizes); h.update(c); size += n + 1; }
        }
        Value::Object(o) => {
            h.update(b"{");
            for (k, x) in o { let (c, n) = hash_of(x, sizes); h.update((k.len() as u32).to_le_bytes()); h.update(k); h.update(c); size += n + k.len() + 4; }
        }
        v => { let s = js::stringify(v); size = s.len(); h.update(b"."); h.update(s); }
    }
    let hash: Hash = h.finalize()[..16].try_into().unwrap();
    if size >= SHARED {
        sizes.insert(v, (hash, size));
    }
    (hash, size)
}

/// Whether the parts of this are written as they are, without names.
fn closed(o: &Object) -> bool {
    ["@raw", "@text", "@lines"].iter().any(|k| o.contains_key(*k))
}

/// Equal with the keys in the same order, which `==` does not look at: a text of JSON may hold them.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => x.len() == y.len() && x.iter().zip(y).all(|((k, a), (l, b))| k == l && same(a, b)),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same(a, b)),
        _ => a == b,
    }
}

/// The places where `b` differs from `a`. None: it is another kind of value.
fn places(a: &Value, b: &Value, at: &str, out: &mut Vec<(String, Value)>) {
    let deeper = |k: &str| if at.is_empty() { k.to_owned() } else { format!("{at}.{k}") };
    match (a, b) {
        _ if same(a, b) => {}
        (Value::Object(x), Value::Object(y)) if !closed(y) && x.len() == y.len() && x.keys().eq(y.keys()) && !x.keys().any(|k| k.contains('.') || k == "@parts") =>
            x.iter().zip(y.values()).for_each(|((k, a), b)| places(a, b, &deeper(k), out)),
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() && x.len() > 1 => x.iter().zip(y).enumerate().for_each(|(i, (a, b))| places(a, b, &deeper(&i.to_string()), out)),
        _ => out.push((at.to_owned(), b.clone())),
    }
}

impl Sharing {
    /// Counts the uses of the parts of a value. Those of a value that is there again count once.
    fn meet(&mut self, v: &Value, hint: &str, sizes: &Sizes) {
        let Some((hash, size)) = sizes.get(&(v as *const Value)).copied() else { return };
        let e = self.seen.entry(hash).or_insert_with(|| Seen { value: v.clone(), size, count: 0, hint: hint.to_owned(), planned: false, like: None });
        e.count += 1;
        if e.count > 1 {
            return;
        }
        match v {
            Value::Array(a) => a.iter().for_each(|x| self.meet(x, hint, sizes)),
            Value::Object(o) if closed(o) => {}
            Value::Object(o) if o.contains_key("@parts") => {
                for p in o["@parts"].as_array().unwrap() {
                    self.meet(p, hint, sizes);
                    // It gets a name in any case.
                    if let Some((h, _)) = sizes.get(&(p as *const Value)) {
                        self.seen.get_mut(h).unwrap().count += 1;
                    }
                }
            }
            Value::Object(o) => o.iter().for_each(|(k, x)| self.meet(x, if k.starts_with("@json") { hint } else { k }, sizes)),
            _ => {}
        }
    }

    /// Looks for objects that are like an earlier one, from the outside to the inside.
    fn plan(&mut self, v: &Value) {
        let mut sizes = Sizes::new();
        hash_of(v, &mut sizes);
        self.plan_parts(v, &sizes);
    }
    fn plan_parts(&mut self, v: &Value, sizes: &Sizes) {
        let Some((hash, _)) = sizes.get(&(v as *const Value)).copied() else { return };
        if let Some(s) = self.seen.get_mut(&hash) {
            if std::mem::replace(&mut s.planned, true) {
                return;
            }
            let full = s.size;
            if let Value::Object(o) = v && full >= LIKE && !o.keys().any(|k| k.starts_with('@')) {
                let keys = o.keys().map(String::as_str).collect::<Vec<_>>().join(",");
                let written = |x: &Value, sharing: &Sharing| sharing.written(x, true);
                let own = written(v, self);
                let kin = self.kin.get(&keys).cloned().unwrap_or_default();
                let mut near: Vec<_> = kin.iter().map(|k| {
                    let mut out = vec![];
                    places(&self.seen[k].value, v, "", &mut out);
                    (out.iter().map(|(at, x)| at.len() + size(x)).sum::<usize>(), *k, out)
                }).collect();
                near.sort_by_key(|x| x.0);
                let best = near.into_iter().take(4).map(|(_, k, out)| {
                    (40 + out.iter().map(|(at, x)| at.len() + 6 + self.written(x, false)).sum::<usize>(), k, out)
                }).min_by_key(|x| x.0);
                if let Some((n, base, changes)) = best && n * 3 < own * 2 {
                    for (_, x) in &changes {
                        self.plan(x);
                    }
                    // The other one needs a name.
                    self.seen.get_mut(&base).unwrap().count += 1;
                    self.seen.get_mut(&hash).unwrap().like = Some((base, changes));
                    return;
                }
                let kin = self.kin.entry(keys).or_default();
                if kin.len() > 60 {
                    kin.remove(20);
                }
                kin.push(hash);
            }
        }
        match v {
            Value::Array(a) => a.iter().for_each(|x| self.plan_parts(x, sizes)),
            Value::Object(o) if !closed(o) => o.values().for_each(|x| self.plan_parts(x, sizes)),
            _ => {}
        }
    }
    /// The length of a value with names for what is there twice.
    fn written(&self, v: &Value, whole: bool) -> usize {
        if !whole && size(v) >= SHARED && self.seen.get(&hash_of(v, &mut Sizes::new()).0).is_some_and(|s| s.count > 1) {
            return 30;
        }
        match v {
            Value::Array(a) => 2 + a.iter().map(|x| 1 + self.written(x, false)).sum::<usize>(),
            Value::Object(o) if !closed(o) => 2 + o.iter().map(|(k, x)| 4 + k.len() + self.written(x, false)).sum::<usize>(),
            v => size(v),
        }
    }

    fn names(&self) -> HashMap<Hash, String> {
        let mut all: Vec<(&Hash, &Seen)> = self.seen.iter().filter(|(_, s)| s.count > 1).collect();
        all.sort_by_key(|(h, _)| **h);
        let mut taken = HashSet::new();
        all.into_iter().map(|(h, s)| {
            let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
            let base = [slug(&s.hint, 16), slug(&title(&s.value), 24)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("-");
            let name = (4..).map(|n| format!("{base}-{}", &hex[..n])).find(|n| !taken.contains(n)).unwrap();
            taken.insert(name.clone());
            (*h, name)
        }).collect()
    }
}

/// What tells a value from others of its kind.
fn title(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.first().map(title).unwrap_or_default(),
        Value::Object(o) => {
            if let Some(x) = o.values().next().filter(|_| o.keys().next().unwrap().starts_with('@')) {
                return match x { Value::Array(a) => a.iter().map(title).find(|t| t.trim().len() > 3).unwrap_or_default(), x => title(x) };
            }
            for k in ["id", "path", "task", "dir", "name", "data", "finding", "code", "kind", "title"] {
                if let Some(t) = o.get(k).map(title).filter(|t| !t.is_empty()) {
                    return t;
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn slug(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() { out.push(c) } else if !out.is_empty() && !out.ends_with('-') { out.push('-') }
        if out.len() >= max { break }
    }
    out.trim_end_matches('-').to_owned()
}

struct Writer<'a> {
    names: &'a HashMap<Hash, String>,
    sharing: &'a Sharing,
    /// The text of each named value that is used, and the names in it.
    defined: HashMap<Hash, (String, Vec<Hash>)>,
}

impl Writer<'_> {
    /// The value with names in place of what is there twice, and which those are.
    fn name(&mut self, v: &Value, sizes: &Sizes, whole: bool, needs: &mut Vec<Hash>) -> Value {
        if let Some((h, _)) = sizes.get(&(v as *const Value)) {
            if !whole && let Some(name) = self.names.get(h) {
                needs.push(*h);
                self.define(*h);
                return format!("@{name}").into();
            }
            if let Some((base, changes)) = self.sharing.seen.get(h).and_then(|s| s.like.as_ref()) {
                needs.push(*base);
                self.define(*base);
                let mut out = Object::new();
                out.insert("@like".into(), format!("@{}", self.names[base]).into());
                for (at, x) in changes {
                    let mut sizes = Sizes::new();
                    hash_of(x, &mut sizes);
                    out.insert(at.clone(), self.name(x, &sizes, false, needs));
                }
                return Value::Object(out);
            }
        }
        match v {
            Value::Array(a) => Value::Array(a.iter().map(|x| self.name(x, sizes, false, needs)).collect()),
            Value::Object(o) if !closed(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), self.name(x, sizes, false, needs))).collect()),
            v => v.clone(),
        }
    }
    fn define(&mut self, h: Hash) {
        if self.defined.contains_key(&h) {
            return;
        }
        self.defined.insert(h, Default::default());
        let sharing = self.sharing;
        let v = &sharing.seen[&h].value;
        let (mut sizes, mut needs) = (Sizes::new(), vec![]);
        hash_of(v, &mut sizes);
        let v = self.name(v, &sizes, true, &mut needs);
        let mut text = format!("let {} ", self.names[&h]);
        let n = text.len();
        show(&v, 0, n, &mut text);
        text.push('\n');
        self.defined.insert(h, (text, needs));
    }
    /// A line with its value.
    fn line(&mut self, mut line: String, v: Option<&Value>, indent: usize, needs: &mut Vec<Hash>) -> String {
        if let Some(v) = v {
            let mut sizes = Sizes::new();
            hash_of(v, &mut sizes);
            line.push(' ');
            let v = self.name(v, &sizes, false, needs);
            let n = line.len();
            show(&v, indent, n, &mut line);
        }
        line.push('\n');
        line
    }
    /// All that `needs` needs.
    fn reach(&self, needs: &[Hash], seen: &mut HashSet<Hash>) {
        for h in needs {
            if seen.insert(*h) {
                self.reach(&self.defined[h].1, seen);
            }
        }
    }
    /// The definitions that belong before a step: those that only its file uses, each after its parts.
    fn before(&self, needs: &[Hash], users: &HashMap<Hash, usize>, done: &mut HashSet<Hash>, out: &mut Vec<String>) {
        for h in needs {
            if users[h] == 1 && done.insert(*h) {
                let (text, needs) = &self.defined[h];
                self.before(needs, users, done, out);
                out.push(text.clone());
            }
        }
    }
}

fn write_if_new(path: &Path, text: &str) {
    if std::fs::read_to_string(path).is_ok_and(|old| old == text) {
        return;
    }
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

impl Archive {
    /// The trace with every name replaced by its value.
    fn plain(&self, v: &Value) -> Value {
        match v {
            Value::String(s) if s.starts_with('@') && !s.starts_with("@@") => self.plain(self.named(&s[1..])),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.plain(x)).collect()),
            Value::Object(o) if closed(o) => v.clone(),
            Value::Object(o) if o.contains_key("@like") => self.plain(&self.like(o)),
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), self.plain(x))).collect()),
            v => v.clone(),
        }
    }

    /// Writes the recording: every file that differs from what is there. `changed`: steps in JSON to use for a trace, or none to leave it
    /// out.
    pub fn write(&self, dir: &Path, header: &Header, changed: &HashMap<usize, Vec<String>>) {
        let mut traces: Vec<Trace> = vec![];
        for (i, t) in self.traces.iter().enumerate() {
            match changed.get(&i) {
                Some(lines) => traces.extend(Archive::trace(header, lines, &t.steps.iter().map(|s| (s.n, s.file.clone())).collect())),
                None => {
                    let steps = t.steps.iter().map(|s| Item { n: s.n, file: s.file.clone(), at: s.at, parts: s.parts.iter().map(|(h, v)| (h.clone(), v.as_ref().map(|v| self.plain(v)))).collect() });
                    traces.push(Trace { steps: steps.collect(), ..t.clone() });
                }
            }
        }
        let files: Vec<(String, Value)> = self.files.iter().map(|(f, v)| (f.clone(), self.plain(v))).collect();
        // The name of the file without its number.
        let subject = |t: &Trace| if t.steps[0].file.is_empty() { format!("steps/{}", slug(t.test.split(" > ").next().unwrap(), 60)) } else { base_of(&t.steps[0].file) };
        // Every file with its pieces: the header of the trace, the line or step, and the file it was in.
        let mut all: BTreeMap<String, Vec<(String, String, Vec<(String, Option<&Value>, String)>)>> = BTreeMap::new();
        for (f, v) in &files {
            all.entry("files/files".into()).or_default().push((String::new(), String::new(), vec![(format!("file {f}"), Some(v), "file".into())]));
        }
        for t in &traces {
            let mut title = String::new();
            js::quote(&t.test, &mut title);
            let title = format!("\ntrace {} {}\n", t.id, visible(&title));
            for s in &t.steps {
                let mut lines = vec![(format!("step {} {}", s.n, js::iso(s.at)), None, String::new())];
                for (head, v) in &s.parts {
                    let hint = if matches!(head[0].as_str(), "given" | "row") { &head[2] } else { head.last().unwrap() };
                    lines.push((format!(" {}", visible(&head.join(" "))), v.as_ref(), hint.clone()));
                }
                all.entry(subject(t)).or_default().push((title.clone(), s.file.clone(), lines));
            }
        }
        let mut sharing = Sharing::default();
        let values = || all.values().flatten().flat_map(|p| &p.2).filter_map(|(_, v, hint)| Some(((*v)?, hint)));
        for (v, hint) in values() {
            let mut sizes = Sizes::new();
            hash_of(v, &mut sizes);
            sharing.meet(v, hint, &sizes);
        }
        for (v, _) in values() {
            sharing.plan(v);
        }
        let names = sharing.names();
        let mut w = Writer { names: &names, sharing: &sharing, defined: HashMap::new() };
        type Piece = (String, String, String, Vec<Hash>);
        let made: BTreeMap<String, Vec<Piece>> = all.iter().map(|(base, pieces)| (base.clone(), pieces.iter().map(|(title, file, lines)| {
            let mut needs = vec![];
            let text: String = lines.iter().map(|(line, v, _)| w.line(line.clone(), *v, line.starts_with(' ') as usize, &mut needs)).collect();
            (title.clone(), file.clone(), text, needs)
        }).collect())).collect();
        let mut users: HashMap<Hash, usize> = HashMap::new();
        for pieces in made.values() {
            let mut seen = HashSet::new();
            pieces.iter().for_each(|p| w.reach(&p.3, &mut seen));
            seen.into_iter().for_each(|h| *users.entry(h).or_default() += 1);
        }
        let mut texts: BTreeMap<String, String> = BTreeMap::new();
        for (base, pieces) in &made {
            let (mut n, mut open, mut done) = (1, "", HashSet::new());
            for (title, file, text, needs) in pieces {
                // Where it was before, unless that is full. Only the header of a trace says that it begins.
                let was = if file.is_empty() { n } else { number_of(file) };
                if was > n { n = was; open = "" }
                let mut lines = vec![];
                w.before(needs, &users, &mut done, &mut lines);
                lines.push(text.clone());
                // A step stays with its values, unless they fill a file alone.
                let all: usize = lines.iter().map(String::len).sum();
                let limit = if file.is_empty() || all > FULL { FULL } else { TOO_LONG };
                if texts.get(&numbered(base, n)).map_or(0, String::len).checked_add(all + title.len()).is_some_and(|x| x > limit && x > all + title.len()) { n += 1; open = "" }
                for text in lines {
                    let have = texts.get(&numbered(base, n)).map_or(0, String::len);
                    if have > 0 && have + text.len() + title.len() > limit { n += 1; open = "" }
                    let to = texts.entry(numbered(base, n)).or_default();
                    if open != title {
                        to.push_str(title);
                        open = title;
                    }
                    to.push_str(&text);
                }
            }
        }
        let mut shared: Vec<(String, String)> = users.iter().filter(|(_, n)| **n > 1).map(|(h, _)| (names[h].clone(), w.defined[h].0.clone())).collect();
        // A shared value stays in its file. A new one goes to that of its kind.
        shared.sort();
        for (name, text) in shared {
            let base = format!("shared/{}", name.split('-').next().unwrap().to_lowercase());
            let mut n = self.name_files.get(&name).filter(|f| f.starts_with("shared/")).map_or(1, |f| number_of(f));
            let known = self.name_files.get(&name).is_some_and(|f| f.starts_with("shared/"));
            while texts.get(&numbered(&base, n)).is_some_and(|t| t.len() + text.len() > if known { TOO_LONG } else { FULL }) { n += 1 }
            texts.entry(numbered(&base, n)).or_default().push_str(&text);
        }
        let mut tables = String::from("# The tables that the rows of the recording belong to.\n");
        for (t, c) in &header.columns {
            let _ = write!(tables, "columns {t} ");
            show(&json!(c), 0, 12, &mut tables);
            tables.push('\n');
            if let Some(u) = header.usual.get(t) {
                let _ = write!(tables, "usual {t} ");
                show(&Value::Object(u.clone()), 0, 12, &mut tables);
                tables.push('\n');
            }
        }
        for (name, state) in &header.starts {
            let mut parts = vec![];
            for (t, rows) in state {
                header.write_changes("row", t, &vec![], rows, &Marks::NONE, &mut parts);
            }
            let mut text = format!("database {name}\n");
            for (head, v) in parts.iter().filter(|(_, v)| v.is_some()) {
                let line = format!(" {} ", head.join(" "));
                text += &line;
                show(v.as_ref().unwrap(), 1, line.len(), &mut text);
                text.push('\n');
            }
            texts.insert(format!("databases/{name}.txt"), text);
        }
        for o in &header.schema {
            tables += "schema ";
            show(&encode(&json!(o), &Marks::NONE), 0, 8, &mut tables);
            tables.push('\n');
        }
        texts.insert("tables.txt".into(), tables);
        for (f, text) in &texts {
            assert!(text.len() <= 262_144, "{f} would have {} bytes: one value is too large for a file", text.len());
        }
        for d in ["databases", "files", "shared", "steps"] {
            for f in std::fs::read_dir(dir.join(d)).into_iter().flatten() {
                let name = format!("{d}/{}", f.unwrap().file_name().to_str().unwrap());
                if name.ends_with(".txt") && !texts.contains_key(&name) {
                    std::fs::remove_file(dir.join(name)).unwrap();
                }
            }
        }
        for (f, text) in &texts {
            write_if_new(&dir.join(f), text.trim_start_matches('\n'));
        }
    }
}

fn numbered(base: &str, n: usize) -> String {
    if n == 1 { format!("{base}.txt") } else { format!("{base}.{n}.txt") }
}
fn number_of(file: &str) -> usize {
    part_of(Path::new(file)).1
}
fn base_of(file: &str) -> String {
    format!("{}/{}", file.split_once('/').unwrap().0, part_of(Path::new(file)).0)
}
